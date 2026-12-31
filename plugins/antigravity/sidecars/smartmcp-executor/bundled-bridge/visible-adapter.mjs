import { spawn } from "node:child_process";
import {
  buildAgentApiArgs,
  isUsableAgentApiExecutable,
  resolveProjectByWorkspaceOrId,
} from "./config.mjs";
import { formatVisibleAssignmentPrompt, parseAndValidateAssignment } from "./contract.mjs";
import { buildStructuredReport, sanitizeText } from "./sanitizer.mjs";
import { getLatestStepIndex, readConversationTurnEvidence } from "./transcript-reader.mjs";

const UUID_EXTRACT_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function invokeAgentApi(opts, subArgs, timeoutMs = 15_000) {
  return new Promise((resolve, reject) => {
    const exe = opts.agentApiExe;
    if (!isUsableAgentApiExecutable(exe)) {
      reject(
        new Error(
          `VISIBLE_EXECUTION_UNAVAILABLE: Antigravity language_server/agentapi executable not found (${exe || "unset"}).`,
        ),
      );
      return;
    }

    const args = buildAgentApiArgs(exe, opts.agentApiPrefixArgs, subArgs);

    const child = spawn(exe, args, {
      cwd: opts.cwd,
      shell: false,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill();
      } catch {
        /* ignore */
      }
      reject(new Error(`agentapi timed out after ${timeoutMs} ms`));
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`VISIBLE_EXECUTION_UNAVAILABLE: failed launching agentapi: ${err.message}`));
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      let parsed = null;
      const trimmed = stdout.trim();
      if (trimmed) {
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          parsed = { raw: trimmed };
        }
      }

      if (code !== 0 || parsed?.error) {
        const msg =
          parsed?.error || stderr.trim() || trimmed || `agentapi exited with code ${code}`;
        reject(new Error(`agentapi ${subArgs[0]} failed: ${msg}`));
        return;
      }
      resolve({ raw: trimmed, parsed });
    });
  });
}

function extractConversationId(result, { excludeIds = [] } = {}) {
  const excluded = new Set(excludeIds.filter(Boolean).map((id) => String(id).toLowerCase()));
  const candidates = [
    result?.parsed?.response?.newConversation?.conversationId,
    result?.parsed?.response?.newConversation?.conversation_id,
    result?.parsed?.response?.conversationId,
    result?.parsed?.response?.conversation_id,
    result?.parsed?.response?.conversation?.id,
    result?.parsed?.newConversation?.conversationId,
    result?.parsed?.conversationId,
    result?.parsed?.conversation_id,
    result?.parsed?.conversation?.id,
    result?.parsed?.id,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && UUID_EXTRACT_RE.test(c)) {
      const id = c.match(UUID_EXTRACT_RE)[0];
      if (!excluded.has(id.toLowerCase())) return id;
    }
  }
  // Only fall back to scanning raw text when output was NOT structured JSON
  // (avoids ever matching a projectId echoed inside response.newConversation.prompt)
  if (typeof result?.raw === "string" && result?.parsed?.raw === result.raw) {
    const matches = result.raw.match(new RegExp(UUID_EXTRACT_RE.source, "gi")) || [];
    for (const id of matches) {
      if (!excluded.has(id.toLowerCase())) return id;
    }
  }
  return null;
}

async function callConversationService(opts, method, body) {
  if (!opts.lsAddress || !opts.csrfToken) return null;
  const resp = await fetch(`http://${opts.lsAddress}/product.v1.ConversationService/${method}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Connect-Protocol-Version": "1",
      "x-antigravity-csrf-token": opts.csrfToken,
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5_000),
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => "");
    throw new Error(`ConversationService/${method} HTTP ${resp.status}: ${errText.slice(0, 200)}`);
  }
  return resp.json();
}

/**
 * Checks whether native Antigravity Desktop visible execution is available
 * on this workstation for the authorized workspace/project.
 */
export function checkVisibleCapability(opts) {
  const hasAgentApi = isUsableAgentApiExecutable(opts.agentApiExe);
  const hasConversationService = Boolean(opts.lsAddress && opts.csrfToken);
  if (!hasAgentApi && !hasConversationService) {
    return {
      ok: false,
      code: "VISIBLE_EXECUTION_UNAVAILABLE",
      message:
        "VISIBLE_EXECUTION_UNAVAILABLE: Neither Antigravity agentapi executable nor ConversationService endpoint is available. Open Antigravity Desktop App or enable the managed SmartMCP sidecar.",
    };
  }
  const proj = resolveProjectByWorkspaceOrId({
    projectsDir: opts.projectsDir,
    cwd: opts.cwd,
    projectId: opts.projectId,
    projectName: opts.projectName,
  });
  if (!proj.ok) {
    return proj;
  }
  return {
    ok: true,
    project: proj.project,
    transport: hasAgentApi ? "agentapi" : "conversation_service",
    hasConversationService,
  };
}

function mergeSubagentSummaries(transcriptSubs, hookEvents, childConversations) {
  const byId = new Map();

  // Sort child conversations chronologically (oldest first) so index fallback
  // aligns with transcript invoke_subagent order when titles are generic.
  const orderedChildren = [...childConversations].sort((a, b) => {
    const ta = Date.parse(a?.metadata?.createTime || a?.createdAt || "") || 0;
    const tb = Date.parse(b?.metadata?.createTime || b?.createdAt || "") || 0;
    return ta - tb;
  });

  for (const child of orderedChildren) {
    const id = child?.id;
    if (!id) continue;
    const runState = child?.state?.runState || "";
    byId.set(id, {
      conversationId: id,
      role: child?.annotations?.title || child?.state?.summary || "Subagent",
      typeName: null,
      workspace: null,
      status:
        runState === "RUN_STATE_RUNNING"
          ? "running"
          : runState === "RUN_STATE_CANCELLING"
            ? "canceling"
            : "completed",
      error: null,
    });
  }

  for (const evt of hookEvents) {
    if (!evt.conversationId || evt.conversationId === evt.rootConversationId) continue;
    const existing = byId.get(evt.conversationId) || {
      conversationId: evt.conversationId,
      role: "Subagent",
      typeName: null,
      workspace: null,
      status: "running",
      error: null,
    };
    if (evt.hookEventName === "Stop" && evt.fullyIdle) {
      if (evt.terminationReason === "ERROR") {
        existing.status = "failed";
        existing.error = evt.error || "Subagent terminated with ERROR";
      } else if (evt.terminationReason === "USER_CANCELED") {
        existing.status = "canceled";
      } else if (evt.terminationReason === "NO_TOOL_CALL") {
        existing.status = "completed";
      } else {
        existing.status = "partial";
      }
    }
    byId.set(evt.conversationId, existing);
  }

  const merged = [...byId.values()];
  // Attach transcript invoke_subagent metadata if not already represented by ID
  for (let i = 0; i < transcriptSubs.length; i += 1) {
    const inv = transcriptSubs[i];
    if (merged[i]) {
      merged[i].typeName = merged[i].typeName || inv.typeName;
      merged[i].role = merged[i].role === "Subagent" ? inv.role : merged[i].role;
      merged[i].workspace = merged[i].workspace || inv.workspace;
    } else {
      merged.push({
        conversationId: null,
        role: inv.role,
        typeName: inv.typeName,
        workspace: inv.workspace,
        status: "invoked",
        error: null,
      });
    }
  }
  return merged;
}

/**
 * Monitors an active native Antigravity Desktop conversation until trustworthy
 * completion, cancellation, error, or timeout is verified.
 *
 * Never marks completion solely because dispatch succeeded!
 */
export async function monitorVisibleConversation({
  opts,
  store,
  jobId,
  runId,
  parentRunId = null,
  attempt = 1,
  projectId,
  conversationId,
  baselineStepIndex = -1,
  initialEventCount = 0,
  isFollowUp = false,
  timeoutMs = 180_000,
  startedAt = Date.now(),
  recoveredAfterRestart = false,
  activeHandles = new Map(),
  objective = "",
  assignedWork = [],
}) {
  const pollIntervalMs = Math.max(20, Number(opts.pollIntervalMs) || 400);
  const quiescenceWindowMs = Math.max(50, Number(opts.quiescenceWindowMs) || 4_000);
  const cancelConfirmGraceMs = Math.max(50, Number(opts.cancelConfirmGraceMs) || 3_000);
  const approvalWaitMs = Math.max(50, Number(opts.approvalWaitMs) || 3_000);
  const minTimeoutMs = Number(opts.minTimeoutMs) || 1_000;
  const effectiveTimeoutMs = Math.min(1_800_000, Math.max(minTimeoutMs, timeoutMs));
  const deadline = startedAt + effectiveTimeoutMs;
  const extraSecrets = [opts.token, opts.csrfToken].filter(Boolean);

  let cancelRequestedAt = null;
  let lastTranscriptStepCount = -1;
  let stableSinceMs = 0;

  activeHandles.set(jobId, {
    mode: "visible",
    conversationId,
    cancel: async () => {
      cancelRequestedAt = Date.now();
      store.transitionJob(jobId, "CANCEL_REQUESTED", {
        transitionReason: "bridge_cancel_signal_received",
      });
      return {
        confirmed: false,
        reason:
          "Native Antigravity Desktop conversations do not expose a programmatic cancel RPC via agentapi or ConversationService.",
      };
    },
  });

  const finalize = ({
    bridgeStatus,
    lifecycleState,
    completionSource,
    cancellationConfirmed = null,
    evidence,
    hookEvents,
    childConversations,
    errors = [],
    warnings = [],
    limitations = [],
    errorString = null,
  }) => {
    activeHandles.delete(jobId);
    store.unregisterActiveConversation(conversationId);

    const subagents = mergeSubagentSummaries(
      evidence?.subagentInvocations || [],
      hookEvents,
      childConversations,
    );
    const allWarnings = [...warnings];
    for (const sub of subagents) {
      if (sub.status === "failed") {
        allWarnings.push(
          `Subagent ${sub.role || sub.conversationId || "worker"} failed: ${sub.error || "error"}`,
        );
      }
    }

    const built = buildStructuredReport({
      jobId,
      runId,
      parentRunId,
      attempt,
      executionMode: "visible",
      interfaceName: "antigravity_desktop_app",
      projectId,
      conversationId,
      isFollowUp,
      lifecycleState,
      completionSource,
      cancellationConfirmed,
      recoveredAfterRestart,
      ownerIntervened: Boolean(evidence?.ownerIntervened),
      ownerInterventionCount: evidence?.ownerInterventionCount || 0,
      summary: evidence?.finalResponse || "",
      subagents,
      filesInspected: evidence?.filesInspected || [],
      filesChanged: evidence?.filesChanged || [],
      commandsExecuted: evidence?.commandsExecuted || [],
      artifactsProduced: evidence?.artifactsProduced || [],
      completedObjectives:
        evidence?.structuredResult?.completedObjectives?.length > 0
          ? evidence.structuredResult.completedObjectives
          : lifecycleState === "COMPLETED"
            ? Array.isArray(assignedWork) && assignedWork.length > 0
              ? assignedWork
              : objective
                ? [objective]
                : []
            : [],
      incompleteObjectives: evidence?.structuredResult?.incompleteObjectives || [],
      requiredOwnerDecisions: evidence?.structuredResult?.requiredOwnerDecisions || [],
      testExitCodes: evidence?.structuredResult?.testExitCodes || [],
      errors,
      warnings: allWarnings,
      limitations,
      durationMs: Date.now() - startedAt,
      extraSecrets,
    });

    const resultPayload = {
      status: bridgeStatus,
      text: built.text,
      artifacts: [built.artifact],
      error: errorString ? sanitizeText(errorString, { maxChars: 600, extraSecrets }).text : null,
    };

    store.transitionJob(jobId, lifecycleState, {
      conversationId,
      completionSource,
      cachedResult: resultPayload,
      transitionReason: completionSource,
    });
    return resultPayload;
  };

  while (true) {
    const allHookEvents = store.readHookEvents(conversationId);
    const turnHookEvents = allHookEvents.slice(initialEventCount);

    // Check pending PreToolUse events (for approval-gated tools) to surface WAITING_FOR_APPROVAL
    if (!cancelRequestedAt) {
      const completedToolCallIds = new Set(
        turnHookEvents
          .filter((e) => e.hookEventName === "PostToolUse" && e.toolCallId)
          .map((e) => e.toolCallId),
      );
      const pendingApprovalEvt = [...turnHookEvents]
        .reverse()
        .find(
          (e) =>
            e.hookEventName === "PreToolUse" &&
            e.toolCallId &&
            !completedToolCallIds.has(e.toolCallId) &&
            Date.now() - (Date.parse(e.at || "") || Date.now()) >= approvalWaitMs,
        );
      const cur = store.getJob(jobId);
      if (pendingApprovalEvt && cur && cur.state !== "WAITING_FOR_APPROVAL") {
        store.transitionJob(jobId, "WAITING_FOR_APPROVAL", {
          transitionReason: `pending_tool:${pendingApprovalEvt.toolName || "unknown"}`,
        });
      } else if (!pendingApprovalEvt && cur && cur.state === "WAITING_FOR_APPROVAL") {
        store.transitionJob(jobId, "RUNNING", {
          transitionReason: "tool_approval_resolved",
        });
      }
    }

    // Check child subagent events for intermediate progress state
    const hasChildEvents = turnHookEvents.some(
      (e) => e.conversationId && e.conversationId !== conversationId,
    );
    if (hasChildEvents && !cancelRequestedAt) {
      const cur = store.getJob(jobId);
      if (cur && cur.state === "RUNNING") {
        store.transitionJob(jobId, "WAITING_FOR_SUBAGENTS", {
          transitionReason: "child_subagent_activity_observed",
        });
      }
    }

    // 1. Primary Signal: Root conversation Stop hook event with fullyIdle === true
    const rootStop = [...turnHookEvents]
      .reverse()
      .find(
        (e) =>
          e.hookEventName === "Stop" &&
          e.conversationId === conversationId &&
          (!e.rootConversationId || e.rootConversationId === conversationId) &&
          e.fullyIdle === true,
      );

    let childConversations = [];
    let convState = null;
    if (opts.lsAddress && opts.csrfToken) {
      try {
        if (rootStop) {
          if (hasChildEvents) {
            const listRes = await callConversationService(opts, "ListConversations", {
              parentConversationId: conversationId,
              pageSize: 25,
            });
            childConversations = Array.isArray(listRes?.conversations) ? listRes.conversations : [];
          }
        } else {
          const [convRes, listRes] = await Promise.allSettled([
            callConversationService(opts, "GetConversation", { conversationId }),
            callConversationService(opts, "ListConversations", {
              parentConversationId: conversationId,
              pageSize: 25,
            }),
          ]);
          if (convRes.status === "fulfilled") convState = convRes.value;
          if (listRes.status === "fulfilled" && Array.isArray(listRes.value?.conversations)) {
            childConversations = listRes.value.conversations;
          }
        }
      } catch {
        /* ConversationService is opportunistic enrichment only */
      }
    }

    const evidence = readConversationTurnEvidence({
      appDataDir: opts.appDataDir,
      conversationId,
      baselineStepIndex,
      jobId,
      runId,
      transcriptPathOverride: rootStop?.transcriptPath || "",
    });

    if (rootStop) {
      const reason = String(rootStop.terminationReason || "NO_TOOL_CALL").toUpperCase();
      if (reason === "USER_CANCELED") {
        return finalize({
          bridgeStatus: "canceled",
          lifecycleState: "CANCELED",
          completionSource: "stop_hook",
          cancellationConfirmed: true,
          evidence,
          hookEvents: turnHookEvents,
          childConversations,
          warnings: ["Conversation was canceled by the owner in Antigravity Desktop."],
        });
      }
      if (reason === "ERROR") {
        const errMsg = rootStop.error || "Antigravity Desktop conversation terminated with ERROR";
        return finalize({
          bridgeStatus: "failed",
          lifecycleState: "FAILED",
          completionSource: "stop_hook",
          evidence,
          hookEvents: turnHookEvents,
          childConversations,
          errors: [errMsg],
          errorString: errMsg,
        });
      }
      if (
        reason === "MAX_INVOCATIONS" ||
        reason === "MAX_FORCED_INVOCATIONS" ||
        reason === "MAX_TOKEN_BUDGET_EXCEEDED"
      ) {
        return finalize({
          bridgeStatus: "partial",
          lifecycleState: "PARTIAL",
          completionSource: "stop_hook",
          evidence,
          hookEvents: turnHookEvents,
          childConversations,
          warnings: [`Execution stopped early with terminationReason=${reason}.`],
        });
      }
      return finalize({
        bridgeStatus: "completed",
        lifecycleState: "COMPLETED",
        completionSource: "stop_hook",
        evidence,
        hookEvents: turnHookEvents,
        childConversations,
      });
    }

    // Check cancellation grace window if cancel was requested over SSE
    if (cancelRequestedAt && Date.now() - cancelRequestedAt >= cancelConfirmGraceMs) {
      return finalize({
        bridgeStatus: "canceled",
        lifecycleState: "CANCELED",
        completionSource: "cancel_requested_unconfirmed",
        cancellationConfirmed: false,
        evidence,
        hookEvents: turnHookEvents,
        childConversations,
        warnings: [
          "Cancellation was requested by SmartMCP, but Antigravity Desktop cannot programmatically cancel a running conversation via agentapi or ConversationService; termination is unconfirmed unless stopped manually in the Antigravity UI.",
        ],
        limitations: [
          "No CancelConversation RPC is exposed by Antigravity agentapi or ConversationService (verified on Antigravity Desktop 2.40.1).",
        ],
      });
    }

    // 2. Secondary Signal: ConversationService reports RUN_STATE_IDLE + verified PLANNER_RESPONSE
    const anyChildRunning = childConversations.some(
      (c) => c?.state?.runState === "RUN_STATE_RUNNING",
    );
    if (
      convState?.state?.runState === "RUN_STATE_IDLE" &&
      !anyChildRunning &&
      evidence.hasFinalResponse &&
      !evidence.hasActiveStep &&
      !evidence.lastPlannerHasPendingTools
    ) {
      return finalize({
        bridgeStatus: "completed",
        lifecycleState: "COMPLETED",
        completionSource: "conversation_service",
        evidence,
        hookEvents: turnHookEvents,
        childConversations,
      });
    }

    // 3. Tertiary Fallback: Transcript quiescence (ONLY when ConversationService is absent
    //    AND transcript has a DONE PLANNER_RESPONSE with non-empty content after baseline)
    if (
      !convState &&
      opts.allowTranscriptQuiescence === true &&
      evidence.hasFinalResponse &&
      !evidence.hasActiveStep &&
      !evidence.lastPlannerHasPendingTools
    ) {
      if (evidence.stepCount !== lastTranscriptStepCount) {
        lastTranscriptStepCount = evidence.stepCount;
        stableSinceMs = Date.now();
      } else if (Date.now() - stableSinceMs >= quiescenceWindowMs) {
        return finalize({
          bridgeStatus: "completed",
          lifecycleState: "COMPLETED",
          completionSource: "transcript_quiescence",
          evidence,
          hookEvents: turnHookEvents,
          childConversations,
          warnings: [
            "Completion inferred from transcript quiescence (install and enable the SmartMCP Stop lifecycle hook for authoritative completion signals).",
          ],
        });
      }
    }

    if (Date.now() >= deadline) {
      return finalize({
        bridgeStatus: "failed",
        lifecycleState: "TIMED_OUT",
        completionSource: "timeout",
        evidence,
        hookEvents: turnHookEvents,
        childConversations,
        errors: [
          `Visible conversation ${conversationId} timed out after ${effectiveTimeoutMs} ms before completion could be confirmed.`,
        ],
        limitations: [
          "The Antigravity Desktop conversation may still be running or waiting for owner approval in the UI; inspect it directly before retrying.",
        ],
        errorString: `Visible conversation ${conversationId} timed out after ${effectiveTimeoutMs} ms (completion could not be confirmed).`,
      });
    }

    await sleep(pollIntervalMs);
  }
}

/**
 * Executes a validated SmartMCP assignment inside a genuine, visible native
 * Antigravity Desktop App conversation.
 */
export async function runVisibleJob(
  opts,
  job,
  store,
  activeHandles,
  prevalidatedAssignment = null,
) {
  const startedAt = Date.now();
  const cap = checkVisibleCapability(opts);
  if (!cap.ok) {
    store.upsertJob({
      jobId: job.jobId,
      runId: job.runId || job.jobId,
      executionMode: "visible",
      state: "FAILED",
      transitionReason: cap.code,
    });
    return {
      status: "failed",
      text: "",
      artifacts: [],
      error: cap.message,
    };
  }

  let assignment = prevalidatedAssignment;
  if (!assignment) {
    const validated = parseAndValidateAssignment(job, {
      ...opts,
      projectId: cap.project.id,
      projectName: cap.project.name,
      executionMode: "visible",
      allowedModes: opts.allowedModes || ["visible"],
    });
    if (!validated.ok) {
      store.upsertJob({
        jobId: job.jobId,
        runId: job.runId || job.jobId,
        executionMode: "visible",
        state: "FAILED",
        transitionReason: validated.code,
      });
      return {
        status: "failed",
        text: "",
        artifacts: [],
        error: `${validated.code}: ${validated.message}`,
      };
    }
    assignment = validated.assignment;
  }

  const projectId = cap.project.id;
  const prompt = formatVisibleAssignmentPrompt({
    ...assignment,
    projectId,
    projectName: cap.project.name,
  });

  store.upsertJob({
    jobId: assignment.jobId,
    runId: assignment.runId,
    parentRunId: assignment.parentRunId,
    attempt: assignment.attempt,
    projectId,
    workspaceCwd: assignment.workspaceCwd,
    executionMode: "visible",
    state: "DISPATCHING",
    timeoutMs: assignment.timeoutMs,
    objective: assignment.objective,
    assignedWork: assignment.assignedWork,
    startedAt: new Date(startedAt).toISOString(),
  });

  let conversationId = null;
  let baselineStepIndex = -1;
  let initialEventCount = 0;
  let isFollowUp = false;

  try {
    if (assignment.followUpConversationId) {
      // Security gate: ONLY allow continuing conversations owned by THIS bridge in the SAME project!
      if (!store.isOwnedConversation(assignment.followUpConversationId, { projectId })) {
        const msg = `CONVERSATION_NOT_OWNED: Follow-up target "${assignment.followUpConversationId}" is not owned by this SmartMCP bridge in project "${projectId}" (untracked or personal conversation rejected).`;
        store.transitionJob(assignment.jobId, "FAILED", {
          transitionReason: "CONVERSATION_NOT_OWNED",
        });
        return {
          status: "failed",
          text: "",
          artifacts: [],
          error: msg,
        };
      }
      conversationId = assignment.followUpConversationId;
      isFollowUp = true;
      baselineStepIndex = getLatestStepIndex(opts.appDataDir, conversationId);
      initialEventCount = store.readHookEvents(conversationId).length;
      store.registerActiveConversation(conversationId, {
        jobId: assignment.jobId,
        runId: assignment.runId,
        projectId,
      });

      const sendArgsAsUser = ["send-message", "--as-user"];
      if (assignment.explicitModel && assignment.model) {
        sendArgsAsUser.push(`--model=${assignment.model}`);
      }
      sendArgsAsUser.push("--", conversationId, prompt);
      try {
        await invokeAgentApi(opts, sendArgsAsUser);
      } catch (sendErr) {
        // `--as-user` is restricted to managed sidecars; fall back to standard
        // agentapi send-message when running from a standalone Desktop shell.
        const msg = String(sendErr?.message || "");
        if (/sidecar|as-user|only available/i.test(msg)) {
          await invokeAgentApi(opts, [
            "send-message",
            `--title=${assignment.title}`,
            "--",
            conversationId,
            prompt,
          ]);
        } else {
          throw sendErr;
        }
      }
    } else if (cap.transport === "agentapi") {
      const createArgs = ["new-conversation", `--title=${assignment.title}`];
      if (assignment.explicitModel && assignment.model) {
        createArgs.push(`--model=${assignment.model}`);
      }
      createArgs.push("--", prompt);
      try {
        const created = await invokeAgentApi(opts, createArgs);
        conversationId = extractConversationId(created, { excludeIds: [projectId] });
      } catch (agentApiErr) {
        if (opts.lsAddress && opts.csrfToken) {
          const createBody = {
            projectId,
            title: assignment.title,
            tags: ["smartmcp", `run:${assignment.runId}`],
            prompt: [{ text: prompt }],
          };
          if (assignment.explicitModel && assignment.model) {
            createBody.model = assignment.model;
          }
          const fallback = await callConversationService(opts, "CreateConversation", createBody);
          conversationId = fallback?.conversation?.id || null;
        } else {
          throw agentApiErr;
        }
      }
      if (!conversationId) {
        throw new Error(
          "agentapi new-conversation succeeded but did not return a parseable conversationId.",
        );
      }
      store.registerActiveConversation(conversationId, {
        jobId: assignment.jobId,
        runId: assignment.runId,
        projectId,
      });
    } else {
      const created = await callConversationService(opts, "CreateConversation", {
        projectId,
        title: assignment.title,
        model: assignment.model,
        tags: ["smartmcp", `run:${assignment.runId}`],
        prompt: [{ text: prompt }],
      });
      conversationId = created?.conversation?.id || null;
      if (!conversationId) {
        throw new Error("ConversationService/CreateConversation did not return conversation.id");
      }
      store.registerActiveConversation(conversationId, {
        jobId: assignment.jobId,
        runId: assignment.runId,
        projectId,
      });
    }
  } catch (err) {
    if (conversationId) store.unregisterActiveConversation(conversationId);
    store.transitionJob(assignment.jobId, "FAILED", {
      transitionReason: "dispatch_failed",
    });
    return {
      status: "failed",
      text: "",
      artifacts: [],
      error: sanitizeText(err.message, {
        maxChars: 600,
        extraSecrets: [opts.token, opts.csrfToken].filter(Boolean),
      }).text,
    };
  }

  store.transitionJob(assignment.jobId, "CONVERSATION_CREATED", {
    conversationId,
    baselineStepIndex,
    initialEventCount,
    isFollowUp,
    transitionReason: isFollowUp ? "followup_dispatched" : "conversation_created",
  });
  store.transitionJob(assignment.jobId, "RUNNING", {
    conversationId,
    baselineStepIndex,
    initialEventCount,
    transitionReason: "awaiting_verified_completion",
  });

  return monitorVisibleConversation({
    opts,
    store,
    jobId: assignment.jobId,
    runId: assignment.runId,
    parentRunId: assignment.parentRunId,
    attempt: assignment.attempt,
    projectId,
    conversationId,
    baselineStepIndex,
    initialEventCount,
    isFollowUp,
    timeoutMs: assignment.timeoutMs,
    startedAt,
    recoveredAfterRestart: false,
    activeHandles,
    objective: assignment.objective,
    assignedWork: assignment.assignedWork,
  });
}
