import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveProjectByWorkspaceOrId, validateGatewayUrl } from "./config.mjs";
import { parseAndValidateAssignment } from "./contract.mjs";
import { runHeadlessJob } from "./headless-adapter.mjs";
import { runInteractiveCliJob } from "./interactive-adapter.mjs";
import { sanitizeText } from "./sanitizer.mjs";
import { createStateStore, TERMINAL_STATES } from "./state-store.mjs";
import {
  checkVisibleCapability,
  monitorVisibleConversation,
  runVisibleJob,
} from "./visible-adapter.mjs";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function authHeaders(token, extra = {}) {
  return {
    Authorization: `Bearer ${token}`,
    ...extra,
  };
}

function defaultLogger(entry) {
  console.log(JSON.stringify(entry));
}

/**
 * Creates a controllable SmartMCP Outbound Bridge Relay runtime supporting
 * `headless`, `visible`, `interactive`, and `automatic` execution modes,
 * anti-duplication, restart reconciliation, bounded retries, and sanitized
 * structured observability (zero secrets or raw private prompts logged).
 */
export function createBridgeRuntime(rawOpts) {
  const opts = {
    heartbeatIntervalMs: 20_000,
    maxConcurrentJobs: 4,
    reconnectBaseMs: 1_000,
    reconnectMaxMs: 15_000,
    resultRetryBaseMs: 500,
    resultMaxAttempts: 4,
    executionMode: "headless",
    allowedModes: rawOpts.allowedModes || [rawOpts.executionMode || "headless"],
    model: "gemini-4-neon-high",
    mode: "auto",
    maxPermissionLevel: "workspace-write",
    ...rawOpts,
  };

  validateGatewayUrl(opts.gatewayUrl);
  const log = typeof opts.logger === "function" ? opts.logger : defaultLogger;
  const store = createStateStore(opts.stateDir);
  const activeHandles = new Map();
  const inFlightJobIds = new Set();

  let running = false;
  let hbTimer = null;
  let streamAbort = null;
  let loopPromise = null;
  let sseConnected = false;
  let lastHeartbeatAt = null;
  let lastError = null;
  const startedAtIso = new Date().toISOString();

  function writeHealthSnapshot() {
    try {
      const healthPath = path.join(store.rootDir, "health.json");
      const tmp = `${healthPath}.${process.pid}.tmp`;
      const payload = {
        schemaVersion: 1,
        pid: process.pid,
        startedAt: startedAtIso,
        updatedAt: new Date().toISOString(),
        running,
        sseConnected,
        lastHeartbeatAt,
        executionMode: opts.executionMode,
        allowedModes: opts.allowedModes,
        inFlightJobs: inFlightJobIds.size,
        activeJobIds: [...inFlightJobIds],
        lastError,
      };
      fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), "utf8");
      fs.renameSync(tmp, healthPath);
    } catch {
      /* never crash bridge on health snapshot write */
    }
  }

  const emitLog = (event, fields = {}) => {
    log({
      ts: new Date().toISOString(),
      component: "smartmcp-antigravity-bridge",
      event,
      agentId: opts.agentId,
      executionMode: opts.executionMode,
      ...fields,
    });
  };

  async function sendHeartbeat() {
    const url = `${opts.gatewayUrl}/v1/bridge/agents/${opts.agentId}/heartbeat`;
    const resp = await fetch(url, {
      method: "POST",
      headers: authHeaders(opts.token, { "Content-Type": "application/json" }),
      body: JSON.stringify({
        hostname: os.hostname(),
        adapterType: "bridge_acp",
        modelId: `agy --mode ${opts.mode} --model ${opts.model}`,
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!resp.ok) {
      const body = await resp.text().catch(() => "");
      throw new Error(`Heartbeat HTTP ${resp.status}: ${body.slice(0, 200)}`);
    }
    lastHeartbeatAt = new Date().toISOString();
    lastError = null;
    writeHealthSnapshot();
    return resp.json().catch(() => ({ ok: true }));
  }

  async function postJobResult(jobId, payload) {
    const url = `${opts.gatewayUrl}/v1/bridge/agents/${opts.agentId}/jobs/${jobId}/result`;
    const maxAttempts = Math.max(1, Number(opts.resultMaxAttempts) || 4);
    const baseDelay = Math.max(10, Number(opts.resultRetryBaseMs) || 500);

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        const resp = await fetch(url, {
          method: "POST",
          headers: authHeaders(opts.token, { "Content-Type": "application/json" }),
          body: JSON.stringify({
            status: payload.status || "failed",
            text: payload.text || "",
            artifacts: Array.isArray(payload.artifacts) ? payload.artifacts : [],
            error: payload.error ?? null,
          }),
          signal: AbortSignal.timeout(15_000),
        });
        if (resp.ok) {
          emitLog("result_posted", {
            jobId,
            status: payload.status,
            attempt,
            textChars: (payload.text || "").length,
          });
          return true;
        }
        const status = resp.status;
        emitLog("result_post_http_error", { jobId, httpStatus: status, attempt });
        if (status < 500 && status !== 429) {
          return false;
        }
      } catch (err) {
        emitLog("result_post_network_error", {
          jobId,
          attempt,
          error: sanitizeText(err.message, { maxChars: 200, extraSecrets: [opts.token] }).text,
        });
      }
      if (attempt < maxAttempts) {
        await sleep(baseDelay * 2 ** (attempt - 1));
      }
    }
    return false;
  }

  async function reconcilePendingJobs() {
    const pending = store.listNonTerminalJobs();
    for (const rec of pending) {
      if (rec.executionMode === "visible" && rec.conversationId) {
        emitLog("reconciling_visible_job", {
          jobId: rec.jobId,
          runId: rec.runId,
          conversationId: rec.conversationId,
          priorState: rec.state,
        });
        inFlightJobIds.add(rec.jobId);
        const startedAtMs = Date.parse(rec.startedAt || "") || Date.now();
        void monitorVisibleConversation({
          opts,
          store,
          jobId: rec.jobId,
          runId: rec.runId || rec.jobId,
          parentRunId: rec.parentRunId || null,
          attempt: rec.attempt || 1,
          projectId: rec.projectId || opts.projectId || "",
          conversationId: rec.conversationId,
          baselineStepIndex: typeof rec.baselineStepIndex === "number" ? rec.baselineStepIndex : -1,
          initialEventCount: typeof rec.initialEventCount === "number" ? rec.initialEventCount : 0,
          isFollowUp: Boolean(rec.isFollowUp),
          timeoutMs: rec.timeoutMs || 180_000,
          startedAt: startedAtMs,
          recoveredAfterRestart: true,
          activeHandles,
          objective: rec.objective || "",
          assignedWork: Array.isArray(rec.assignedWork) ? rec.assignedWork : [],
        })
          .then((res) => postJobResult(rec.jobId, res))
          .finally(() => {
            inFlightJobIds.delete(rec.jobId);
          });
      } else {
        emitLog("marking_interrupted_job", {
          jobId: rec.jobId,
          priorState: rec.state,
          executionMode: rec.executionMode,
        });
        const interruptedPayload = {
          status: "failed",
          text: "",
          artifacts: [],
          error: `Job ${rec.jobId} was interrupted by a bridge restart before completion (prior state: ${rec.state}).`,
        };
        store.transitionJob(rec.jobId, "INTERRUPTED", {
          cachedResult: interruptedPayload,
          transitionReason: "bridge_restarted",
        });
      }
    }
  }

  function selectExecutionMode(assignment) {
    if (assignment.executionMode !== "automatic") {
      return { mode: assignment.executionMode, fallbackReason: null };
    }
    const visCap = checkVisibleCapability(opts);
    if (visCap.ok && opts.allowedModes.includes("visible")) {
      return { mode: "visible", fallbackReason: null };
    }
    if (assignment.visibility === "required") {
      return {
        mode: "visible",
        fallbackReason: null,
        error: visCap.message || "VISIBLE_EXECUTION_UNAVAILABLE",
      };
    }
    if (opts.enableInteractiveTerminal && opts.allowedModes.includes("interactive")) {
      return {
        mode: "interactive",
        fallbackReason: visCap.code || "VISIBLE_EXECUTION_UNAVAILABLE",
      };
    }
    return {
      mode: "headless",
      fallbackReason: visCap.code || "VISIBLE_EXECUTION_UNAVAILABLE",
    };
  }

  async function executeJob(job) {
    const jobId = job.jobId;
    const runId = job.runId || jobId;

    // 1. Anti-duplication check
    if (inFlightJobIds.has(jobId)) {
      emitLog("duplicate_job_ignored", { jobId, runId });
      return;
    }
    const prior = store.getJob(jobId);
    if (prior) {
      if (!TERMINAL_STATES.has(prior.state)) {
        emitLog("duplicate_active_job_ignored", { jobId, runId, state: prior.state });
        return;
      }
      if (prior.cachedResult) {
        emitLog("duplicate_terminal_job_replayed", { jobId, runId, state: prior.state });
        await postJobResult(jobId, prior.cachedResult);
        return;
      }
    }

    if (inFlightJobIds.size >= opts.maxConcurrentJobs) {
      emitLog("job_rejected_busy", { jobId, inFlight: inFlightJobIds.size });
      await postJobResult(jobId, {
        status: "failed",
        text: "",
        artifacts: [],
        error: `Antigravity executor busy (max ${opts.maxConcurrentJobs} concurrent jobs)`,
      });
      return;
    }

    inFlightJobIds.add(jobId);
    store.upsertJob({
      jobId,
      runId,
      state: "RECEIVED",
      executionMode: opts.executionMode,
      workspaceCwd: opts.cwd,
    });

    try {
      store.transitionJob(jobId, "VALIDATING");

      const projLookup = resolveProjectByWorkspaceOrId({
        projectsDir: opts.projectsDir,
        cwd: opts.cwd,
        projectId: opts.projectId,
        projectName: opts.projectName,
      });

      const validated = parseAndValidateAssignment(job, {
        ...opts,
        projectId: projLookup.ok ? projLookup.project.id : opts.projectId,
        projectName: projLookup.ok ? projLookup.project.name : opts.projectName,
      });

      if (!validated.ok) {
        const failPayload = {
          status: "failed",
          text: "",
          artifacts: [],
          error: `${validated.code}: ${validated.message}`,
        };
        store.transitionJob(jobId, "FAILED", {
          transitionReason: validated.code,
          cachedResult: failPayload,
        });
        emitLog("job_validation_failed", { jobId, runId, code: validated.code });
        await postJobResult(jobId, failPayload);
        return;
      }

      const assignment = validated.assignment;
      const decision = selectExecutionMode(assignment);
      if (decision.error) {
        const failPayload = {
          status: "failed",
          text: "",
          artifacts: [],
          error: decision.error,
        };
        store.transitionJob(jobId, "FAILED", {
          transitionReason: "VISIBLE_EXECUTION_UNAVAILABLE",
          cachedResult: failPayload,
        });
        await postJobResult(jobId, failPayload);
        return;
      }

      emitLog("job_dispatching", {
        jobId,
        runId,
        selectedMode: decision.mode,
        fallbackReason: decision.fallbackReason,
        permissionLevel: assignment.permissionLevel,
        isFollowUp: Boolean(assignment.followUpConversationId),
      });

      let result;
      if (decision.mode === "visible") {
        result = await runVisibleJob(
          {
            ...opts,
            projectId: projLookup.ok ? projLookup.project.id : opts.projectId,
            projectName: projLookup.ok ? projLookup.project.name : opts.projectName,
          },
          job,
          store,
          activeHandles,
          assignment,
        );
      } else if (decision.mode === "interactive") {
        store.transitionJob(jobId, "RUNNING", { executionMode: "interactive" });
        result = await runInteractiveCliJob(opts, assignment, activeHandles);
        const terminal =
          result.status === "completed"
            ? "COMPLETED"
            : result.status === "canceled"
              ? "CANCELED"
              : "FAILED";
        store.transitionJob(jobId, terminal, { cachedResult: result });
      } else {
        store.transitionJob(jobId, "RUNNING", { executionMode: "headless" });
        result = await runHeadlessJob(opts, job, activeHandles, assignment);
        const terminal =
          result.status === "completed"
            ? "COMPLETED"
            : result.status === "canceled"
              ? "CANCELED"
              : "FAILED";
        store.transitionJob(jobId, terminal, { cachedResult: result });
      }

      emitLog("job_finished", {
        jobId,
        runId,
        selectedMode: decision.mode,
        status: result.status,
      });
      await postJobResult(jobId, result);
    } finally {
      inFlightJobIds.delete(jobId);
    }
  }

  function handleSseEvent(name, rawData) {
    if (name === "cancel") {
      try {
        const parsed = JSON.parse(rawData);
        const handle = activeHandles.get(parsed.jobId);
        if (handle) {
          emitLog("cancel_received", { jobId: parsed.jobId, mode: handle.mode });
          void handle.cancel("smartmcp_cancel_event");
        }
      } catch {
        /* ignore malformed cancel frame */
      }
      return;
    }

    if (name !== "job") return;
    let job;
    try {
      job = JSON.parse(rawData);
    } catch (err) {
      emitLog("invalid_job_json", { error: err.message });
      return;
    }
    if (!job?.jobId) return;
    void executeJob(job);
  }

  async function consumeSseOnce(signal) {
    const url = `${opts.gatewayUrl}/v1/bridge/agents/${opts.agentId}/stream`;
    const resp = await fetch(url, {
      method: "GET",
      headers: authHeaders(opts.token, { Accept: "text/event-stream" }),
      signal,
    });
    if (!resp.ok || !resp.body) {
      const body = await resp.text().catch(() => "");
      throw new Error(`SSE stream HTTP ${resp.status}: ${body.slice(0, 200)}`);
    }
    emitLog("sse_connected", { gatewayUrl: opts.gatewayUrl });
    sseConnected = true;
    lastError = null;
    writeHealthSnapshot();

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let eventName = "message";
    let dataLines = [];

    const dispatch = () => {
      if (dataLines.length === 0) {
        eventName = "message";
        return;
      }
      const rawData = dataLines.join("\n");
      const name = eventName;
      eventName = "message";
      dataLines = [];
      handleSseEvent(name, rawData);
    };

    try {
      while (running) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let nlIdx = buffer.indexOf("\n");
        while (nlIdx !== -1) {
          const line = buffer.slice(0, nlIdx).replace(/\r$/, "");
          buffer = buffer.slice(nlIdx + 1);
          if (line === "") {
            dispatch();
          } else if (line.startsWith(":")) {
            /* keepalive comment */
          } else if (line.startsWith("event:")) {
            eventName = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trimStart());
          }
          nlIdx = buffer.indexOf("\n");
        }
      }
    } finally {
      sseConnected = false;
      writeHealthSnapshot();
      try {
        reader.releaseLock();
      } catch {
        /* ignore */
      }
    }
  }

  return {
    store,
    opts,
    async start() {
      running = true;
      const hb = await sendHeartbeat();
      emitLog("bridge_started", {
        leaseTtlSec: hb.leaseTtlSec ?? null,
        allowedModes: opts.allowedModes,
        maxPermissionLevel: opts.maxPermissionLevel,
      });

      await reconcilePendingJobs();

      hbTimer = setInterval(() => {
        if (!running) return;
        sendHeartbeat().catch((err) => {
          emitLog("heartbeat_error", {
            error: sanitizeText(err.message, { maxChars: 200, extraSecrets: [opts.token] }).text,
          });
        });
      }, opts.heartbeatIntervalMs);
      hbTimer.unref();

      loopPromise = (async () => {
        let backoffMs = opts.reconnectBaseMs;
        while (running) {
          streamAbort = new AbortController();
          try {
            await consumeSseOnce(streamAbort.signal);
            backoffMs = opts.reconnectBaseMs;
          } catch (err) {
            if (!running) break;
            emitLog("sse_error", {
              error: sanitizeText(err.message, { maxChars: 200, extraSecrets: [opts.token] }).text,
              reconnectInMs: backoffMs,
            });
            await sleep(backoffMs);
            backoffMs = Math.min(opts.reconnectMaxMs, backoffMs * 2);
          }
        }
      })();
    },

    async stop() {
      running = false;
      sseConnected = false;
      writeHealthSnapshot();
      if (hbTimer) {
        clearInterval(hbTimer);
        hbTimer = null;
      }
      if (streamAbort) {
        streamAbort.abort();
        streamAbort = null;
      }
      for (const handle of activeHandles.values()) {
        try {
          await handle.cancel("bridge_shutdown");
        } catch {
          /* ignore */
        }
      }
      if (loopPromise) {
        await loopPromise.catch(() => {});
        loopPromise = null;
      }
    },
  };
}
