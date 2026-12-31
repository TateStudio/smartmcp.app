import fs from "node:fs";
import path from "node:path";

export function getTranscriptPaths(appDataDir, conversationId) {
  const logsDir = path.join(appDataDir, "brain", conversationId, ".system_generated", "logs");
  return {
    transcriptPath: path.join(logsDir, "transcript.jsonl"),
    transcriptFullPath: path.join(logsDir, "transcript_full.jsonl"),
    artifactDir: path.join(appDataDir, "brain", conversationId),
  };
}

function readJsonlLines(filePath) {
  if (!fs.existsSync(filePath)) return [];
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const out = [];
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        out.push(JSON.parse(line));
      } catch {
        /* ignore incomplete trailing line mid-write */
      }
    }
    return out;
  } catch {
    return [];
  }
}

function decodeTranscriptArgString(val) {
  if (typeof val !== "string") return "";
  const trimmed = val.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (typeof parsed === "string") return parsed;
    } catch {
      /* retain original string */
    }
  }
  return val;
}

export function getLatestStepIndex(appDataDir, conversationId) {
  const { transcriptPath } = getTranscriptPaths(appDataDir, conversationId);
  const steps = readJsonlLines(transcriptPath);
  let maxIdx = -1;
  for (const step of steps) {
    if (typeof step.step_index === "number" && step.step_index > maxIdx) {
      maxIdx = step.step_index;
    }
  }
  return maxIdx;
}

/**
 * Extracts bounded, structured execution evidence strictly from steps AFTER
 * `baselineStepIndex` for a bridge-owned Antigravity conversation.
 *
 * Uses `transcript.jsonl` (compact) and performs targeted lookup into
 * `transcript_full.jsonl` ONLY when a step declares `truncated_fields`.
 */
export function readConversationTurnEvidence({
  appDataDir,
  conversationId,
  baselineStepIndex = -1,
  jobId = "",
  runId = "",
  transcriptPathOverride = "",
}) {
  const defaults = getTranscriptPaths(appDataDir, conversationId);
  const transcriptPath = transcriptPathOverride || defaults.transcriptPath;
  const transcriptFullPath = path.join(path.dirname(transcriptPath), "transcript_full.jsonl");
  const steps = readJsonlLines(transcriptPath);

  let fullByIndex = null;
  const resolveFullStep = (step) => {
    if (!Array.isArray(step.truncated_fields) || step.truncated_fields.length === 0) {
      return step;
    }
    if (fullByIndex === null) {
      fullByIndex = new Map();
      for (const full of readJsonlLines(transcriptFullPath)) {
        if (typeof full.step_index === "number") {
          fullByIndex.set(full.step_index, full);
        }
      }
    }
    return fullByIndex.get(step.step_index) || step;
  };

  const turnSteps = steps.filter(
    (s) => typeof s.step_index !== "number" || s.step_index > baselineStepIndex,
  );

  const correlationTag = jobId && runId ? `[smartmcp:run=${runId}:job=${jobId}]` : "";
  const filesInspected = new Set();
  const filesChanged = new Set();
  const commandsExecuted = [];
  const artifactsProduced = new Set();
  const subagentInvocations = [];
  let ownerInterventionCount = 0;
  let sawDelegatedInput = false;
  let latestStepIndex = baselineStepIndex;
  let latestTimestampMs = 0;
  let finalResponse = "";
  let finalResponseStepIndex = -1;
  let hasActiveStep = false;
  let lastPlannerHasPendingTools = false;

  for (const rawStep of turnSteps) {
    const step = resolveFullStep(rawStep);
    if (typeof step.step_index === "number" && step.step_index > latestStepIndex) {
      latestStepIndex = step.step_index;
    }
    const ts = Date.parse(step.created_at || "");
    if (Number.isFinite(ts) && ts > latestTimestampMs) {
      latestTimestampMs = ts;
    }
    if (step.status && step.status !== "DONE") {
      hasActiveStep = true;
    }

    if (step.type === "USER_INPUT" || step.type === "SYSTEM_MESSAGE") {
      const content = typeof step.content === "string" ? step.content : "";
      if (correlationTag && content.includes(correlationTag)) {
        sawDelegatedInput = true;
      } else if (step.type === "USER_INPUT" && sawDelegatedInput) {
        // Any additional explicit user prompt after our delegated assignment is owner intervention.
        ownerInterventionCount += 1;
      }
      continue;
    }

    if (step.type === "PLANNER_RESPONSE") {
      const toolCalls = Array.isArray(step.tool_calls) ? step.tool_calls : [];
      lastPlannerHasPendingTools = toolCalls.length > 0 && step.status !== "DONE";

      for (const tc of toolCalls) {
        const name = tc?.name || "";
        let args = tc?.args;
        if (typeof args === "string") {
          try {
            args = JSON.parse(args);
          } catch {
            args = {};
          }
        }
        if (!args || typeof args !== "object") args = {};
        const argPath =
          decodeTranscriptArgString(args.Path) ||
          decodeTranscriptArgString(args.AbsolutePath) ||
          decodeTranscriptArgString(args.path) ||
          decodeTranscriptArgString(args.file_path) ||
          decodeTranscriptArgString(args.File) ||
          decodeTranscriptArgString(args.TargetFile) ||
          decodeTranscriptArgString(args.SearchPath) ||
          decodeTranscriptArgString(args.DirectoryPath) ||
          decodeTranscriptArgString(args.SearchDirectory);
        const argCmd =
          decodeTranscriptArgString(args.CommandLine) || decodeTranscriptArgString(args.command);
        if (
          (name === "read_file" ||
            name === "view_file" ||
            name === "view_file_outline" ||
            name === "view_code_item" ||
            name === "grep_search" ||
            name === "find_by_name" ||
            name === "list_dir") &&
          argPath
        ) {
          filesInspected.add(argPath);
        } else if (
          (name === "write_file" ||
            name === "edit_file" ||
            name === "write_to_file" ||
            name === "replace_file_content" ||
            name === "multi_replace_file_content") &&
          argPath
        ) {
          if (args.ArtifactMetadata) {
            artifactsProduced.add(argPath);
          } else {
            filesChanged.add(argPath);
          }
        } else if (name === "run_command" && argCmd) {
          commandsExecuted.push(argCmd);
        } else if (name === "invoke_subagent") {
          subagentInvocations.push({
            typeName: decodeTranscriptArgString(args.TypeName) || "subagent",
            role: decodeTranscriptArgString(args.Role) || "Subagent",
            workspace: decodeTranscriptArgString(args.Workspace) || "inherit",
            stepIndex: step.step_index ?? null,
          });
        }
      }

      if (typeof step.content === "string" && step.content.trim()) {
        finalResponse = step.content.trim();
        finalResponseStepIndex = step.step_index ?? latestStepIndex;
      }
    }
  }

  let fileMtimeMs = 0;
  if (fs.existsSync(transcriptPath)) {
    try {
      fileMtimeMs = fs.statSync(transcriptPath).mtimeMs;
    } catch {
      /* ignore stat race */
    }
  }

  const structuredResult = extractStructuredResultBlock(finalResponse);

  return {
    transcriptExists: fs.existsSync(transcriptPath),
    stepCount: turnSteps.length,
    latestStepIndex,
    latestTimestampMs: Math.max(latestTimestampMs, fileMtimeMs),
    hasFinalResponse: finalResponse.length > 0,
    finalResponse,
    finalResponseStepIndex,
    hasActiveStep,
    lastPlannerHasPendingTools,
    ownerIntervened: ownerInterventionCount > 0,
    ownerInterventionCount,
    filesInspected: [...filesInspected],
    filesChanged: [...filesChanged],
    commandsExecuted,
    artifactsProduced: [...artifactsProduced],
    subagentInvocations,
    structuredResult,
  };
}

/**
 * Extracts an optional structured JSON report emitted by the agent inside
 * `<smartmcp_result_json>...</smartmcp_result_json>` or a fenced
 * ` ```json smartmcp-result ` block. Never overrides observed transcript facts.
 */
export function extractStructuredResultBlock(rawText) {
  if (typeof rawText !== "string" || !rawText.trim()) return null;
  const xmlMatch = rawText.match(/<smartmcp_result_json>\s*([\s\S]*?)\s*<\/smartmcp_result_json>/i);
  const fenceMatch = rawText.match(/```json\s+smartmcp-result\s*\r?\n([\s\S]*?)\r?\n```/i);
  const candidate = xmlMatch?.[1] || fenceMatch?.[1];
  if (!candidate) return null;
  try {
    const parsed = JSON.parse(candidate);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const asArr = (v) =>
      Array.isArray(v) ? v.filter((x) => typeof x === "string" && x.trim()).slice(0, 20) : [];
    const testExitCodes = [];
    if (Array.isArray(parsed.testExitCodes)) {
      for (const item of parsed.testExitCodes.slice(0, 20)) {
        if (item && typeof item === "object" && typeof item.command === "string") {
          testExitCodes.push({
            command: item.command.slice(0, 160),
            exitCode: Number.isInteger(item.exitCode) ? item.exitCode : null,
          });
        }
      }
    }
    return {
      completedObjectives: asArr(parsed.completedObjectives),
      incompleteObjectives: asArr(parsed.incompleteObjectives),
      requiredOwnerDecisions: asArr(parsed.requiredOwnerDecisions),
      testExitCodes,
    };
  } catch {
    return null;
  }
}
