/**
 * Response DLP sanitization, invisible Unicode stripping, and output budgeting
 * for SmartMCP Antigravity Executor Bridge results.
 */

const SECRET_PATTERNS = [
  /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bsk-(?:proj|svcacct|ant(?:-[A-Za-z0-9]+)?|or-v1)-[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-[A-Za-z0-9]{40,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\blin_api_[A-Za-z0-9]{20,}\b/g,
  /\bsmcp_[0-9a-f]{16,}_[A-Za-z0-9_-]{16,}\b/g,
  /\bBearer\s+[A-Za-z0-9._-]{20,}\b/g,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
  /((?:api[_-]?key|client[_-]?secret|access[_-]?token|private[_-]?key|auth[_-]?token|csrf[_-]?token)["']?\s*[:=]\s*["']?)(?!\$|\{\{|<|REDACTED|YOUR_)[A-Za-z0-9._/+=-]{20,}(["']?)/gi,
];

// Strip zero-width, bidi override, and tag smuggling code points.
const INVISIBLE_SMUGGLING_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

export const DEFAULT_MAX_OUTPUT_CHARS = 64_000;

export function stripInvisibleUnicode(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(INVISIBLE_SMUGGLING_RE, "");
}

export function sanitizeText(raw, { maxChars = DEFAULT_MAX_OUTPUT_CHARS, extraSecrets = [] } = {}) {
  const input = typeof raw === "string" ? raw : String(raw ?? "");
  let text = stripInvisibleUnicode(input);
  let redacted = false;

  for (const secret of extraSecrets) {
    if (typeof secret === "string" && secret.length >= 8 && text.includes(secret)) {
      text = text.split(secret).join("[REDACTED]");
      redacted = true;
    }
  }

  for (const pattern of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    const next = text.replace(pattern, (...args) => {
      redacted = true;
      // Preserve key prefix for key=value assignment pattern (last regex)
      if (args.length >= 5 && typeof args[1] === "string" && typeof args[2] === "string") {
        return `${args[1]}[REDACTED]${args[2]}`;
      }
      return "[REDACTED]";
    });
    text = next;
  }

  let truncated = false;
  if (Number.isFinite(maxChars) && maxChars > 0 && text.length > maxChars) {
    const marker =
      maxChars <= 1024
        ? "...[truncated]"
        : "\n...[SmartMCP Antigravity bridge: output truncated to budget]";
    const cut = Math.max(0, maxChars - marker.length);
    text = `${text.slice(0, cut)}${marker}`;
    truncated = true;
  }

  return { text, redacted, truncated };
}

function sanitizeStringArrayDetailed(
  items,
  { maxItems = 50, maxItemChars = 240, extraSecrets = [] } = {},
) {
  if (!Array.isArray(items)) return { items: [], redacted: false, truncated: false };
  const out = [];
  let redacted = false;
  let truncated = items.length > maxItems;
  for (const item of items.slice(0, maxItems)) {
    const res = sanitizeText(String(item ?? ""), { maxChars: maxItemChars, extraSecrets });
    if (res.redacted) redacted = true;
    if (res.truncated) truncated = true;
    const trimmed = res.text.trim();
    if (trimmed) out.push(trimmed);
  }
  return { items: out, redacted, truncated };
}

export function sanitizeStringArray(
  items,
  { maxItems = 50, maxItemChars = 240, extraSecrets = [] } = {},
) {
  return sanitizeStringArrayDetailed(items, { maxItems, maxItemChars, extraSecrets }).items;
}

export function buildStructuredReport({
  jobId,
  runId,
  parentRunId = null,
  attempt = 1,
  executionMode,
  interfaceName,
  projectId = null,
  conversationId = null,
  isFollowUp = false,
  lifecycleState,
  completionSource,
  cancellationConfirmed = null,
  recoveredAfterRestart = false,
  ownerIntervened = false,
  ownerInterventionCount = 0,
  summary = "",
  subagents = [],
  filesInspected = [],
  filesChanged = [],
  commandsExecuted = [],
  artifactsProduced = [],
  completedObjectives = [],
  incompleteObjectives = [],
  requiredOwnerDecisions = [],
  testExitCodes = [],
  errors = [],
  warnings = [],
  limitations = [],
  durationMs = 0,
  extraSecrets = [],
}) {
  const cleanSummary = sanitizeText(summary, { maxChars: 24_000, extraSecrets });
  let anyRedacted = cleanSummary.redacted;
  let anyTruncated = cleanSummary.truncated;

  const rawSubagents = Array.isArray(subagents) ? subagents : [];
  if (rawSubagents.length > 24) anyTruncated = true;
  const cleanSubagents = rawSubagents.slice(0, 24).map((s) => {
    const roleRes = s.role ? sanitizeText(s.role, { maxChars: 120, extraSecrets }) : null;
    const typeRes = s.typeName ? sanitizeText(s.typeName, { maxChars: 80, extraSecrets }) : null;
    const errRes = s.error ? sanitizeText(s.error, { maxChars: 240, extraSecrets }) : null;
    for (const r of [roleRes, typeRes, errRes]) {
      if (r?.redacted) anyRedacted = true;
      if (r?.truncated) anyTruncated = true;
    }
    return {
      conversationId: s.conversationId || null,
      role: roleRes ? roleRes.text : null,
      typeName: typeRes ? typeRes.text : null,
      workspace: s.workspace || null,
      status: s.status || "unknown",
      error: errRes ? errRes.text : null,
    };
  });

  const cleanFilesInspected = sanitizeStringArrayDetailed(filesInspected, { extraSecrets });
  const cleanFilesChanged = sanitizeStringArrayDetailed(filesChanged, { extraSecrets });
  const cleanCommands = sanitizeStringArrayDetailed(commandsExecuted, {
    maxItemChars: 1000,
    extraSecrets,
  });
  const cleanArtifacts = sanitizeStringArrayDetailed(artifactsProduced, { extraSecrets });
  const cleanCompleted = sanitizeStringArrayDetailed(completedObjectives, {
    maxItemChars: 320,
    extraSecrets,
  });
  const cleanIncomplete = sanitizeStringArrayDetailed(incompleteObjectives, {
    maxItemChars: 320,
    extraSecrets,
  });
  const cleanDecisions = sanitizeStringArrayDetailed(requiredOwnerDecisions, {
    maxItemChars: 320,
    extraSecrets,
  });
  const cleanErrors = sanitizeStringArrayDetailed(errors, { maxItemChars: 400, extraSecrets });
  const cleanWarnings = sanitizeStringArrayDetailed(warnings, { maxItemChars: 400, extraSecrets });
  const cleanLimitations = sanitizeStringArrayDetailed(limitations, {
    maxItemChars: 400,
    extraSecrets,
  });
  for (const bag of [
    cleanFilesInspected,
    cleanFilesChanged,
    cleanCommands,
    cleanArtifacts,
    cleanCompleted,
    cleanIncomplete,
    cleanDecisions,
    cleanErrors,
    cleanWarnings,
    cleanLimitations,
  ]) {
    if (bag.redacted) anyRedacted = true;
    if (bag.truncated) anyTruncated = true;
  }

  const rawTestExitCodes = Array.isArray(testExitCodes) ? testExitCodes : [];
  if (rawTestExitCodes.length > 20) anyTruncated = true;
  const cleanTestExitCodes = rawTestExitCodes.slice(0, 20).map((t) => {
    const cmdRes = sanitizeText(t?.command || "", { maxChars: 240, extraSecrets });
    if (cmdRes.redacted) anyRedacted = true;
    if (cmdRes.truncated) anyTruncated = true;
    return {
      command: cmdRes.text,
      exitCode: Number.isInteger(t?.exitCode) ? t.exitCode : null,
    };
  });

  const report = {
    type: "smartmcp.antigravity.execution_report.v1",
    jobId,
    runId,
    parentRunId,
    attempt,
    executionMode,
    interface: interfaceName,
    projectId,
    conversationId,
    isFollowUp,
    lifecycleState,
    completionSource,
    cancellationConfirmed,
    recoveredAfterRestart,
    ownerIntervened,
    ownerInterventionCount,
    subagents: cleanSubagents,
    filesInspected: cleanFilesInspected.items,
    filesChanged: cleanFilesChanged.items,
    commandsExecuted: cleanCommands.items,
    artifactsProduced: cleanArtifacts.items,
    completedObjectives: cleanCompleted.items,
    incompleteObjectives: cleanIncomplete.items,
    requiredOwnerDecisions: cleanDecisions.items,
    testExitCodes: cleanTestExitCodes,
    errors: cleanErrors.items,
    warnings: cleanWarnings.items,
    limitations: cleanLimitations.items,
    durationMs: Math.max(0, Math.round(Number(durationMs) || 0)),
    redacted: anyRedacted,
    truncated: anyTruncated,
  };

  const lines = [
    `[SmartMCP Antigravity Executor | mode=${executionMode} | interface=${interfaceName} | state=${lifecycleState}]`,
    `Run: ${runId} | Job: ${jobId} | Attempt: ${attempt}`,
  ];
  if (conversationId) {
    lines.push(
      `Conversation: ${conversationId}${projectId ? ` | Project: ${projectId}` : ""}${isFollowUp ? " (follow-up)" : ""}`,
    );
  }
  lines.push(`Completion verification: ${completionSource} | Duration: ${report.durationMs} ms`);
  if (ownerIntervened) {
    lines.push(
      `Owner intervention: ${ownerInterventionCount} manual message(s) detected and preserved.`,
    );
  }
  if (cleanSubagents.length > 0) {
    const subSummary = cleanSubagents
      .map((s) => `${s.role || s.typeName || s.conversationId || "subagent"}=${s.status}`)
      .join(", ");
    lines.push(`Subagents (${cleanSubagents.length}): ${subSummary}`);
  }
  if (report.filesInspected.length > 0) {
    lines.push(
      `Files inspected (${report.filesInspected.length}): ${report.filesInspected.join(", ")}`,
    );
  }
  if (report.filesChanged.length > 0) {
    lines.push(`Files changed (${report.filesChanged.length}): ${report.filesChanged.join(", ")}`);
  }
  if (report.warnings.length > 0) {
    lines.push(`Warnings: ${report.warnings.join(" | ")}`);
  }
  if (report.errors.length > 0) {
    lines.push(`Errors: ${report.errors.join(" | ")}`);
  }
  if (cleanSummary.text.trim()) {
    lines.push("", cleanSummary.text.trim());
  }

  const finalBounded = sanitizeText(lines.join("\n"), {
    maxChars: DEFAULT_MAX_OUTPUT_CHARS,
    extraSecrets,
  });
  if (finalBounded.redacted) report.redacted = true;
  if (finalBounded.truncated) report.truncated = true;

  return {
    text: finalBounded.text,
    artifact: report,
  };
}
