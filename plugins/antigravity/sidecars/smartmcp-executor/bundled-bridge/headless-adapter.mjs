import { spawn } from "node:child_process";
import { buildLegacyHeadlessPrompt } from "./contract.mjs";
import { sanitizeText } from "./sanitizer.mjs";

function resolveModelFlag(opts, job) {
  const raw = typeof job.modelId === "string" ? job.modelId.trim() : "";
  if (raw && !raw.includes(" ")) return raw;
  const match = raw.match(/--model\s+([A-Za-z0-9._-]+)/);
  if (match?.[1]) return match[1];
  return opts.model || "gemini-4-neon-high";
}

function resolveModeFlag(opts, job) {
  const raw = typeof job.modelId === "string" ? job.modelId.trim() : "";
  const match = raw.match(/--mode\s+(auto|accept-edits|plan)/);
  if (match?.[1]) return match[1];
  if (opts.mode === "accept-edits" || opts.mode === "plan" || opts.mode === "auto") {
    return opts.mode;
  }
  return "auto";
}

function parseStreamJsonOutput(rawStdout) {
  const lines = rawStdout.split(/\r?\n/).filter((l) => l.trim().startsWith("{"));
  let conversationId = null;
  let finalResponse = "";
  let status = null;
  let error = null;
  const textChunks = [];
  const subagents = [];

  for (const line of lines) {
    try {
      const evt = JSON.parse(line);
      if (evt.conversation_id && !conversationId) {
        conversationId = evt.conversation_id;
      }
      if (evt.event === "step_update" && evt.step_update) {
        const su = evt.step_update;
        if (su.step_type === "agent_response" && typeof su.text_delta === "string") {
          textChunks.push(su.text_delta);
        }
        if (Array.isArray(su.subagent_info?.subagents)) {
          for (const sub of su.subagent_info.subagents) {
            subagents.push({
              conversationId: sub.conversation_id || null,
              role: sub.role || null,
              typeName: sub.type_name || null,
              status: "observed",
            });
          }
        }
      } else if (evt.event === "result" && evt.result) {
        conversationId = evt.result.conversation_id || conversationId;
        status = evt.result.status || null;
        if (typeof evt.result.response === "string") finalResponse = evt.result.response;
        if (typeof evt.result.error === "string" && evt.result.error.trim()) {
          error = evt.result.error.trim();
        }
      }
    } catch {
      /* ignore non-JSON diagnostic lines */
    }
  }

  return {
    conversationId,
    text: (finalResponse || textChunks.join("")).trim(),
    status,
    error,
    subagents,
  };
}

/**
 * Backward-compatible headless Antigravity CLI (`agy --print`) executor.
 * Preserves existing flags, hidden Windows execution, `shell: false`,
 * timeout enforcement, and clean process cancellation.
 */
export function runHeadlessJob(opts, job, activeHandles, assignment = null) {
  return new Promise((resolve) => {
    const prompt = buildLegacyHeadlessPrompt(job);
    const model = assignment?.model || resolveModelFlag(opts, job);
    const mode = assignment?.cliMode || resolveModeFlag(opts, job);
    const minTimeout = Number(opts.minTimeoutMs) || 5_000;
    const timeoutMs = Math.min(1_800_000, Math.max(minTimeout, Number(job.timeoutMs) || 180_000));
    const outputFormat = opts.headlessFormat === "stream-json" ? "stream-json" : "text";
    const startedAt = Date.now();
    const extraSecrets = [opts.token, opts.csrfToken].filter(Boolean);

    const args = [
      ...(Array.isArray(opts.agyPrefixArgs) ? opts.agyPrefixArgs : []),
      "--model",
      model,
      "--mode",
      mode,
      "--disable-slash-commands",
      "--output-format",
      outputFormat,
    ];
    if (assignment?.followUpConversationId) {
      args.push("--conversation", assignment.followUpConversationId);
    }
    args.push(`--print=${prompt}`);

    const child = spawn(opts.agyBin || "agy", args, {
      cwd: assignment?.workspaceCwd || opts.cwd,
      shell: false,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let settled = false;
    let cancelRequested = false;

    const finish = (payload) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      activeHandles.delete(job.jobId);
      resolve(payload);
    };

    activeHandles.set(job.jobId, {
      mode: "headless",
      cancel: async () => {
        cancelRequested = true;
        try {
          child.kill();
        } catch {
          /* already exited */
        }
        return { confirmed: true };
      },
    });

    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        /* already exited */
      }
      const cleanOut = sanitizeText(stdout.trim(), { extraSecrets });
      finish({
        status: "failed",
        text: cleanOut.text,
        artifacts: [],
        error: `Antigravity executor timed out after ${timeoutMs} ms`,
        durationMs: Date.now() - startedAt,
      });
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      finish({
        status: "failed",
        text: "",
        artifacts: [],
        error: `Failed to launch Antigravity CLI (${opts.agyBin || "agy"}): ${err.message}`,
        durationMs: Date.now() - startedAt,
      });
    });
    child.on("close", (code, signal) => {
      if (cancelRequested) {
        const cleanOut = sanitizeText(stdout.trim(), { extraSecrets });
        finish({
          status: "canceled",
          text: cleanOut.text || "Antigravity headless CLI execution canceled.",
          artifacts: [
            {
              type: "smartmcp.antigravity.execution_report.v1",
              jobId: job.jobId,
              runId: job.runId || job.jobId,
              executionMode: "headless",
              interface: "antigravity_cli_headless",
              lifecycleState: "CANCELED",
              completionSource: "cli_exit",
              cancellationConfirmed: true,
              durationMs: Date.now() - startedAt,
            },
          ],
          error: null,
          durationMs: Date.now() - startedAt,
        });
        return;
      }

      if (outputFormat === "stream-json") {
        const parsed = parseStreamJsonOutput(stdout);
        const clean = sanitizeText(parsed.text, { extraSecrets });
        const ok = code === 0 && (!parsed.status || parsed.status === "SUCCESS");
        finish({
          status: ok ? "completed" : "failed",
          text: clean.text || (ok ? "(completed with empty stdout)" : ""),
          artifacts: [
            {
              type: "smartmcp.antigravity.execution_report.v1",
              jobId: job.jobId,
              runId: job.runId || job.jobId,
              executionMode: "headless",
              interface: "antigravity_cli_headless",
              conversationId: parsed.conversationId,
              lifecycleState: ok ? "COMPLETED" : "FAILED",
              completionSource: "cli_stream_json",
              subagents: parsed.subagents,
              durationMs: Date.now() - startedAt,
            },
          ],
          error: ok
            ? null
            : sanitizeText(
                parsed.error ||
                  stderr.trim() ||
                  `exit code ${code ?? "null"} signal ${signal ?? "none"}`,
                { maxChars: 600, extraSecrets },
              ).text,
          durationMs: Date.now() - startedAt,
        });
        return;
      }

      const rawText = stdout.trim();
      const clean = sanitizeText(rawText, { extraSecrets });
      if (code === 0) {
        finish({
          status: "completed",
          text: clean.text || "(completed with empty stdout)",
          artifacts: [],
          error: null,
          durationMs: Date.now() - startedAt,
        });
      } else {
        const errDetail = stderr.trim() || `exit code ${code ?? "null"} signal ${signal ?? "none"}`;
        const cleanErr = sanitizeText(errDetail, { maxChars: 600, extraSecrets });
        finish({
          status: "failed",
          text: clean.text,
          artifacts: [],
          error: `Antigravity CLI failed: ${cleanErr.text}`,
          durationMs: Date.now() - startedAt,
        });
      }
    });
  });
}
