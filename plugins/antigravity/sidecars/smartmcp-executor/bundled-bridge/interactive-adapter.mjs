import { spawn } from "node:child_process";
import { formatVisibleAssignmentPrompt } from "./contract.mjs";
import { buildStructuredReport, sanitizeText } from "./sanitizer.mjs";

/**
 * Interactive CLI terminal adapter (`agy` streaming CLI surface).
 *
 * Explicitly identified as `interface: "antigravity_cli_terminal"` so callers
 * and owners NEVER confuse a CLI terminal session with a native Antigravity
 * Desktop App sidebar conversation (CLI and Desktop App store conversations
 * in separate app data directories: `~/.gemini/antigravity-cli` vs `~/.gemini/antigravity`).
 */
export function runInteractiveCliJob(opts, assignment, activeHandles) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const minTimeout = Number(opts.minTimeoutMs) || 5_000;
    const timeoutMs = Math.min(1_800_000, Math.max(minTimeout, assignment.timeoutMs || 180_000));
    const extraSecrets = [opts.token, opts.csrfToken].filter(Boolean);
    const prompt = formatVisibleAssignmentPrompt(assignment);

    const args = [
      ...(Array.isArray(opts.agyPrefixArgs) ? opts.agyPrefixArgs : []),
      "--model",
      assignment.model,
      "--mode",
      assignment.cliMode,
      "--output-format",
      "stream-json",
    ];
    if (assignment.projectId) {
      args.push("--project", assignment.projectId);
    }
    if (assignment.followUpConversationId) {
      args.push("--conversation", assignment.followUpConversationId);
    }
    args.push(`--print=${prompt}`);

    const child = spawn(opts.agyBin || "agy", args, {
      cwd: assignment.workspaceCwd,
      shell: false,
      windowsHide: false,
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
      activeHandles.delete(assignment.jobId);
      resolve(payload);
    };

    activeHandles.set(assignment.jobId, {
      mode: "interactive",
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
      const built = buildStructuredReport({
        jobId: assignment.jobId,
        runId: assignment.runId,
        parentRunId: assignment.parentRunId,
        attempt: assignment.attempt,
        executionMode: "interactive",
        interfaceName: "antigravity_cli_terminal",
        projectId: assignment.projectId || null,
        lifecycleState: "TIMED_OUT",
        completionSource: "cli_timeout",
        errors: [`Interactive CLI timed out after ${timeoutMs} ms`],
        limitations: [
          "Interactive CLI sessions run in ~/.gemini/antigravity-cli and do not appear in the Antigravity Desktop App sidebar.",
        ],
        durationMs: Date.now() - startedAt,
        extraSecrets,
      });
      finish({
        status: "failed",
        text: built.text,
        artifacts: [built.artifact],
        error: `Interactive CLI timed out after ${timeoutMs} ms`,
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
        error: `Failed to launch Antigravity interactive CLI (${opts.agyBin || "agy"}): ${err.message}`,
      });
    });
    child.on("close", (code) => {
      let conversationId = null;
      let responseText = "";
      let streamError = null;
      const subagents = [];

      for (const line of stdout.split(/\r?\n/)) {
        if (!line.trim().startsWith("{")) continue;
        try {
          const evt = JSON.parse(line);
          if (evt.conversation_id && !conversationId) conversationId = evt.conversation_id;
          if (
            evt.event === "step_update" &&
            Array.isArray(evt.step_update?.subagent_info?.subagents)
          ) {
            for (const sub of evt.step_update.subagent_info.subagents) {
              subagents.push({
                conversationId: sub.conversation_id || null,
                role: sub.role || null,
                typeName: sub.type_name || null,
                status: "observed",
              });
            }
          }
          if (evt.event === "result" && evt.result) {
            conversationId = evt.result.conversation_id || conversationId;
            responseText = evt.result.response || responseText;
            if (evt.result.error) streamError = evt.result.error;
          }
        } catch {
          /* ignore non-JSON line */
        }
      }

      if (cancelRequested) {
        const built = buildStructuredReport({
          jobId: assignment.jobId,
          runId: assignment.runId,
          parentRunId: assignment.parentRunId,
          attempt: assignment.attempt,
          executionMode: "interactive",
          interfaceName: "antigravity_cli_terminal",
          projectId: assignment.projectId || null,
          conversationId,
          lifecycleState: "CANCELED",
          completionSource: "cli_exit",
          cancellationConfirmed: true,
          subagents,
          durationMs: Date.now() - startedAt,
          extraSecrets,
        });
        finish({
          status: "canceled",
          text: built.text,
          artifacts: [built.artifact],
          error: null,
        });
        return;
      }

      const ok = code === 0 && !streamError;
      const built = buildStructuredReport({
        jobId: assignment.jobId,
        runId: assignment.runId,
        parentRunId: assignment.parentRunId,
        attempt: assignment.attempt,
        executionMode: "interactive",
        interfaceName: "antigravity_cli_terminal",
        projectId: assignment.projectId || null,
        conversationId,
        lifecycleState: ok ? "COMPLETED" : "FAILED",
        completionSource: "cli_stream_json",
        summary: responseText || stdout.trim(),
        subagents,
        errors: ok
          ? []
          : [
              sanitizeText(streamError || stderr.trim() || `exit code ${code}`, {
                maxChars: 400,
                extraSecrets,
              }).text,
            ],
        limitations: [
          "Executed in Antigravity CLI terminal surface (~/.gemini/antigravity-cli), not the Antigravity Desktop App sidebar.",
        ],
        durationMs: Date.now() - startedAt,
        extraSecrets,
      });
      finish({
        status: ok ? "completed" : "failed",
        text: built.text,
        artifacts: [built.artifact],
        error: ok ? null : built.artifact.errors[0] || `Interactive CLI exited with code ${code}`,
      });
    });
  });
}
