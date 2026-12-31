import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  buildAgentApiArgs,
  isUsableAgentApiExecutable,
  resolveProjectByWorkspaceOrId,
  validateGatewayUrl,
} from "./config.mjs";

function checkBinaryVersion(bin, args) {
  try {
    const res = spawnSync(bin, args, {
      shell: false,
      windowsHide: true,
      encoding: "utf8",
      timeout: 5_000,
    });
    if (res.error) {
      return { ok: false, error: res.error.message };
    }
    return {
      ok: res.status === 0,
      status: res.status,
      stdout: (res.stdout || "").trim(),
      stderr: (res.stderr || "").trim(),
    };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

function checkHooksConfig(cwd) {
  const home = os.homedir();
  const candidates = [
    path.join(cwd, ".agents", "hooks.json"),
    path.join(home, ".gemini", "config", "hooks.json"),
  ];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
      for (const [name, def] of Object.entries(parsed || {})) {
        if (!def || typeof def !== "object") continue;
        const serialized = JSON.stringify(def);
        if (serialized.includes("antigravity-hook-reporter.mjs")) {
          const enabled = def.enabled !== false;
          return {
            found: true,
            enabled,
            file,
            hookName: name,
          };
        }
      }
    } catch {
      /* ignore malformed hooks file */
    }
  }
  return { found: false, enabled: false, file: null, hookName: null };
}

function checkSidecarConfig() {
  const configPath = path.join(os.homedir(), ".gemini", "config", "config.json");
  if (!fs.existsSync(configPath)) {
    return { found: false, enabled: false, projectId: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
    const sidecars = parsed?.sidecars || {};
    const entry = sidecars["smartmcp/smartmcp-executor"] || sidecars["smartmcp-executor"] || null;
    if (!entry || typeof entry !== "object") {
      return { found: false, enabled: false, projectId: null };
    }
    return {
      found: true,
      enabled: Boolean(entry.enabled),
      projectId: typeof entry.projectId === "string" ? entry.projectId : null,
    };
  } catch {
    return { found: false, enabled: false, projectId: null };
  }
}

function checkStateDirWritable(stateDir) {
  try {
    fs.mkdirSync(stateDir, { recursive: true });
    const probe = path.join(stateDir, `.doctor-probe-${process.pid}.tmp`);
    fs.writeFileSync(probe, "ok", "utf8");
    fs.unlinkSync(probe);
    return { ok: true, path: stateDir };
  } catch (err) {
    return { ok: false, path: stateDir, error: err.message };
  }
}

/**
 * Runs a read-only diagnostic check for SmartMCP × Antigravity visible execution.
 * Never prints secrets or modifies user configuration.
 */
export function runDoctor(opts) {
  const checks = [];

  // 1. Gateway URL validation
  try {
    validateGatewayUrl(opts.gatewayUrl);
    checks.push({
      id: "gateway_url",
      status: "pass",
      detail: `Gateway URL accepted (${opts.gatewayUrl})`,
    });
  } catch (err) {
    checks.push({ id: "gateway_url", status: "fail", detail: err.message });
  }

  // 2. Credentials presence (never reveals values)
  checks.push({
    id: "bridge_credentials",
    status: opts.token && opts.agentId ? "pass" : "warn",
    detail:
      opts.token && opts.agentId
        ? `Bridge agentId (${opts.agentId}) and token configured`
        : "SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN and/or SMARTMCP_ANTIGRAVITY_AGENT_ID not set in current shell",
  });

  // 3. Antigravity CLI (`agy`)
  const agyVer = checkBinaryVersion(opts.agyBin || "agy", ["--version"]);
  checks.push({
    id: "agy_cli",
    status: agyVer.ok ? "pass" : "warn",
    detail: agyVer.ok
      ? `Antigravity CLI available (v${agyVer.stdout})`
      : `Antigravity CLI check failed: ${agyVer.error || agyVer.stderr || "unavailable"}`,
  });

  // 4. Native language_server / agentapi executable
  const hasAgentApiExe = isUsableAgentApiExecutable(opts.agentApiExe);
  let agentApiHelpOk = false;
  if (hasAgentApiExe) {
    const help = checkBinaryVersion(
      opts.agentApiExe,
      buildAgentApiArgs(opts.agentApiExe, opts.agentApiPrefixArgs, ["--help"]),
    );
    agentApiHelpOk = help.ok || (help.stdout || "").includes("new-conversation");
  }
  checks.push({
    id: "agentapi_binary",
    status: hasAgentApiExe && agentApiHelpOk ? "pass" : "fail",
    detail:
      hasAgentApiExe && agentApiHelpOk
        ? `Native agentapi executable verified (${opts.agentApiExe})`
        : `Native agentapi executable unavailable (${opts.agentApiExe || "not found"})`,
  });

  // 5. Project resolution
  const proj = resolveProjectByWorkspaceOrId({
    projectsDir: opts.projectsDir,
    cwd: opts.cwd,
    projectId: opts.projectId,
    projectName: opts.projectName,
  });
  checks.push({
    id: "antigravity_project",
    status: proj.ok ? "pass" : "fail",
    detail: proj.ok
      ? `Resolved project "${proj.project.name}" (${proj.project.id}) for workspace ${opts.cwd}`
      : proj.message,
  });

  // 6. Opportunistic ConversationService env
  const hasConvSvc = Boolean(opts.lsAddress && opts.csrfToken);
  checks.push({
    id: "conversation_service_env",
    status: hasConvSvc ? "pass" : "warn",
    detail: hasConvSvc
      ? `ConversationService reachable at ${opts.lsAddress} (CSRF token present)`
      : "ANTIGRAVITY_LS_ADDRESS/ANTIGRAVITY_CSRF_TOKEN not set in this shell (optional enrichment; agentapi + Stop hook remain primary)",
  });

  // 7. Lifecycle hook config
  const hook = checkHooksConfig(opts.cwd);
  checks.push({
    id: "lifecycle_hook",
    status: hook.found && hook.enabled ? "pass" : "warn",
    detail:
      hook.found && hook.enabled
        ? `Completion hook "${hook.hookName}" enabled in ${hook.file}`
        : hook.found
          ? `Completion hook "${hook.hookName}" found in ${hook.file} but disabled (enabled: false)`
          : "Completion hook not installed yet (copy scripts/templates/antigravity-hooks.json to .agents/hooks.json and enable)",
  });

  // 8. Managed sidecar config
  const sidecar = checkSidecarConfig();
  checks.push({
    id: "managed_sidecar",
    status: sidecar.found && sidecar.enabled ? "pass" : "warn",
    detail:
      sidecar.found && sidecar.enabled
        ? `Managed sidecar enabled in ~/.gemini/config/config.json (projectId=${sidecar.projectId || "unset"})`
        : "Managed sidecar not yet enabled in ~/.gemini/config/config.json",
  });

  // 9. State directory writability
  const stateCheck = checkStateDirWritable(opts.stateDir);
  checks.push({
    id: "state_dir",
    status: stateCheck.ok ? "pass" : "fail",
    detail: stateCheck.ok
      ? `State directory writable (${stateCheck.path})`
      : `State directory not writable (${stateCheck.path}): ${stateCheck.error}`,
  });

  const hardFailures = checks.filter((c) => c.status === "fail");
  const readyForVisible = hardFailures.length === 0;
  return {
    ok: readyForVisible,
    readyForVisible,
    executionMode: opts.executionMode,
    allowedModes: opts.allowedModes,
    project: proj.ok ? { id: proj.project.id, name: proj.project.name } : null,
    checks,
  };
}
