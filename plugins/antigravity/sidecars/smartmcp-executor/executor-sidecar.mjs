#!/usr/bin/env node
/**
 * SmartMCP Managed Antigravity Sidecar Launcher.
 *
 * Runs inside Antigravity Desktop's managed sidecar runtime when explicitly
 * enabled under `~/.gemini/config/config.json`:
 *   "sidecars": {
 *     "smartmcp/smartmcp-executor": {
 *       "enabled": true,
 *       "projectId": "<your-project-uuid>"
 *     }
 *   }
 *
 * Zero plaintext secrets are stored inside plugin files. Configure credentials
 * via environment variables or a user-local file referenced by
 * `SMARTMCP_BRIDGE_ENV_FILE` (outside any Git repository).
 */

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SAFE_PROJECT_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const DEFAULT_REALPATH_SYNC = fs.realpathSync?.native ?? fs.realpathSync;

function resolveWithDeepestAncestorRealpath(resolved, pathImpl, realpathSync) {
  try {
    return realpathSync(resolved);
  } catch {
    const trailing = [];
    let current = resolved;
    while (true) {
      const parent = pathImpl.dirname(current);
      if (parent === current) {
        return resolved;
      }
      trailing.unshift(pathImpl.basename(current));
      current = parent;
      try {
        const realAncestor = realpathSync(current);
        return pathImpl.join(realAncestor, ...trailing);
      } catch {
        /* continue walking upward */
      }
    }
  }
}

export function normalizeMainPath(
  p,
  { platform = process.platform, realpathSync = undefined } = {},
) {
  if (typeof p !== "string" || !p) return "";
  const pathImpl =
    platform === "win32" ? path.win32 : platform === process.platform ? path : path.posix;
  let resolved = pathImpl.resolve(p);
  const effectiveRealpath =
    realpathSync !== undefined
      ? realpathSync
      : platform === process.platform
        ? DEFAULT_REALPATH_SYNC
        : null;
  if (typeof effectiveRealpath === "function") {
    resolved = resolveWithDeepestAncestorRealpath(resolved, pathImpl, effectiveRealpath);
  }
  if (platform === "darwin") {
    resolved = resolved.normalize("NFC");
  }
  return platform === "win32" || platform === "darwin" ? resolved.toLowerCase() : resolved;
}

export function resolveWorkspaceFromProject(projectId, projectsDirOverride = "") {
  if (typeof projectId !== "string") return "";
  const trimmed = projectId.trim();
  if (!SAFE_PROJECT_ID_RE.test(trimmed)) return "";
  try {
    const projectsDir = path.resolve(
      projectsDirOverride || path.join(os.homedir(), ".gemini", "config", "projects"),
    );
    const manifest = path.resolve(projectsDir, `${trimmed}.json`);
    const normProjectsDir = normalizeMainPath(projectsDir, { realpathSync: null });
    const normManifest = normalizeMainPath(manifest, { realpathSync: null });
    const prefix = normProjectsDir.endsWith(path.sep)
      ? normProjectsDir
      : `${normProjectsDir}${path.sep}`;
    if (!normManifest.startsWith(prefix)) return "";
    if (!fs.existsSync(manifest)) return "";
    if (!fs.lstatSync(manifest).isFile()) return "";
    const normRealProjectsDir = normalizeMainPath(projectsDir);
    const normRealManifest = normalizeMainPath(manifest);
    const realPrefix = normRealProjectsDir.endsWith(path.sep)
      ? normRealProjectsDir
      : `${normRealProjectsDir}${path.sep}`;
    if (!normRealManifest.startsWith(realPrefix)) return "";
    const parsed = JSON.parse(fs.readFileSync(manifest, "utf8"));
    const resources = parsed?.projectResources?.resources;
    if (!Array.isArray(resources)) return "";
    for (const res of resources) {
      const uri = res?.gitFolder?.folderUri || res?.localFolder?.folderUri || res?.folderUri;
      if (typeof uri === "string" && uri.startsWith("file://")) {
        const fsPath = fileURLToPath(uri);
        if (fsPath && fs.existsSync(fsPath)) return fsPath;
      }
    }
  } catch {
    /* ignore unreadable project manifest */
  }
  return "";
}

function readWindowsUserEnvVars(keys) {
  const out = {};
  if (process.platform !== "win32") return out;
  for (const key of keys) {
    try {
      const res = spawnSync("reg.exe", ["query", "HKCU\\Environment", "/v", key], {
        shell: false,
        windowsHide: true,
        encoding: "utf8",
        timeout: 2_000,
      });
      if (res.status !== 0 || !res.stdout) continue;
      for (const line of res.stdout.split(/\r?\n/)) {
        const m = line.match(/^\s*([A-Za-z0-9_]+)\s+REG_(?:EXPAND_)?SZ\s+(.+)$/);
        if (m && m[1].toUpperCase() === key.toUpperCase() && m[2].trim()) {
          out[key] = m[2].trim();
          break;
        }
      }
    } catch {
      /* ignore unavailable registry query */
    }
  }
  return out;
}

function parseEnvValue(rawVal) {
  if (!rawVal) return "";
  const first = rawVal[0];
  if (first === "'") {
    const closeIdx = rawVal.indexOf("'", 1);
    if (closeIdx !== -1) {
      const trailing = rawVal.slice(closeIdx + 1).trim();
      if (!trailing || trailing.startsWith("#")) {
        return rawVal.slice(1, closeIdx);
      }
    }
  }
  if (first === '"') {
    let out = "";
    for (let i = 1; i < rawVal.length; i += 1) {
      const ch = rawVal[i];
      if (ch === "\\" && i + 1 < rawVal.length) {
        const next = rawVal[i + 1];
        if (next === '"') {
          out += '"';
          i += 1;
          continue;
        }
        if (next === "\\") {
          out += "\\";
          i += 1;
          continue;
        }
        if (next === "n") {
          out += "\n";
          i += 1;
          continue;
        }
        if (next === "r") {
          out += "\r";
          i += 1;
          continue;
        }
        if (next === "t") {
          out += "\t";
          i += 1;
          continue;
        }
        out += ch;
        continue;
      }
      if (ch === '"') {
        const trailing = rawVal.slice(i + 1).trim();
        if (!trailing || trailing.startsWith("#")) {
          return out;
        }
        break;
      }
      out += ch;
    }
  }
  const commentMatch = rawVal.match(/(?:^|\s)#/);
  const withoutComment =
    commentMatch && commentMatch.index !== undefined ? rawVal.slice(0, commentMatch.index) : rawVal;
  return withoutComment.trim();
}

export function loadOptionalEnvFile(filePath, envObj = process.env) {
  const loaded = {};
  if (!filePath || !fs.existsSync(filePath)) return loaded;
  const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
  for (const line of raw.split(/\r?\n/)) {
    let trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    trimmed = trimmed.replace(/^export\s+/, "");
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    const val = parseEnvValue(trimmed.slice(eq + 1).trim());
    if (!(key in envObj)) {
      loaded[key] = val;
    }
  }
  return loaded;
}

export function resolveBridgeScript(env, sidecarDir = __dirname) {
  const candidates = [];
  if (env.SMARTMCP_BRIDGE_SCRIPT?.trim()) {
    candidates.push(path.resolve(env.SMARTMCP_BRIDGE_SCRIPT.trim()));
  }
  if (env.SMARTMCP_ANTIGRAVITY_CWD?.trim()) {
    candidates.push(
      path.resolve(
        env.SMARTMCP_ANTIGRAVITY_CWD.trim(),
        "scripts",
        "antigravity-executor-bridge.mjs",
      ),
    );
  }
  // Standalone bundled bridge runtime packaged with this plugin sidecar
  candidates.push(path.resolve(sidecarDir, "bundled-bridge", "antigravity-executor-bridge.mjs"));
  // Repo checkout relative fallback when running directly from repository
  candidates.push(
    path.resolve(sidecarDir, "..", "..", "..", "..", "scripts", "antigravity-executor-bridge.mjs"),
  );

  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function main() {
  const defaultLocalEnv = path.join(
    os.homedir(),
    ".gemini",
    "config",
    "sidecars",
    "smartmcp-executor.local.env",
  );
  const envFile = process.env.SMARTMCP_BRIDGE_ENV_FILE || defaultLocalEnv;
  const fileVars = loadOptionalEnvFile(envFile);
  const shouldQueryWinReg =
    process.env.SMARTMCP_DISABLE_WIN_REG_ENV !== "1" &&
    !process.env.SMARTMCP_BRIDGE_ENV_FILE &&
    !process.env.SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN &&
    !process.env.SMARTMCP_BRIDGE_TOKEN &&
    !fileVars.SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN &&
    !fileVars.SMARTMCP_BRIDGE_TOKEN;
  const winUserVars = shouldQueryWinReg
    ? readWindowsUserEnvVars([
        "SMARTMCP_GATEWAY_URL",
        "SMARTMCP_ANTIGRAVITY_AGENT_ID",
        "SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN",
        "SMARTMCP_AGENT_ID",
        "SMARTMCP_BRIDGE_TOKEN",
        "SMARTMCP_ANTIGRAVITY_CWD",
        "SMARTMCP_ANTIGRAVITY_PROJECT_ID",
        "SMARTMCP_ANTIGRAVITY_EXECUTION_MODE",
        "SMARTMCP_ANTIGRAVITY_ALLOWED_MODES",
        "SMARTMCP_ANTIGRAVITY_MAX_PERMISSION",
      ])
    : {};
  const childEnv = {
    ...winUserVars,
    ...fileVars,
    ...process.env,
    SMARTMCP_ANTIGRAVITY_EXECUTION_MODE:
      process.env.SMARTMCP_ANTIGRAVITY_EXECUTION_MODE ||
      fileVars.SMARTMCP_ANTIGRAVITY_EXECUTION_MODE ||
      winUserVars.SMARTMCP_ANTIGRAVITY_EXECUTION_MODE ||
      "visible",
    SMARTMCP_ANTIGRAVITY_ALLOWED_MODES:
      process.env.SMARTMCP_ANTIGRAVITY_ALLOWED_MODES ||
      fileVars.SMARTMCP_ANTIGRAVITY_ALLOWED_MODES ||
      winUserVars.SMARTMCP_ANTIGRAVITY_ALLOWED_MODES ||
      "visible,headless,automatic",
  };

  if (childEnv.ANTIGRAVITY_EXECUTABLE_DATA_DIR && !childEnv.SMARTMCP_ANTIGRAVITY_STATE_DIR) {
    childEnv.SMARTMCP_ANTIGRAVITY_STATE_DIR = childEnv.ANTIGRAVITY_EXECUTABLE_DATA_DIR;
  }
  if (!childEnv.SMARTMCP_ANTIGRAVITY_CWD) {
    const inferredCwd = resolveWorkspaceFromProject(
      childEnv.SMARTMCP_ANTIGRAVITY_PROJECT_ID || childEnv.ANTIGRAVITY_PROJECT_ID || "",
      childEnv.SMARTMCP_ANTIGRAVITY_PROJECTS_DIR || "",
    );
    if (inferredCwd) {
      childEnv.SMARTMCP_ANTIGRAVITY_CWD = inferredCwd;
    }
  }

  const token = childEnv.SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN || childEnv.SMARTMCP_BRIDGE_TOKEN || "";
  const agentId = childEnv.SMARTMCP_ANTIGRAVITY_AGENT_ID || childEnv.SMARTMCP_AGENT_ID || "";
  if (!token || !agentId) {
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        component: "smartmcp-executor-sidecar",
        event: "not_configured",
        message:
          "Set SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN and SMARTMCP_ANTIGRAVITY_AGENT_ID (via env or SMARTMCP_BRIDGE_ENV_FILE) before enabling the sidecar.",
      }),
    );
    // Exit 0 so Antigravity restart_policy=on-failure does not crash-loop an unconfigured sidecar.
    process.exit(0);
  }

  const bridgeScript = resolveBridgeScript(childEnv);
  if (!bridgeScript) {
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        component: "smartmcp-executor-sidecar",
        event: "bridge_script_missing",
        message:
          "Set SMARTMCP_BRIDGE_SCRIPT (or SMARTMCP_ANTIGRAVITY_CWD) to locate scripts/antigravity-executor-bridge.mjs.",
      }),
    );
    process.exit(0);
  }

  const child = spawn(process.execPath, [bridgeScript], {
    cwd: childEnv.SMARTMCP_ANTIGRAVITY_CWD || process.cwd(),
    env: childEnv,
    shell: false,
    windowsHide: true,
    stdio: "inherit",
  });

  const forward = (sig) => {
    try {
      child.kill(sig);
    } catch {
      /* ignore */
    }
  };
  process.on("SIGINT", () => forward("SIGINT"));
  process.on("SIGTERM", () => forward("SIGTERM"));

  child.on("close", (code) => {
    process.exit(code ?? 0);
  });
}

function isMainModule() {
  if (!process.argv[1]) return false;
  return normalizeMainPath(process.argv[1]) === normalizeMainPath(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  main();
}
