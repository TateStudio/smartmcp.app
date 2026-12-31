import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const VALID_EXECUTION_MODES = new Set(["headless", "visible", "interactive", "automatic"]);
export const VALID_CLI_MODES = new Set(["auto", "accept-edits", "plan"]);
export const VALID_PERMISSION_LEVELS = new Set(["read-only", "plan", "workspace-write"]);

export function validateGatewayUrl(raw) {
  const parsed = new URL(raw);
  if (parsed.protocol === "https:") return;
  if (
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "::1" ||
      parsed.hostname === "[::1]")
  ) {
    return;
  }
  throw new Error(`Refusing insecure gateway URL "${raw}" (must be https:// or local loopback)`);
}

const DEFAULT_REALPATH_SYNC = fs.realpathSync?.native ?? fs.realpathSync;

function isDefaultRealpathSync(fn) {
  return fn === DEFAULT_REALPATH_SYNC || fn === fs.realpathSync || fn === fs.realpathSync?.native;
}

function resolveWithDeepestAncestorRealpath(resolved, pathMod, realpathSync) {
  try {
    return realpathSync(resolved);
  } catch {
    // Walk up to the deepest existing ancestor so non-existent child paths under
    // macOS `/var` -> `/private/var` or symlinks inside a workspace resolve canonically.
    const trailing = [];
    let current = resolved;
    while (true) {
      const parent = pathMod.dirname(current);
      if (parent === current) {
        return resolved;
      }
      trailing.unshift(pathMod.basename(current));
      current = parent;
      try {
        const realAncestor = realpathSync(current);
        return pathMod.join(realAncestor, ...trailing);
      } catch {
        /* continue walking up to an existing ancestor */
      }
    }
  }
}

export function normalizeFsPath(
  rawPath,
  { platform = process.platform, realpathSync = DEFAULT_REALPATH_SYNC } = {},
) {
  const pathMod =
    platform !== process.platform ? (platform === "win32" ? path.win32 : path.posix) : path;
  let resolved = pathMod.resolve(rawPath);
  const canCallRealpath =
    typeof realpathSync === "function" &&
    (platform === process.platform || !isDefaultRealpathSync(realpathSync));
  if (canCallRealpath) {
    resolved = resolveWithDeepestAncestorRealpath(resolved, pathMod, realpathSync);
  }
  if (platform === "darwin") {
    resolved = resolved.normalize("NFC");
  }
  // Default macOS APFS is case-insensitive like Windows; Linux remains case-sensitive.
  return platform === "win32" || platform === "darwin" ? resolved.toLowerCase() : resolved;
}

export function fileUriToNormalizedPath(uri, opts = {}) {
  if (typeof uri !== "string" || !uri.startsWith("file://")) return null;
  const platform = opts?.platform ?? process.platform;
  try {
    let fsPath;
    if (platform === process.platform) {
      fsPath = fileURLToPath(uri);
    } else if (platform === "win32") {
      fsPath = fileURLToPath(uri, { windows: true });
    } else {
      fsPath = fileURLToPath(uri, { windows: false });
    }
    return normalizeFsPath(fsPath, opts);
  } catch {
    return null;
  }
}

export function isAgentApiWrapperExecutable(exe) {
  const base =
    String(exe || "")
      .trim()
      .split(/[/\\]/)
      .pop() || "";
  return /^agentapi(?:\.sh)?$/i.test(base);
}

export function buildAgentApiArgs(exe, prefixArgs = [], subArgs = []) {
  const prefix = Array.isArray(prefixArgs) ? prefixArgs : [];
  const sub = Array.isArray(subArgs) ? subArgs : [];
  return isAgentApiWrapperExecutable(exe) ? [...prefix, ...sub] : [...prefix, "agentapi", ...sub];
}

export function isUsableAgentApiExecutable(
  candidate,
  { existsSync = fs.existsSync, statSync, accessSync, platform = process.platform } = {},
) {
  const trimmed = typeof candidate === "string" ? candidate.trim() : "";
  if (!trimmed || !existsSync(trimmed)) return false;
  // Batch scripts cannot be spawned with `shell: false` on Windows and must never be selected.
  if (platform === "win32" && /\.(?:bat|cmd)$/i.test(trimmed)) return false;

  if (typeof statSync === "function") {
    try {
      if (!statSync(trimmed)?.isFile()) return false;
    } catch {
      return false;
    }
  } else if (existsSync === fs.existsSync && platform === process.platform) {
    try {
      if (!fs.statSync(trimmed).isFile()) return false;
    } catch {
      return false;
    }
  }

  if (typeof accessSync === "function") {
    try {
      accessSync(trimmed, fs.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  if (existsSync === fs.existsSync && platform !== "win32" && platform === process.platform) {
    try {
      fs.accessSync(trimmed, fs.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  return true;
}

const POSIX_LANGUAGE_SERVER_BASENAME_RE =
  /^language_server(?:_(?:macos|darwin|linux|arm64|x64|amd64)[A-Za-z0-9_-]*)?$/i;
const WIN_LANGUAGE_SERVER_BASENAME_RE =
  /^language_server(?:_(?:win|windows|x64|arm64)[A-Za-z0-9_-]*)?(?:\.exe)?$/i;
const POSIX_NON_EXEC_HEADS = new Set([
  "if",
  "elif",
  "then",
  "else",
  "fi",
  "for",
  "while",
  "until",
  "case",
  "esac",
  "echo",
  "printf",
  "test",
  "[",
  "[[",
  "dirname",
  "basename",
  "readlink",
  "export",
  "unset",
  "return",
  "exit",
  "cd",
  "set",
  "shift",
]);

function tokenizePosixCommandWords(line) {
  const words = [];
  let i = 0;
  const len = line.length;
  while (i < len) {
    while (i < len && (line[i] === " " || line[i] === "\t")) i += 1;
    if (i >= len) break;
    const ch = line[i];
    if (ch === "#" || ch === ";" || ch === "|" || ch === "&" || ch === "<" || ch === ">") {
      break;
    }
    let value = "";
    let hasExpansion = false;
    let started = false;
    while (i < len) {
      const c = line[i];
      if (
        c === " " ||
        c === "\t" ||
        c === ";" ||
        c === "|" ||
        c === "&" ||
        c === "<" ||
        c === ">"
      ) {
        break;
      }
      if (c === "#" && !started) {
        i = len;
        break;
      }
      started = true;
      if (c === "'") {
        i += 1;
        while (i < len && line[i] !== "'") {
          if (line[i] === "$" || line[i] === "`") hasExpansion = true;
          value += line[i];
          i += 1;
        }
        if (i < len && line[i] === "'") i += 1;
      } else if (c === '"') {
        i += 1;
        while (i < len && line[i] !== '"') {
          if (line[i] === "\\" && i + 1 < len) {
            const next = line[i + 1];
            if (next === '"' || next === "\\" || next === "$" || next === "`") {
              if (next === "$" || next === "`") hasExpansion = true;
              value += next;
              i += 2;
              continue;
            }
          }
          if (line[i] === "$" || line[i] === "`") hasExpansion = true;
          value += line[i];
          i += 1;
        }
        if (i < len && line[i] === '"') i += 1;
      } else if (c === "\\" && i + 1 < len) {
        value += line[i + 1];
        i += 2;
      } else {
        if (c === "$" || c === "`") hasExpansion = true;
        value += c;
        i += 1;
      }
    }
    if (started) {
      words.push({ value, hasExpansion });
    }
  }
  return words;
}

function isValidPosixLanguageServerPath(candidate) {
  if (!candidate || /[$`\r\n\0]/.test(candidate)) return false;
  if (!path.posix.isAbsolute(candidate)) return false;
  const segments = candidate.split("/");
  if (segments.includes("..")) return false;
  const base = path.posix.basename(candidate);
  return POSIX_LANGUAGE_SERVER_BASENAME_RE.test(base);
}

function extractPosixWrapperLanguageServerCandidates(scriptText) {
  const results = [];
  const seen = new Set();
  const addCandidate = (word) => {
    if (!word || word.hasExpansion) return;
    const candidate = word.value.trim();
    if (!isValidPosixLanguageServerPath(candidate) || seen.has(candidate)) return;
    seen.add(candidate);
    results.push(candidate);
  };

  const lines = String(scriptText || "").split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Assignment form: VAR="/abs/path/to/language_server"
    const assignMatch = trimmed.match(/^[A-Za-z_][A-Za-z0-9_]*=(.*)$/);
    if (assignMatch) {
      const rhsWords = tokenizePosixCommandWords(assignMatch[1]);
      if (rhsWords.length === 1) {
        addCandidate(rhsWords[0]);
      }
      continue;
    }

    const words = tokenizePosixCommandWords(trimmed);
    if (words.length === 0) continue;
    const head = words[0].value;
    if (POSIX_NON_EXEC_HEADS.has(head)) continue;

    if (head === "exec") {
      let idx = 1;
      while (idx < words.length) {
        const w = words[idx].value;
        if (w === "--") {
          idx += 1;
          break;
        }
        if (w === "-a") {
          idx += 2;
          continue;
        }
        if (/^-[lc]+$/.test(w)) {
          idx += 1;
          continue;
        }
        break;
      }
      if (idx < words.length) {
        addCandidate(words[idx]);
      }
      continue;
    }

    if (head.startsWith("/")) {
      addCandidate(words[0]);
    }
  }
  return results;
}

function extractWindowsBatLanguageServerCandidates(batText) {
  const results = [];
  const seen = new Set();
  const lines = String(batText || "").split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || /^::/.test(trimmed) || /^(?:@?rem|@?echo)\b/i.test(trimmed)) continue;
    const quoteRe = /"([^"\r\n]+)"/g;
    let match = quoteRe.exec(trimmed);
    while (match) {
      const candidate = (match[1] || "").trim();
      if (
        candidate &&
        !/[%!$`\r\n\0]/.test(candidate) &&
        path.win32.isAbsolute(candidate) &&
        !candidate.split(/[\\/]/).includes("..") &&
        !/\.(?:bat|cmd)$/i.test(candidate) &&
        WIN_LANGUAGE_SERVER_BASENAME_RE.test(path.win32.basename(candidate)) &&
        !seen.has(candidate)
      ) {
        seen.add(candidate);
        results.push(candidate);
      }
      match = quoteRe.exec(trimmed);
    }
  }
  return results;
}

/**
 * Resolves the native Antigravity `language_server` (or wrapper `agentapi`) binary
 * without going through Windows `.bat` / `cmd.exe` shell execution.
 */
export function resolveAgentApiExecutable({
  explicitExe = "",
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  home = os.homedir(),
  existsSync = fs.existsSync,
  readFileSync = fs.readFileSync,
  statSync,
  accessSync,
} = {}) {
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const candidates = [];
  if (explicitExe?.trim()) {
    candidates.push(explicitExe.trim());
  }
  if (env.ANTIGRAVITY_AGENTAPI_EXE?.trim()) {
    candidates.push(env.ANTIGRAVITY_AGENTAPI_EXE.trim());
  }

  // Parse target native binary from ~/.gemini/antigravity/bin/agentapi(.bat) if present
  if (platform === "win32") {
    const batPath = pathMod.join(home, ".gemini", "antigravity", "bin", "agentapi.bat");
    if (existsSync(batPath)) {
      try {
        const batText = readFileSync(batPath, "utf8");
        candidates.push(...extractWindowsBatLanguageServerCandidates(batText));
      } catch {
        /* ignore unreadable wrapper */
      }
    }
  } else {
    const wrapperPath = pathMod.join(home, ".gemini", "antigravity", "bin", "agentapi");
    if (existsSync(wrapperPath)) {
      try {
        const wrapperText = readFileSync(wrapperPath, "utf8");
        candidates.push(...extractPosixWrapperLanguageServerCandidates(wrapperText));
      } catch {
        /* ignore unreadable wrapper */
      }
    }
  }

  // Standard platform install paths
  if (platform === "win32") {
    if (env.LOCALAPPDATA) {
      candidates.push(
        pathMod.join(
          env.LOCALAPPDATA,
          "Programs",
          "antigravity",
          "resources",
          "bin",
          "language_server.exe",
        ),
      );
    }
  } else {
    if (platform === "darwin") {
      const primaryArch = arch === "arm64" ? "arm64" : "x64";
      const fallbackArch = arch === "arm64" ? "x64" : "arm64";
      const appRoots = [
        "/Applications/Antigravity.app",
        pathMod.join(home, "Applications", "Antigravity.app"),
      ];
      for (const appRoot of appRoots) {
        candidates.push(
          pathMod.join(appRoot, "Contents", "Resources", "bin", "language_server"),
          pathMod.join(
            appRoot,
            "Contents",
            "Resources",
            "app",
            "extensions",
            "antigravity",
            "bin",
            `language_server_macos_${primaryArch}`,
          ),
          pathMod.join(
            appRoot,
            "Contents",
            "Resources",
            "app",
            "extensions",
            "antigravity",
            "bin",
            `language_server_macos_${fallbackArch}`,
          ),
          pathMod.join(
            appRoot,
            "Contents",
            "Resources",
            "app",
            "extensions",
            "antigravity",
            "bin",
            "language_server_macos",
          ),
        );
      }
    }
    candidates.push(pathMod.join(home, ".gemini", "antigravity", "bin", "agentapi"));
  }

  for (const candidate of candidates) {
    if (isUsableAgentApiExecutable(candidate, { existsSync, statSync, accessSync, platform })) {
      return candidate;
    }
  }
  return "";
}

/**
 * Resolves the `agy` CLI binary, probing macOS GUI-safe locations where launchd
 * and Desktop sidecars do not inherit interactive shell PATH entries.
 */
export function resolveAgyBinary({
  explicitBin = "",
  env = process.env,
  ignoreEnv = false,
  platform = process.platform,
  home = os.homedir(),
  existsSync = fs.existsSync,
  statSync,
  accessSync,
} = {}) {
  const trimmedExplicit = explicitBin?.trim() || "";
  if (trimmedExplicit && trimmedExplicit !== "agy") {
    return trimmedExplicit;
  }
  const trimmedEnv = ignoreEnv ? "" : env.SMARTMCP_AGY_BIN?.trim() || "";
  if (trimmedEnv && trimmedEnv !== "agy") {
    return trimmedEnv;
  }
  if (platform === "darwin") {
    const candidates = [
      "/opt/homebrew/bin/agy",
      "/usr/local/bin/agy",
      path.posix.join(home, ".local", "bin", "agy"),
      "/Applications/Antigravity.app/Contents/Resources/bin/agy",
      "/Applications/Antigravity.app/Contents/Resources/app/bin/agy",
      path.posix.join(
        home,
        "Applications",
        "Antigravity.app",
        "Contents",
        "Resources",
        "bin",
        "agy",
      ),
      path.posix.join(
        home,
        "Applications",
        "Antigravity.app",
        "Contents",
        "Resources",
        "app",
        "bin",
        "agy",
      ),
    ];
    for (const candidate of candidates) {
      if (isUsableAgentApiExecutable(candidate, { existsSync, statSync, accessSync, platform })) {
        return candidate;
      }
    }
  }
  return trimmedExplicit || trimmedEnv || "agy";
}

export function isNormalizedPathWithin(childPath, folderPath, sep = path.sep) {
  if (childPath === folderPath) return true;
  const prefix = folderPath.endsWith(sep) ? folderPath : `${folderPath}${sep}`;
  return childPath.startsWith(prefix);
}

/**
 * Reads Antigravity project manifests from `~/.gemini/config/projects/*.json`
 * and resolves the authorized project by ID, name, or matching workspace folder URI.
 */
export function loadAntigravityProjects(projectsDir, opts = {}) {
  if (!projectsDir || !fs.existsSync(projectsDir)) return [];
  const entries = fs.readdirSync(projectsDir, { withFileTypes: true });
  const projects = [];
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    const fullPath = path.join(projectsDir, entry.name);
    try {
      const parsed = JSON.parse(fs.readFileSync(fullPath, "utf8"));
      if (!parsed || typeof parsed !== "object" || typeof parsed.id !== "string") continue;
      const resources = parsed.projectResources?.resources;
      const folderPaths = [];
      if (Array.isArray(resources)) {
        for (const res of resources) {
          const uri = res?.gitFolder?.folderUri || res?.localFolder?.folderUri || res?.folderUri;
          const norm = fileUriToNormalizedPath(uri, opts);
          if (norm) folderPaths.push(norm);
        }
      }
      projects.push({
        id: parsed.id,
        name: typeof parsed.name === "string" ? parsed.name : parsed.id,
        folderPaths,
        manifestPath: fullPath,
      });
    } catch {
      /* ignore malformed non-project JSON */
    }
  }
  return projects;
}

export function resolveProjectByWorkspaceOrId({
  projectsDir,
  cwd,
  projectId = "",
  projectName = "",
  platform = process.platform,
  realpathSync,
} = {}) {
  const pathOpts = realpathSync === undefined ? { platform } : { platform, realpathSync };
  const sep = platform === "win32" ? "\\" : "/";
  const projects = loadAntigravityProjects(projectsDir, pathOpts);
  const normCwd = normalizeFsPath(cwd, pathOpts);

  if (projectId?.trim()) {
    const match = projects.find((p) => p.id === projectId.trim());
    if (!match) {
      return {
        ok: false,
        code: "PROJECT_NOT_FOUND",
        message: `Antigravity project "${projectId.trim()}" was not found in ${projectsDir}`,
      };
    }
    if (
      match.folderPaths.length > 0 &&
      !match.folderPaths.some((fp) => isNormalizedPathWithin(normCwd, fp, sep))
    ) {
      return {
        ok: false,
        code: "PROJECT_WORKSPACE_MISMATCH",
        message: `Project "${match.id}" (${match.name}) does not include authorized workspace "${cwd}"`,
      };
    }
    return { ok: true, project: match };
  }

  if (projectName?.trim()) {
    const normalizeName = (value) =>
      (platform === "darwin" ? value.normalize("NFC") : value).toLowerCase();
    const target = normalizeName(projectName.trim());
    const match = projects.find((p) => normalizeName(p.name) === target);
    if (!match) {
      return {
        ok: false,
        code: "PROJECT_NOT_FOUND",
        message: `Antigravity project named "${projectName.trim()}" was not found in ${projectsDir}`,
      };
    }
    if (
      typeof cwd === "string" &&
      cwd.trim().length > 0 &&
      match.folderPaths.length > 0 &&
      !match.folderPaths.some((fp) => isNormalizedPathWithin(normCwd, fp, sep))
    ) {
      return {
        ok: false,
        code: "PROJECT_WORKSPACE_MISMATCH",
        message: `Project "${match.id}" (${match.name}) does not include authorized workspace "${cwd}"`,
      };
    }
    return { ok: true, project: match };
  }

  const byWorkspace = projects.find((p) =>
    p.folderPaths.some((fp) => isNormalizedPathWithin(normCwd, fp, sep)),
  );
  if (!byWorkspace) {
    return {
      ok: false,
      code: "PROJECT_NOT_FOUND",
      message: `No Antigravity project in ${projectsDir} maps to workspace "${cwd}"`,
    };
  }
  return { ok: true, project: byWorkspace };
}

export function parseAllowedModes(raw, fallbackMode) {
  if (!raw?.trim()) {
    if (fallbackMode === "automatic") {
      return ["headless", "visible", "interactive", "automatic"];
    }
    return [...new Set(["headless", fallbackMode])];
  }
  const parsed = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((m) => VALID_EXECUTION_MODES.has(m));
  return parsed.length > 0 ? [...new Set(parsed)] : ["headless"];
}

export function parseConfig(argv = [], env = process.env) {
  const home = os.homedir();
  const defaultAppDataDir =
    env.ANTIGRAVITY_APP_DATA_DIR || path.join(home, ".gemini", "antigravity");
  const defaultProjectsDir =
    env.SMARTMCP_ANTIGRAVITY_PROJECTS_DIR || path.join(home, ".gemini", "config", "projects");
  const defaultStateDir =
    env.SMARTMCP_ANTIGRAVITY_STATE_DIR ||
    env.ANTIGRAVITY_EXECUTABLE_DATA_DIR ||
    path.join(os.tmpdir(), "smartmcp-antigravity-bridge");

  const opts = {
    gatewayUrl: env.SMARTMCP_GATEWAY_URL || "https://smartmcp.app",
    agentId: env.SMARTMCP_ANTIGRAVITY_AGENT_ID || env.SMARTMCP_AGENT_ID || "",
    token: env.SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN || env.SMARTMCP_BRIDGE_TOKEN || "",
    model: env.SMARTMCP_ANTIGRAVITY_MODEL || "gemini-4-neon-high",
    modelExplicit: Boolean(env.SMARTMCP_ANTIGRAVITY_MODEL?.trim()),
    mode: env.SMARTMCP_ANTIGRAVITY_MODE || "auto",
    executionMode: (env.SMARTMCP_ANTIGRAVITY_EXECUTION_MODE || "headless").trim().toLowerCase(),
    allowedModesRaw: env.SMARTMCP_ANTIGRAVITY_ALLOWED_MODES || "",
    maxPermissionLevel: (env.SMARTMCP_ANTIGRAVITY_MAX_PERMISSION || "workspace-write")
      .trim()
      .toLowerCase(),
    cwd: env.SMARTMCP_ANTIGRAVITY_CWD || process.cwd(),
    agyBin: env.SMARTMCP_AGY_BIN || "agy",
    agentApiExe: env.SMARTMCP_ANTIGRAVITY_AGENTAPI_EXE || env.ANTIGRAVITY_AGENTAPI_EXE || "",
    projectId: env.SMARTMCP_ANTIGRAVITY_PROJECT_ID || env.ANTIGRAVITY_PROJECT_ID || "",
    projectName: env.SMARTMCP_ANTIGRAVITY_PROJECT_NAME || "",
    projectsDir: defaultProjectsDir,
    appDataDir: defaultAppDataDir,
    stateDir: defaultStateDir,
    lsAddress: env.ANTIGRAVITY_LS_ADDRESS || "",
    csrfToken: env.ANTIGRAVITY_CSRF_TOKEN || "",
    headlessFormat: (env.SMARTMCP_ANTIGRAVITY_HEADLESS_FORMAT || "text").trim().toLowerCase(),
    maxConcurrentJobs: Math.max(
      1,
      Math.min(8, Number(env.SMARTMCP_ANTIGRAVITY_MAX_CONCURRENT) || 4),
    ),
    heartbeatIntervalMs: 20_000,
    pollIntervalMs: Math.max(100, Number(env.SMARTMCP_ANTIGRAVITY_POLL_MS) || 200),
    quiescenceWindowMs: Math.max(500, Number(env.SMARTMCP_ANTIGRAVITY_QUIESCENCE_MS) || 4_000),
    cancelConfirmGraceMs: Math.max(500, Number(env.SMARTMCP_ANTIGRAVITY_CANCEL_GRACE_MS) || 3_000),
    enableInteractiveTerminal: env.SMARTMCP_ANTIGRAVITY_ENABLE_INTERACTIVE === "true",
    doctor: false,
    once: false,
  };

  let agyBinFromCli = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === "--gateway-url" && next) {
      opts.gatewayUrl = next;
      i += 1;
    } else if (arg === "--agent-id" && next) {
      opts.agentId = next;
      i += 1;
    } else if (arg === "--model" && next) {
      opts.model = next;
      opts.modelExplicit = true;
      i += 1;
    } else if (arg === "--mode" && next) {
      opts.mode = next;
      i += 1;
    } else if (arg === "--execution-mode" && next) {
      opts.executionMode = next.trim().toLowerCase();
      i += 1;
    } else if (arg === "--allowed-modes" && next) {
      opts.allowedModesRaw = next;
      i += 1;
    } else if (arg === "--max-permission" && next) {
      opts.maxPermissionLevel = next.trim().toLowerCase();
      i += 1;
    } else if (arg === "--cwd" && next) {
      opts.cwd = next;
      i += 1;
    } else if (arg === "--agy-bin" && next) {
      opts.agyBin = next;
      agyBinFromCli = true;
      i += 1;
    } else if (arg === "--agentapi-exe" && next) {
      opts.agentApiExe = next;
      i += 1;
    } else if (arg === "--project-id" && next) {
      opts.projectId = next;
      i += 1;
    } else if (arg === "--project-name" && next) {
      opts.projectName = next;
      i += 1;
    } else if (arg === "--projects-dir" && next) {
      opts.projectsDir = next;
      i += 1;
    } else if (arg === "--app-data-dir" && next) {
      opts.appDataDir = next;
      i += 1;
    } else if (arg === "--state-dir" && next) {
      opts.stateDir = next;
      i += 1;
    } else if (arg === "--headless-format" && next) {
      opts.headlessFormat = next.trim().toLowerCase();
      i += 1;
    } else if (arg === "--doctor" || arg === "--check") {
      opts.doctor = true;
    } else if (arg === "--once") {
      opts.once = true;
    }
  }

  opts.gatewayUrl = opts.gatewayUrl.trim().replace(/\/+$/, "");
  opts.agentId = opts.agentId.trim();
  opts.token = opts.token.trim();
  opts.cwd = path.resolve(opts.cwd);
  opts.stateDir = path.resolve(opts.stateDir);
  opts.appDataDir = path.resolve(opts.appDataDir);
  opts.projectsDir = path.resolve(opts.projectsDir);

  if (!VALID_EXECUTION_MODES.has(opts.executionMode)) {
    throw new Error(
      `Invalid executionMode "${opts.executionMode}" (must be headless | visible | interactive | automatic)`,
    );
  }
  if (!VALID_CLI_MODES.has(opts.mode)) {
    opts.mode = "auto";
  }
  if (!VALID_PERMISSION_LEVELS.has(opts.maxPermissionLevel)) {
    opts.maxPermissionLevel = "workspace-write";
  }
  opts.allowedModes = parseAllowedModes(opts.allowedModesRaw, opts.executionMode);
  opts.agyBin = resolveAgyBinary({
    explicitBin: opts.agyBin,
    env,
    ignoreEnv: agyBinFromCli,
  });
  opts.agentApiExe = resolveAgentApiExecutable({ explicitExe: opts.agentApiExe, env });
  return opts;
}
