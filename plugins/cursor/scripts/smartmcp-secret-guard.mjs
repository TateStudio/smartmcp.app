#!/usr/bin/env node
/**
 * SmartMCP Secret Guard (Cross-Harness PreToolUse Hook).
 * Supports Antigravity protojson (toolCall.args), Claude Code (tool_input),
 * OpenAI Codex, GitHub Copilot CLI (toolArgs), Cursor, and Qoder payloads.
 * High-confidence raw secrets block regardless of filename, payload size, or nesting depth;
 * generic heuristics (Bearer headers, generic API_KEY= assignments) stay scoped to config files
 * and shell commands writing to config files. Supports in-memory split-edit simulation and
 * streaming >512 KB inspection with Unicode escape decoding.
 * Always emits an explicit decision envelope (never bare {}) and enforces
 * a bounded open-stdin timeout with synchronous stdout flushing.
 */

import fs from "node:fs";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import zlib from "node:zlib";

const CONFIG_PATH_RE =
  /(?:^|[/\\])(?:\.?mcp(?:[_-]config|_settings)?\.jsonc?|claude_desktop_config\.jsonc?|cline_mcp_settings\.jsonc?|\.claude\.json|config\.json|config\.toml|config\.ya?ml|secrets\.ya?ml|secrets\.json|credentials\.json|\.aws[/\\]credentials|\.netrc|\.git-credentials|kubeconfig(?:\.ya?ml)?|\.kube[/\\]config|appsettings(?:\.[A-Za-z0-9._-]+)?\.json|local\.settings\.json|terraform\.tfstate(?:\.backup)?|\.docker[/\\]config\.json|docker[-_]compose(?:\.[A-Za-z0-9._-]+)?\.ya?ml|compose(?:\.[A-Za-z0-9._-]+)?\.ya?ml|wrangler\.toml|wrangler\.jsonc?|openclaw\.jsonc?|opencode\.jsonc?|cordis(?:\.patch)?\.yml|\.npmrc|\.pypirc|\.dev\.vars(?:\.[A-Za-z0-9._-]+)?|\.envrc|\.env(?:\.[A-Za-z0-9._-]+)?|[^/\\]+\.env|\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|zlogout|profile|kshrc)|config\.fish|(?:[A-Za-z0-9._-]*[_-])?profile\.ps1|[^/\\]+\.(?:jsonc|tfvars(?:\.json)?))$/i;
const SETTINGS_PATH_RE = /(?:^|[/\\])settings\.json$/i;

const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  /(?<![A-Za-z0-9])sk_(?:live|test)_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{16,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])rk_(?:live|test)_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{16,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])whsec_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{20,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin|ant(?:-[a-z]+[0-9]{1,3})?|or-v1)-(?!(?:[a-z]+[0-9]{1,3}-)?(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])sk-(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{40,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])gh[pousr]_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{20,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])github_pat_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])/,
  /(?<![A-Za-z0-9])glpat-(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])xox[baprs]-(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9-]{16,}(?![A-Za-z0-9-])/,
  /(?<![A-Za-z0-9])xapp-\d-[A-Za-z0-9]+-\d+-[A-Za-z0-9]{20,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])AIza(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[0-9A-Za-z_-]{30,}(?![0-9A-Za-z_-])/,
  /(?<![A-Za-z0-9])GOCSPX-(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])lin_api_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{16,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])npm_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{30,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])pypi-(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])sntrys_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_=-]{20,}/,
  /(?<![A-Za-z0-9])napi_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{20,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])re_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))(?:[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}|(?=[A-Za-z0-9]{16,}(?![A-Za-z0-9_]))(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{16,})(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])smcp_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])hf_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{24,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])hvs\.(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])sb_secret_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])SG\.(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])gsk_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{20,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])xai-(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9]{20,}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])polar_(?:oat|rst)_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])cf[ua]t_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9_-])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/,
  /PuTTY-User-Key-File-\d+:/,
  /(?<![A-Za-z0-9])v1\.0-[0-9a-f]{24}-[0-9a-f]{40,}(?![0-9a-f])/,
  /(?<![A-Za-z0-9])dop_v1_[0-9a-f]{64}(?![0-9a-f])/,
  /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/,
  /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d{16,22}\/[A-Za-z0-9_-]{50,}/,
  /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}/,
  /(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|valkeys?|amqps?):\/\/[^:\s/"']*:(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:password|pass|changeme|change_me)@)[^\s/"'@]{6,}@[^\s/"']+/i,
];

const CONFIG_SECRET_PATTERNS = [
  /(?<![A-Za-z0-9])Bearer\s+(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))[A-Za-z0-9._+/=-]{24,}(?![A-Za-z0-9._+/=-])/i,
  /(?:api[_-]?key|client[_-]?secret|access[_-]?token|private[_-]?key|auth[_-]?token|secret[_-]?access[_-]?key|jwt[_-]?secret|signing[_-]?secret|webhook[_-]?secret|session[_-]?secret|encryption[_-]?key|master[_-]?key|github[_-]?token|bot[_-]?token|refresh[_-]?token|secret[_-]?key|password|passwd|pwd|[_-](?:secret|token|password|passwd|pwd))(?:[\\`]?["'])?\s*[:=]\s*(?:&[A-Za-z0-9_-]+\s+)?(?:[\\`]?["'])?(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|change[_-]?me|localhost|https?:\/\/)[A-Za-z0-9._/+!@#$%^&*~=-]{18,}/i,
  /(?:\b(?:export|(?:typeset|declare|local|readonly)(?:\s+-[a-zA-Z]+){0,3})\s+|`?\$\{?env:)(?:[A-Za-z0-9_]*[_-])?(?:secret|api[_-]?key|token|password|passwd|pwd)\}?\s*=\s*(?:[\\`]?["'])?(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|change[_-]?me|localhost|https?:\/\/)[A-Za-z0-9._/+!@#$%^&*~=-]{18,}/i,
  /(?:api[_-]?key|client[_-]?secret|access[_-]?token|private[_-]?key|auth[_-]?token|secret[_-]?access[_-]?key|jwt[_-]?secret|signing[_-]?secret|webhook[_-]?secret|session[_-]?secret|encryption[_-]?key|master[_-]?key|github[_-]?token|bot[_-]?token|refresh[_-]?token|secret[_-]?key|password|passwd|pwd|[_-](?:secret|token|password))\s*:\s*(?:&[A-Za-z0-9_-]+\s+)?[|>][+-]?(?:[ \t]*\r?\n){1,3}[ \t]+(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|change[_-]?me|localhost|https?:\/\/)\S{16,}/i,
  /(?<![A-Za-z0-9])re_(?!(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,40}(?![A-Za-z0-9_-]))(?:[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}|(?=[A-Za-z0-9]{16,}(?![A-Za-z0-9_]))(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{16,})(?![A-Za-z0-9])/,
  /(?<![A-Za-z0-9])machine\s+\S+[\s\S]{0,160}?(?<![A-Za-z0-9])password\s+(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))\S{12,}/i,
];

const MAX_EDIT_SIMULATION_BYTES = 2_000_000;
const EDIT_CONTEXT_WINDOW_CHARS = 256;
const EDIT_TOOL_NAMES = new Set([
  "edit_file",
  "replace_file_content",
  "multi_replace_file_content",
  "edit",
  "multiedit",
  "notebookedit",
  "str_replace_editor",
  "str_replace",
  "strreplace",
  "str_replace_based_edit_tool",
  "apply_patch",
]);
const COMMAND_WRITE_OP_RE =
  /(?:>>?|\btee\b|\b(?:Set-Content|Add-Content|Out-File|Tee-Object|New-Item|Set-Item)\b|(?:^|[;|&({\n"']\s*|\|\s*)(?:sc|ac|ni|si)(?=\s)|::(?:WriteAllText|WriteAllLines|AppendAllText|AppendAllLines)\b|\b(?:writeFile|appendFile)(?:Sync)?\b|\.write(?:_text|_bytes|lines)?\(|\bsed\b[^\r\n;|&]*\s(?:-[a-z]*i|--in-place(?:=\S*)?)|\bg?awk\b[^\r\n;|&]*\s-i\s+inplace\b|\bdd\b[^\r\n;|&]*\bof=|\bperl\b[^\r\n;|&]*\s-[a-z]*i|\bruby\b[^\r\n;|&]*\s-[a-z]*i|\bfile\s*=\s*open\(|\bprint\s*\([^\r\n;]{0,512},\s*file\s*=|\|\s*(?:sudo\s+)?sponge\b|\|\s*(?:sudo\s+)?cp\b[^\r\n;|&]*\s(?:\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)\b|(?:base64\b[^\r\n;|&]{0,80}\s(?:-(?!-)[a-zA-Z]*[dD][a-zA-Z]*|--decode)|xxd\b[^\r\n;|&]{0,80}\s(?:-(?!-)[a-zA-Z]*r[a-zA-Z]*|--revert)|FromBase64String)[^\r\n]*>\s*|\bcat\s*<<)/i;
const COMMAND_CONFIG_FILE_RE =
  /(?:^|[\s"'`=/\\:(])(?:\.?mcp(?:[_-]config|_settings)?\.jsonc?|claude_desktop_config\.jsonc?|cline_mcp_settings\.jsonc?|\.claude\.json|config\.json|config\.toml|config\.ya?ml|secrets\.ya?ml|secrets\.json|credentials\.json|\.aws[/\\]credentials|\.netrc|\.git-credentials|kubeconfig(?:\.ya?ml)?|\.kube[/\\]config|appsettings(?:\.[A-Za-z0-9._-]+)?\.json|local\.settings\.json|terraform\.tfstate(?:\.backup)?|\.docker[/\\]config\.json|docker[-_]compose(?:\.[A-Za-z0-9._-]+)?\.ya?ml|compose(?:\.[A-Za-z0-9._-]+)?\.ya?ml|wrangler\.toml|wrangler\.jsonc?|openclaw\.jsonc?|opencode\.jsonc?|cordis(?:\.patch)?\.yml|\.npmrc|\.pypirc|\.dev\.vars(?:\.[A-Za-z0-9._-]+)?|\.envrc|\.env(?:\.[A-Za-z0-9._-]+)?|[^\s"'`/\\]+\.env|\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|zlogout|profile|kshrc)|config\.fish|(?:[A-Za-z0-9._-]*[_-])?profile\.ps1|\$PROFILE(?:\.[A-Za-z]+)?|\$\{PROFILE\}|settings\.json|[^\s"'`/\\]+\.(?:jsonc|tfvars(?:\.json)?))(?:(?::[^\s"'`;|&),/\\]+)|\.+)*(?=$|[\s"'`;|&),])/i;
const COMMAND_DECODE_HINT_RE =
  /(?:\bbase64\b[^\r\n;|&]{0,80}\s(?:-(?!-)[a-zA-Z]*[dD][a-zA-Z]*|--decode)\b|\bxxd\b[^\r\n;|&]{0,80}\s(?:-(?!-)[a-zA-Z]*r[a-zA-Z]*|--revert)\b|\bFromBase64String\b|\b(?:urlsafe_)?b64decode\b|\bdecodebytes\b|\batob\b|\bfromhex\s*\(|\bBuffer\.from\s*\([^)]*(?:base64|hex)|\b(?:gunzip|zcat|gzcat|gzip\b[^\r\n;|&]{0,80}\s(?:-(?!-)[a-zA-Z]*d[a-zA-Z]*|--(?:decompress|uncompress))|zlib\.decompress(?:obj)?|gunzipSync|inflate(?:Raw)?(?:Sync)?|createInflateRaw|DeflateStream|gzinflate)\b|\bopenssl\s+(?:enc|base64)\b|\bcertutil(?:\.exe)?\b[^\r\n;|&]{0,80}\s[-/]decode(?:hex)?\b|\bcodecs\.decode\b|\bBase64\.(?:strict_|urlsafe_)?decode64\b|\b(?:decode_base64|base64_decode)\b|(?:^|[\s"'(])(?:pwsh|powershell)(?:\.exe)?\b[^\r\n;|&]{0,160}\s-(?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)(?:[\s:]|$))/i;
const COMMAND_BASE32_HINT_RE = /\b(?:base32|b32(?:hex)?decode)\b/i;
const COMMAND_BASE85_HINT_RE = /\b(?:b85decode|a85decode|base85|ascii85)\b/i;
const COMMAND_URL_DECODE_HINT_RE =
  /\b(?:unquote(?:_plus)?|decodeURIComponent|decodeURI|UnescapeDataString|urldecode)\b/i;
const COMMAND_REV_HINT_RE = /\|\s*rev(?:\s|$|[;|&)"'\\])/i;
const COMMAND_TR_SPACE_HINT_RE =
  /\|\s*tr\s+(?:-[a-z]*d[a-z]*|--delete)\s+(?:'\s+'|"\s+"|'?\[(?::space:|:blank:)\]'?)/i;
const COMMAND_ROT13_HINT_RE =
  /(?:\btr\b[^\r\n;|&]*(?:n-za-m|n-z\]\[a-m)|\bcodecs\.(?:decode|encode)\b[^\r\n;|&]*['"]rot[_-]?13['"]|\bcodecs\.get(?:de|en)coder\s*\(\s*['"]rot[_-]?13['"])/i;
const COMMAND_HTTP_CLIENT_RE =
  /(?:^|[\s;|&({])(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|irm|iwr|http|xh)\b/i;
const AUTH_BEARER_HEADER_RE =
  /(?:Authorization\s*:\s*(?:Bearer\s+(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))[A-Za-z0-9._+/=-]{20,}(?![A-Za-z0-9._+/=-])|Basic\s+(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))[A-Za-z0-9+/=]{12,}(?![A-Za-z0-9+/=]))|(?:X-API-Key|Api-Key|X-Auth-Token|X-Secret-Key)\s*:\s*(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))[A-Za-z0-9._+/=-]{12,}(?![A-Za-z0-9._+/=-])|--oauth2-bearer(?:\s+|=)(?!\$|\{\{|<|\{env:|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))[A-Za-z0-9._+/=-]{20,}(?![A-Za-z0-9._+/=-]))/i;
const CLI_BASIC_USER_RE =
  /(?:^|[\s;|&({])(?:curl|wget)\b[^\r\n;|&]*\s(?:-u|--user)(?:=|\s+)['"]?[^:\s'"]+:(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:pass(?:word)?|changeme|secret|test)(?:['"\s]|$))[^\s'"]{8,}/i;
const CLI_GIT_CREDS_RE =
  /(?:^|[\s;|&({])git\s+(?:clone|fetch|pull|push|remote|ls-remote)\b[^\r\n;|&]*https?:\/\/[^:\s/"']+:(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))[^@\s"']{8,}@/i;
const CLI_DOCKER_ENV_SECRET_RE =
  /(?:^|[\s;|&({])(?:docker|podman)\b[^\r\n;|&]*\s(?:-e|--env)(?:=|\s+)['"]?(?:[A-Za-z0-9_]*?(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*)=(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|change[_-]?me)[^\s'"]{10,}/i;
const CLI_DOCKER_LOGIN_PASS_RE =
  /(?:^|[\s;|&({])(?:docker|podman)\s+login\b[^\r\n;|&]*\s(?:-p|--password)(?!-stdin)(?:=|\s+)['"]?(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:pass(?:word)?|changeme|change[_-]?me|secret|test)(?:['"\s]|$))[^\s'"]{8,}/i;
const CLI_WGET_PASS_RE =
  /(?:^|[\s;|&({])wget\b[^\r\n;|&]*\s--(?:(?:http|ftp|proxy)-)?password(?:=|\s+)['"]?(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:pass(?:word)?|changeme|change[_-]?me|secret|test)(?:['"\s]|$))[^\s'"]{8,}/i;
const CLI_NPM_AUTH_TOKEN_RE =
  /(?:^|[\s;|&({])(?:npm|pnpm)\s+config\s+set\b[^\r\n;|&]*?:?_authToken(?:=|\s+)['"]?(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|change[_-]?me)[^\s'"]{8,}/i;
const CLI_KUBECTL_SECRET_RE =
  /(?:^|[\s;|&({])(?:kubectl|oc)\b[^\r\n;|&]*\bcreate\s+secret\b[^\r\n;|&]*\s--from-literal(?:=|\s+)['"]?[^=\s'"]+=['"]?(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|change[_-]?me|localhost|https?:\/\/)[^\s'"]{8,}/i;
const CLI_SECURITY_KEYCHAIN_PASS_RE =
  /(?:^|[\s;|&({"'`])(?:\/usr\/bin\/)?security\s+add-(?:generic|internet)-password\b[^\r\n;|&]{0,256}\s-(?:w|X)(?:(?:\s+|=)(?!-?(?:[a-zA-Z]|-[a-z-]+)(?:['"\s]|$))['"]?(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:pass(?:word)?|changeme|change[_-]?me|secret|test)(?:['"\s]|$))[^\s'"]{8,}|"(?![;|&,})$]|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:pass(?:word)?|changeme|change[_-]?me|secret|test)")[^\s"]{8,}"|'(?![;|&,})$]|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:pass(?:word)?|changeme|change[_-]?me|secret|test)')[^\s']{8,}')/;
const CLI_DEFAULTS_WRITE_SECRET_RE =
  /(?:^|[\s;|&({"'`])(?:\/usr\/bin\/)?defaults\s+write\s+[^\s;|&]{1,128}\s+['"]?(?:[A-Za-z0-9._-]{0,64}[_-])?(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|id[_-]?token|private[_-]?key|secret[_-]?key|signing[_-]?secret|webhook[_-]?secret|session[_-]?secret|master[_-]?key|encryption[_-]?key|password|passwd|pwd)['"]?(?:\s+-(?:string|data))?\s+['"]?(?!\$|\{\{|<|\/|https?:\/\/|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9])))|(?:change[_-]?me|localhost|true|false)(?:['"\s]|$))[^\s'"]{12,}/i;
const BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
const BASE32_TOKEN_RE = /(?<![A-Za-z0-9])(?:[A-Z2-7]{16,}|[a-z2-7]{16,})={0,6}(?![A-Za-z0-9])/g;
const HEX_TOKEN_RE = /[A-Fa-f0-9]{32,}/g;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B85_ALPHABET =
  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
const B85_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < B85_ALPHABET.length; i++) B85_MAP[B85_ALPHABET.charCodeAt(i)] = i;
const MAX_DECODED_BYTES = 262_144;
const MAX_DECODE_CANDIDATES = 4096;
const MAX_ZLIB_OUTPUT_BYTES = 65_536;
const COMMAND_TOOL_NAMES = new Set([
  "run_command",
  "send_command_input",
  "run_shell_command",
  "run_terminal_cmd",
  "execute_command",
  "exec_command",
  "shell_command",
  "bash",
  "shell",
  "zsh",
  "powershell",
  "pwsh",
  "terminal",
]);
const PLAIN_IDENT_RE =
  /^(?:[a-z]+|[A-Z]+|[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+|[A-Z][A-Z0-9]*(?:[_-][A-Z0-9]+)+)$/;
const B64_MAGIC_PREFIX_RE = /^(?:eJ[wxyz]|eN[opqr]|eA[EFGH]|eF[4567]|H4sI)/;
const CLI_FLAG_RE = /^--?(?:[a-z0-9_-]+|[A-Z0-9_-]+)$/;
const KNOWN_PATH_PREFIX_RE =
  /^\/?(?:\.\.?\/)?(?:usr|bin|sbin|etc|var|opt|tmp|home|root|lib|lib64|dev|proc|sys|mnt|Users|Program|src|apps|packages|crates|services|docs|plugins|node_modules|scripts|infra|config|tests?|dist|build|target|public|assets)\//;
const ALL_MONO_CASE_PATH_RE =
  /^\/?(?:[a-z0-9_-]+(?:\/[a-z0-9_-]+)+|[A-Z0-9_-]+(?:\/[A-Z0-9_-]+)+)$/;
const COMMON_FILE_EXT_FOLLOW_RE =
  /^\.(?:tsx?|mjs|cjs|jsx?|jsonc?|mdx?|rs|py|ya?ml|toml|s?css|html?|svg|png|jpe?g|webp|gif|ico|txt|lock|sh|bash|zsh|ps1|sql|env|example|cfg|conf|ini|xml|csv|log|wasm|map)(?=$|[^A-Za-z0-9_])/i;
const NETRC_CMD_RE = /(?:^|[\s"'`=/\\])\.netrc(?:(?::[^\s"'`;|&),/\\]+)|\.+)*(?=$|[\s"'`;|&),])/i;
const GIT_CREDENTIALS_CMD_RE =
  /(?:^|[\s"'`=/\\])\.git-credentials(?:(?::[^\s"'`;|&),/\\]+)|\.+)*(?=$|[\s"'`;|&),])/i;

function isCommandToolPayload(evt, args, targetPath) {
  const rawName = String(
    evt?.toolCall?.name ?? evt?.tool_name ?? evt?.toolName ?? evt?.tool ?? evt?.name ?? "",
  )
    .trim()
    .toLowerCase();
  if (COMMAND_TOOL_NAMES.has(rawName)) {
    return true;
  }
  if (!args || typeof args !== "object") {
    return false;
  }
  if (
    Array.isArray(args.command) ||
    Array.isArray(args.cmd) ||
    typeof args.CommandLine === "string" ||
    typeof args.script === "string" ||
    (typeof args.command === "string" && args.command.length > 0) ||
    (typeof args.cmd === "string" && args.cmd.length > 0)
  ) {
    return true;
  }
  return targetPath.length === 0 && typeof args.Input === "string";
}

function deobfuscatePowerShellBackticks(text) {
  if (!text?.includes("`")) return text;
  return text.replace(/`([A-Za-z0-9_-])/g, "$1");
}

function rot13Decode(text) {
  return text.replace(/[A-Za-z]/g, (ch) => {
    const code = ch.charCodeAt(0);
    const base = code >= 97 ? 97 : 65;
    return String.fromCharCode(((code - base + 13) % 26) + base);
  });
}

function hasHighEntropyB64Segment(tok) {
  for (const seg of tok.split("/")) {
    if (seg.length >= 16 && /[A-Z]/.test(seg) && /[a-z]/.test(seg) && /[0-9]/.test(seg)) {
      return true;
    }
  }
  return false;
}

function isLikelyPathToken(text, startIdx, tok) {
  if (!tok) return true;
  if (B64_MAGIC_PREFIX_RE.test(tok)) return false;
  if (tok.includes("+") || tok.endsWith("=")) return false;
  if (CLI_FLAG_RE.test(tok)) return true;
  if (!tok.includes("/")) return false;
  if (ALL_MONO_CASE_PATH_RE.test(tok)) return true;
  if (hasHighEntropyB64Segment(tok)) return false;
  const tail = text.slice(startIdx + tok.length, startIdx + tok.length + 12);
  if (KNOWN_PATH_PREFIX_RE.test(tok) || COMMON_FILE_EXT_FOLLOW_RE.test(tail)) {
    return true;
  }
  return false;
}

function tryDecompressBuffer(buf) {
  if (!buf || buf.length < 6) return "";
  try {
    if (buf.length >= 10 && buf[0] === 0x1f && buf[1] === 0x8b) {
      return zlib.gunzipSync(buf, { maxOutputLength: MAX_ZLIB_OUTPUT_BYTES }).toString("utf8");
    }
    if (
      buf[0] === 0x78 &&
      (buf[1] === 0x9c || buf[1] === 0xda || buf[1] === 0x01 || buf[1] === 0x5e)
    ) {
      return zlib.inflateSync(buf, { maxOutputLength: MAX_ZLIB_OUTPUT_BYTES }).toString("utf8");
    }
  } catch {
    // Fall through to bounded raw-deflate check
  }
  try {
    const raw = zlib.inflateRawSync(buf, { maxOutputLength: MAX_ZLIB_OUTPUT_BYTES });
    if (raw.length > 0) {
      return raw.toString("utf8");
    }
  } catch {
    // Ignore malformed or non-compressed slices
  }
  return "";
}

function decodeBase32(tok) {
  const clean = tok.toUpperCase().replace(/=+$/, "");
  if (clean.length < 16 || clean.length > 4096) return null;
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return bytes.length > 0 ? Buffer.from(bytes) : null;
}

function decodeRfc1924Base85(tok) {
  if (!tok || tok.length < 16 || tok.length > 4096) return null;
  const padLen = (5 - (tok.length % 5)) % 5;
  const padded = tok + "~".repeat(padLen);
  const out = [];
  for (let i = 0; i < padded.length; i += 5) {
    let val = 0;
    for (let j = 0; j < 5; j++) {
      const code = padded.charCodeAt(i + j);
      const digit = code < 128 ? B85_MAP[code] : -1;
      if (digit < 0) return null;
      val = val * 85 + digit;
    }
    if (val > 0xffffffff) return null;
    out.push((val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff);
  }
  if (padLen > 0) out.length -= padLen;
  return out.length > 0 ? Buffer.from(out) : null;
}

function decodeAscii85(tok) {
  if (!tok) return null;
  let s = tok;
  if (s.startsWith("<~") && s.endsWith("~>")) s = s.slice(2, -2);
  if (s.length < 16 || s.length > 4096) return null;
  const out = [];
  let group = [];
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 122 && group.length === 0) {
      out.push(0, 0, 0, 0);
      continue;
    }
    if (code < 33 || code > 117) return null;
    group.push(code - 33);
    if (group.length === 5) {
      let val = 0;
      for (let j = 0; j < 5; j++) val = val * 85 + group[j];
      if (val > 0xffffffff) return null;
      out.push((val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff);
      group = [];
    }
  }
  if (group.length === 1) return null;
  if (group.length > 1) {
    const padLen = 5 - group.length;
    while (group.length < 5) group.push(84);
    let val = 0;
    for (let j = 0; j < 5; j++) val = val * 85 + group[j];
    if (val > 0xffffffff) return null;
    const tmp = [(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff];
    for (let j = 0; j < 4 - padLen; j++) out.push(tmp[j]);
  }
  return out.length > 0 ? Buffer.from(out) : null;
}

function decodeBase64Variants(tok, remainingBudget = MAX_DECODED_BYTES, depth = 0) {
  const out = [];
  let bytesDecoded = 0;
  let overflowed = false;
  try {
    const std = tok.replace(/-/g, "+").replace(/_/g, "/");
    const padded = std + "=".repeat((4 - (std.length % 4)) % 4);
    const buf = Buffer.from(padded, "base64");
    if (buf.length === 0) return { variants: out, bytesDecoded: 0, overflowed: false };
    bytesDecoded = buf.length;
    if (bytesDecoded > remainingBudget) {
      return { variants: out, bytesDecoded, overflowed: true };
    }
    const inflated = tryDecompressBuffer(buf);
    if (inflated) {
      out.push(inflated);
      bytesDecoded += Buffer.byteLength(inflated, "utf8");
      if (bytesDecoded > remainingBudget) {
        return { variants: out, bytesDecoded, overflowed: true };
      }
    }
    const utf8 = buf.toString("utf8");
    if (utf8) out.push(utf8);
    if (buf.length >= 4 && buf.length % 2 === 0) {
      let utf16 = buf.toString("utf16le").replace(/^\uFEFF/, "");
      let end = utf16.length;
      while (end > 0 && utf16.charCodeAt(end - 1) === 0) end--;
      if (end < utf16.length) utf16 = utf16.slice(0, end);
      if (utf16 && utf16 !== utf8) {
        let printable = 0;
        for (let i = 0; i < utf16.length; i++) {
          const c = utf16.charCodeAt(i);
          if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126)) printable++;
        }
        if (printable >= Math.ceil(utf16.length * 0.7)) {
          out.push(utf16);
        }
      }
    }
    if (depth === 0 && bytesDecoded < remainingBudget) {
      const pass1 = out.slice();
      const seenInner = new Set([tok]);
      let innerCount = 0;
      for (const variant of pass1) {
        if (bytesDecoded >= remainingBudget || innerCount >= 32) break;
        const innerRe = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
        for (const im of variant.matchAll(innerRe)) {
          const innerTok = im[0];
          const innerPos = im.index ?? 0;
          if (CLI_FLAG_RE.test(innerTok)) continue;
          const innerCands = [[innerTok, innerPos]];
          if (
            innerTok.length >= 17 &&
            (innerTok[0] === "/" ||
              innerTok[0] === "-" ||
              innerTok[0] === "_" ||
              innerTok[0] === "+")
          ) {
            innerCands.push([innerTok.slice(1), innerPos + 1]);
          }
          for (const [icand, icandPos] of innerCands) {
            if (
              icand.length > 4096 ||
              icand.length % 4 === 1 ||
              PLAIN_IDENT_RE.test(icand) ||
              isLikelyPathToken(variant, icandPos, icand) ||
              seenInner.has(icand)
            ) {
              continue;
            }
            seenInner.add(icand);
            if (++innerCount > 32) break;
            if (bytesDecoded >= remainingBudget) {
              overflowed = true;
              break;
            }
            const innerRes = decodeBase64Variants(icand, remainingBudget - bytesDecoded, 1);
            bytesDecoded += innerRes.bytesDecoded;
            if (innerRes.overflowed || bytesDecoded > remainingBudget) {
              overflowed = true;
              break;
            }
            for (const iv of innerRes.variants) {
              out.push(iv);
            }
          }
          if (overflowed || innerCount >= 32) break;
        }
        if (overflowed) break;
      }
    }
  } catch {
    // Ignore malformed base64 slice
  }
  return { variants: out, bytesDecoded, overflowed };
}

function hasCliInlineCredential(text) {
  if (!text) return false;
  const scrubbed = scrubPrefixedPlaceholders(text);
  return (
    CLI_BASIC_USER_RE.test(scrubbed) ||
    CLI_GIT_CREDS_RE.test(scrubbed) ||
    CLI_DOCKER_ENV_SECRET_RE.test(scrubbed) ||
    CLI_DOCKER_LOGIN_PASS_RE.test(scrubbed) ||
    CLI_WGET_PASS_RE.test(scrubbed) ||
    CLI_NPM_AUTH_TOKEN_RE.test(scrubbed) ||
    CLI_KUBECTL_SECRET_RE.test(scrubbed) ||
    CLI_SECURITY_KEYCHAIN_PASS_RE.test(scrubbed) ||
    CLI_DEFAULTS_WRITE_SECRET_RE.test(scrubbed)
  );
}

function decodeEncodedCommandBlobs(cmdText) {
  if (!cmdText) return { text: "", overflowed: false };
  const hasDecodeHint = COMMAND_DECODE_HINT_RE.test(cmdText);
  const hasBase32Hint = COMMAND_BASE32_HINT_RE.test(cmdText);
  const hasBase85Hint = COMMAND_BASE85_HINT_RE.test(cmdText);
  const hasUrlDecodeHint = COMMAND_URL_DECODE_HINT_RE.test(cmdText);
  const hasRevHint = COMMAND_REV_HINT_RE.test(cmdText);
  const hasTrSpaceHint = COMMAND_TR_SPACE_HINT_RE.test(cmdText);
  const hasRot13Hint = COMMAND_ROT13_HINT_RE.test(cmdText);
  if (
    !hasDecodeHint &&
    !hasBase32Hint &&
    !hasBase85Hint &&
    !hasUrlDecodeHint &&
    !hasRevHint &&
    !hasTrSpaceHint &&
    !hasRot13Hint
  ) {
    return { text: "", overflowed: false };
  }
  const decodedParts = [];
  let decodedBytes = 0;
  let candidateCount = 0;
  let overflowed = false;

  if (hasDecodeHint) {
    const seenHex = new Set();
    HEX_TOKEN_RE.lastIndex = 0;
    for (const m of cmdText.matchAll(HEX_TOKEN_RE)) {
      const tok = m[0];
      if (tok.length > 4096 || tok.length % 2 !== 0 || seenHex.has(tok)) continue;
      seenHex.add(tok);
      if (++candidateCount > MAX_DECODE_CANDIDATES || decodedBytes >= MAX_DECODED_BYTES) {
        overflowed = true;
        break;
      }
      try {
        const buf = Buffer.from(tok, "hex");
        decodedBytes += buf.length;
        const inflated = tryDecompressBuffer(buf);
        if (inflated) {
          decodedParts.push(inflated);
          decodedBytes += Buffer.byteLength(inflated, "utf8");
        }
        const decoded = buf.toString("utf8");
        if (decoded) decodedParts.push(decoded);
      } catch {
        // Ignore malformed hex slice
      }
    }
    if (!overflowed) {
      const seenB64 = new Set();
      BASE64_TOKEN_RE.lastIndex = 0;
      for (const m of cmdText.matchAll(BASE64_TOKEN_RE)) {
        const tok = m[0];
        const startIdx = m.index ?? 0;
        if (CLI_FLAG_RE.test(tok)) continue;
        const subCands = [[tok, startIdx]];
        if (
          tok.length >= 17 &&
          (tok[0] === "/" || tok[0] === "-" || tok[0] === "_" || tok[0] === "+")
        ) {
          subCands.push([tok.slice(1), startIdx + 1]);
        }
        for (const [cand, candPos] of subCands) {
          if (
            cand.length > 4096 ||
            cand.length % 4 === 1 ||
            PLAIN_IDENT_RE.test(cand) ||
            isLikelyPathToken(cmdText, candPos, cand) ||
            seenB64.has(cand)
          ) {
            continue;
          }
          seenB64.add(cand);
          if (++candidateCount > MAX_DECODE_CANDIDATES || decodedBytes >= MAX_DECODED_BYTES) {
            overflowed = true;
            break;
          }
          const res = decodeBase64Variants(cand, MAX_DECODED_BYTES - decodedBytes, 0);
          decodedBytes += res.bytesDecoded;
          if (res.overflowed) {
            overflowed = true;
            break;
          }
          for (const variant of res.variants) {
            decodedParts.push(variant);
          }
        }
        if (overflowed) break;
      }
    }
  }
  if (!overflowed && hasBase32Hint) {
    const seenB32 = new Set();
    BASE32_TOKEN_RE.lastIndex = 0;
    for (const m of cmdText.matchAll(BASE32_TOKEN_RE)) {
      const tok = m[0];
      if (tok.length > 4096 || seenB32.has(tok)) continue;
      seenB32.add(tok);
      if (++candidateCount > MAX_DECODE_CANDIDATES || decodedBytes >= MAX_DECODED_BYTES) {
        overflowed = true;
        break;
      }
      const buf = decodeBase32(tok);
      if (!buf) continue;
      decodedBytes += buf.length;
      const inflated = tryDecompressBuffer(buf);
      if (inflated) {
        decodedParts.push(inflated);
        decodedBytes += Buffer.byteLength(inflated, "utf8");
      }
      const decoded = buf.toString("utf8");
      if (decoded) decodedParts.push(decoded);
    }
  }
  if (!overflowed && hasBase85Hint) {
    const seenB85 = new Set();
    const b85Regexes = [
      /<~([\x21-\x75z]{16,4096})~>/g,
      /'((?:[^'\\\r\n]|\\.){16,4096})'/g,
      /"((?:[^"\\\r\n]|\\.){16,4096})"/g,
      /[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{20,4096}/g,
    ];
    for (let rIdx = 0; rIdx < b85Regexes.length && !overflowed; rIdx++) {
      const re = b85Regexes[rIdx];
      for (const m of cmdText.matchAll(re)) {
        let cand = rIdx === 0 ? `<~${m[1]}~>` : (m[1] ?? m[0] ?? "");
        if (rIdx === 1) cand = cand.replace(/\\(['\\])/g, "$1");
        if (rIdx === 2) cand = cand.replace(/\\(["\\])/g, "$1");
        if (!cand || cand.length > 4096 || seenB85.has(cand)) continue;
        seenB85.add(cand);
        const bufs = [];
        if (cand.startsWith("<~")) {
          const aBuf = decodeAscii85(cand);
          if (aBuf) bufs.push(aBuf);
        } else {
          const rBuf = decodeRfc1924Base85(cand);
          if (rBuf) bufs.push(rBuf);
          const aBuf = decodeAscii85(cand);
          if (aBuf) bufs.push(aBuf);
        }
        if (bufs.length === 0) continue;
        if (++candidateCount > MAX_DECODE_CANDIDATES || decodedBytes >= MAX_DECODED_BYTES) {
          overflowed = true;
          break;
        }
        for (const buf of bufs) {
          decodedBytes += buf.length;
          const inflated = tryDecompressBuffer(buf);
          if (inflated) {
            decodedParts.push(inflated);
            decodedBytes += Buffer.byteLength(inflated, "utf8");
          }
          const decoded = buf.toString("utf8");
          if (decoded) decodedParts.push(decoded);
        }
      }
    }
  }
  if (!overflowed && hasUrlDecodeHint) {
    const pct = decodePercentEncoding(cmdText.slice(0, MAX_DECODED_BYTES));
    if (pct) {
      decodedBytes += pct.length;
      decodedParts.push(pct);
    }
  }
  if (!overflowed && hasRevHint) {
    const seenRev = new Set();
    for (const m of cmdText.matchAll(
      /"([^"\r\n]{16,256})"|'([^'\r\n]{16,256})'|([A-Za-z0-9_./+=-]{20,256})/g,
    )) {
      const tok = m[1] ?? m[2] ?? m[3] ?? "";
      if (!tok || seenRev.has(tok)) continue;
      seenRev.add(tok);
      if (++candidateCount > MAX_DECODE_CANDIDATES || decodedBytes >= MAX_DECODED_BYTES) {
        overflowed = true;
        break;
      }
      decodedBytes += tok.length;
      decodedParts.push([...tok].reverse().join(""));
    }
  }
  if (!overflowed && hasTrSpaceHint) {
    let trCount = 0;
    for (const m of cmdText.matchAll(/"([^"\r\n]{16,512})"|'([^'\r\n]{16,512})'/g)) {
      if (++trCount > 64) break;
      const tok = m[1] ?? m[2] ?? "";
      if (tok.includes(" ")) {
        const collapsed = tok.replace(/\s+/g, "");
        decodedBytes += collapsed.length;
        decodedParts.push(collapsed);
      }
    }
  }
  if (!overflowed && hasRot13Hint) {
    const rotText = rot13Decode(cmdText.slice(0, MAX_DECODED_BYTES));
    decodedParts.push(rotText);
  }
  return { text: decodedParts.join("\n"), overflowed };
}

function hasCommandConfigSecret(text, cmdRef, deobfRef) {
  if (hasConfigSecret(text)) return true;
  if ((NETRC_CMD_RE.test(cmdRef) || NETRC_CMD_RE.test(deobfRef)) && NETRC_PASSWORD_RE.test(text)) {
    return true;
  }
  if (
    (GIT_CREDENTIALS_CMD_RE.test(cmdRef) || GIT_CREDENTIALS_CMD_RE.test(deobfRef)) &&
    GIT_CREDENTIALS_URL_RE.test(text)
  ) {
    return true;
  }
  return false;
}

function extractInlineCommandText(obj) {
  if (!obj || typeof obj !== "object") return "";
  const parts = [];
  for (const key of ["CommandLine", "Input", "command", "cmd", "script"]) {
    const val = obj[key];
    if (typeof val === "string" && val.length > 0) {
      parts.push(val);
    } else if (Array.isArray(val)) {
      const joined = val.filter((v) => typeof v === "string").join(" ");
      if (joined.length > 0) parts.push(joined);
    }
  }
  if (parts.length === 0) return "";
  for (const arrKey of ["args", "argv"]) {
    const val = obj[arrKey];
    if (Array.isArray(val)) {
      const joined = val.filter((v) => typeof v === "string").join(" ");
      if (joined.length > 0) parts.push(joined);
    } else if (typeof val === "string" && val.length > 0) {
      parts.push(val);
    }
  }
  return parts.join(" ");
}

function hasInlineCommandSecret(cmdText) {
  if (!cmdText) return false;
  const deobfCmd = deobfuscatePowerShellBackticks(cmdText);
  if (hasHighConfidenceSecret(cmdText, false)) return true;
  if (deobfCmd !== cmdText && hasHighConfidenceSecret(deobfCmd, false)) return true;
  const decodedRes = decodeEncodedCommandBlobs(deobfCmd);
  if (decodedRes.overflowed) return true;
  const decodedBlobs = decodedRes.text;
  if (decodedBlobs && hasHighConfidenceSecret(decodedBlobs, false)) return true;
  if (
    hasCliInlineCredential(cmdText) ||
    (deobfCmd !== cmdText && hasCliInlineCredential(deobfCmd)) ||
    (decodedBlobs && hasCliInlineCredential(decodedBlobs))
  ) {
    return true;
  }
  const hasHttpClient =
    COMMAND_HTTP_CLIENT_RE.test(cmdText) ||
    COMMAND_HTTP_CLIENT_RE.test(deobfCmd) ||
    (decodedBlobs && COMMAND_HTTP_CLIENT_RE.test(decodedBlobs));
  if (
    hasHttpClient &&
    (AUTH_BEARER_HEADER_RE.test(cmdText) ||
      (deobfCmd !== cmdText && AUTH_BEARER_HEADER_RE.test(deobfCmd)) ||
      (decodedBlobs && AUTH_BEARER_HEADER_RE.test(decodedBlobs)))
  ) {
    return true;
  }
  const hasWriteAndConfig =
    (COMMAND_WRITE_OP_RE.test(cmdText) ||
      COMMAND_WRITE_OP_RE.test(deobfCmd) ||
      (decodedBlobs && COMMAND_WRITE_OP_RE.test(decodedBlobs))) &&
    (COMMAND_CONFIG_FILE_RE.test(cmdText) ||
      COMMAND_CONFIG_FILE_RE.test(deobfCmd) ||
      (decodedBlobs && COMMAND_CONFIG_FILE_RE.test(decodedBlobs)));
  if (
    hasWriteAndConfig &&
    (hasCommandConfigSecret(cmdText, cmdText, deobfCmd) ||
      (deobfCmd !== cmdText && hasCommandConfigSecret(deobfCmd, cmdText, deobfCmd)) ||
      (decodedBlobs && hasCommandConfigSecret(decodedBlobs, decodedBlobs, deobfCmd)))
  ) {
    return true;
  }
  return false;
}
const STREAM_BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
const STREAM_TARGET_PATH_RE =
  /"(?:Path|path|file_path|filePath|filepath|filename|file|TargetFile|target_file|targetFile)"\s*:\s*"((?:[^"\\]|\\.)*)"/g;
const STREAM_CMD_FIELD_RE = /"(?:CommandLine|Input|command|cmd|script)"\s*:/g;
const STREAM_CMD_TOOL_RE =
  /"(?:name|tool_name|toolName|tool)"\s*:\s*"(?:run_command|send_command_input|run_shell_command|run_terminal_cmd|execute_command|exec_command|shell_command|bash|shell|zsh|powershell|pwsh|terminal)"/gi;

function scanStreamBase64Candidates(text) {
  let config = false;
  let overflowed = false;
  let bytesDecoded = 0;
  let count = 0;
  const seen = new Set();
  STREAM_BASE64_TOKEN_RE.lastIndex = 0;
  for (const m of text.matchAll(STREAM_BASE64_TOKEN_RE)) {
    const tok = m[0];
    const startIdx = m.index ?? 0;
    if (CLI_FLAG_RE.test(tok)) continue;
    const subCands = [[tok, startIdx]];
    if (
      tok.length >= 25 &&
      (tok[0] === "/" || tok[0] === "-" || tok[0] === "_" || tok[0] === "+")
    ) {
      subCands.push([tok.slice(1), startIdx + 1]);
    }
    for (const [cand, candPos] of subCands) {
      if (
        cand.length < 24 ||
        cand.length > 2048 ||
        cand.length % 4 === 1 ||
        PLAIN_IDENT_RE.test(cand) ||
        isLikelyPathToken(text, candPos, cand) ||
        seen.has(cand)
      ) {
        continue;
      }
      seen.add(cand);
      if (++count > MAX_DECODE_CANDIDATES || bytesDecoded >= MAX_DECODED_BYTES) {
        overflowed = true;
        break;
      }
      const res = decodeBase64Variants(cand, MAX_DECODED_BYTES - bytesDecoded, 0);
      bytesDecoded += res.bytesDecoded;
      if (res.overflowed) {
        overflowed = true;
        break;
      }
      for (const decoded of res.variants) {
        if (matchesHighConfidence(decoded, true)) {
          return { hard: true, config, overflowed };
        }
        if (!config && hasConfigSecret(decoded)) {
          config = true;
        }
      }
    }
    if (overflowed) break;
  }
  return { hard: false, config, overflowed };
}

function scanStreamHexAndRevCandidates(text) {
  let hexHard = false;
  let hexConfig = false;
  let revHard = false;
  let revConfig = false;
  let rot13Hard = false;
  let rot13Config = false;
  let overflowed = false;
  let bytesDecoded = 0;
  let count = 0;

  const seenHex = new Set();
  HEX_TOKEN_RE.lastIndex = 0;
  for (const m of text.matchAll(HEX_TOKEN_RE)) {
    const tok = m[0];
    if (tok.length > 2048 || tok.length % 2 !== 0 || seenHex.has(tok)) continue;
    seenHex.add(tok);
    if (++count > MAX_DECODE_CANDIDATES || bytesDecoded >= MAX_DECODED_BYTES) {
      overflowed = true;
      break;
    }
    try {
      const buf = Buffer.from(tok, "hex");
      bytesDecoded += buf.length;
      const inflated = tryDecompressBuffer(buf);
      const decoded = buf.toString("utf8");
      for (const cand of [inflated, decoded]) {
        if (!cand) continue;
        if (!hexHard && matchesHighConfidence(cand, true)) hexHard = true;
        if (!hexConfig && hasConfigSecret(cand)) hexConfig = true;
      }
      if (hexHard && hexConfig) break;
    } catch {
      // Ignore malformed hex slice
    }
  }

  const seenRev = new Set();
  for (const m of text.matchAll(/[A-Za-z0-9_./+=-]{20,256}/g)) {
    const tok = m[0];
    if (PLAIN_IDENT_RE.test(tok) || seenRev.has(tok)) continue;
    seenRev.add(tok);
    if (++count > MAX_DECODE_CANDIDATES || bytesDecoded >= MAX_DECODED_BYTES) {
      overflowed = true;
      break;
    }
    bytesDecoded += tok.length;
    const rev = [...tok].reverse().join("");
    if (!revHard && matchesHighConfidence(rev, true)) revHard = true;
    if (!revConfig && hasConfigSecret(rev)) revConfig = true;
    const rot = rot13Decode(tok);
    if (!rot13Hard && matchesHighConfidence(rot, true)) rot13Hard = true;
    if (!rot13Config && hasConfigSecret(rot)) rot13Config = true;
    if (revHard && revConfig && rot13Hard && rot13Config) break;
  }

  return { hexHard, hexConfig, revHard, revConfig, rot13Hard, rot13Config, overflowed };
}

function hasUnescapedRegexMatch(text, regex) {
  regex.lastIndex = 0;
  for (const m of text.matchAll(regex)) {
    if (!hasOddPrecedingBackslashes(text, m.index ?? 0)) {
      return true;
    }
  }
  return false;
}

function hasOddPrecedingBackslashes(str, idx) {
  let count = 0;
  for (let i = idx - 1; i >= 0 && str[i] === "\\"; i--) {
    count++;
  }
  return count % 2 === 1;
}

function decodeSafeUnicodeEscapes(text) {
  if (!text?.includes("\\u")) return text;
  return text.replace(/(?<!\\)((?:\\\\)*)\\u([0-9a-fA-F]{4})/g, (m, slashes, hex) => {
    const code = Number.parseInt(hex, 16);
    if (code === 0x22 || code === 0x5c) return m;
    return slashes + String.fromCharCode(code);
  });
}

const DENY_REASON =
  "SmartMCP Secret Guard: Detected a raw secret (API key, private key, or access token). Sign in with OAuth or store credentials in the SmartMCP Vault (https://smartmcp.app/catalog) instead of writing secrets into local files.";
const EDIT_PAYLOAD_TOO_LARGE_REASON =
  "SmartMCP Secret Guard: Blocked an oversized edit payload (> 2 MB) that exceeds the split-edit inspection limit and cannot be safely verified for secret assembly. Split the edit into smaller operations or store credentials in the SmartMCP Vault (https://smartmcp.app/catalog).";

function detectHost(evt) {
  if (evt && typeof evt === "object" && evt.toolCall && typeof evt.toolCall === "object") {
    return "antigravity";
  }
  if (process.env.COPILOT_PLUGIN_DATA) return "copilot";
  if (
    process.env.CURSOR_VERSION ||
    process.env.CURSOR_PROJECT_DIR ||
    process.env.CURSOR_PLUGIN_ROOT
  ) {
    return "cursor";
  }
  if (
    process.env.CLAUDE_PLUGIN_ROOT ||
    process.env.CODEX_PLUGIN_ROOT ||
    process.env.GROK_PLUGIN_ROOT ||
    process.env.CODEBUDDY_PLUGIN_ROOT ||
    process.env.QODER_SESSION_ID ||
    process.env.QODER_PLUGIN_ROOT
  ) {
    return "claude";
  }
  return "standard";
}

function detectHostFromRaw(rawText) {
  if (streamDetectedHost) {
    return streamDetectedHost;
  }
  if (/"toolCall"\s*:\s*\{/.test(rawText)) {
    return "antigravity";
  }
  return detectHost(null);
}

function buildAllowResponse(host) {
  if (host === "cursor") {
    return { decision: "allow", permission: "allow", continue: true };
  }
  if (host === "copilot") {
    return { decision: "allow", permissionDecision: "allow" };
  }
  return { decision: "allow" };
}

function buildDenyResponse(host, reason = DENY_REASON) {
  if (host === "cursor") {
    return {
      decision: "deny",
      permission: "deny",
      continue: false,
      reason,
      user_message: reason,
      agent_message: reason,
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reason,
      },
    };
  }
  if (host === "copilot") {
    return {
      decision: "deny",
      reason,
      permissionDecision: "deny",
      permissionDecisionReason: reason,
    };
  }
  if (host === "claude") {
    return {
      decision: "deny",
      reason,
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: reason,
      },
    };
  }
  return { decision: "deny", reason };
}

function extractToolName(evt) {
  if (!evt || typeof evt !== "object") return "";
  return String(
    evt.toolCall?.name ?? evt.tool_name ?? evt.toolName ?? evt.tool ?? evt.name ?? "",
  ).trim();
}

function extractArgs(evt) {
  if (!evt || typeof evt !== "object") return {};
  const candidate =
    evt.toolCall?.args ??
    evt.tool_input ??
    evt.toolArgs ??
    evt.arguments ??
    evt.input ??
    evt.params ??
    ((evt.tool || evt.tool_name || evt.toolName || evt.name) &&
    evt.args &&
    typeof evt.args === "object" &&
    !Array.isArray(evt.args)
      ? evt.args
      : undefined) ??
    evt;
  if (typeof candidate === "string") {
    try {
      const parsed = JSON.parse(candidate);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      return { raw: candidate };
    }
  }
  return candidate && typeof candidate === "object" ? candidate : {};
}

const MAX_TRAVERSAL_NODES = 10_000;
const MAX_SCANNABLE_CHARS = 1_000_000;
const DOCS_PATH_RE = /\.(?:md|mdx|rst)$/i;
const NETRC_PATH_RE = /(?:^|[/\\])\.netrc$/i;
const GIT_CREDENTIALS_PATH_RE = /(?:^|[/\\])\.git-credentials$/i;
const AWS_DOC_EXAMPLE_RE = /(?<![A-Za-z0-9])AKIA(?:IOSFODNN7EXAMPLE)(?![A-Za-z0-9])/g;
const PEM_HEADER_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/;
const PEM_BODY_RE =
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----[ \t]*(?:(?:\\r)?\\n|\r?\n)(?:[ \t]*(?:(?:\\r)?\\n|\r?\n)){0,8}(?:(?:[A-Za-z0-9-]+:[ \t]*[^\r\n]*\r?\n)+\r?\n)?[ \t]*[A-Za-z0-9+/=]{24,}/;
const PREFIXED_PLACEHOLDER_RE =
  /(?<![A-Za-z0-9])(?:(?:sk_(?:live|test)|rk_(?:live|test)|sk|rk|gh[pousr]|github_pat|glpat|xox[baprs]|smcp|whsec|lin_api|npm|pypi|sntrys|napi|re|hf|gsk|xai|sb_secret|polar_(?:oat|rst)|cf[ua]t|AIza|GOCSPX)(?:-[a-z0-9]+)*[_-]?)?(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9_-])))(?![A-Z0-9_-]*[0-9]{12,})[A-Z0-9_-]{0,48}(?![A-Za-z0-9_-])/g;
const NETRC_PASSWORD_RE =
  /(?<![A-Za-z0-9])password\s+(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))\S{12,}/i;
const GIT_CREDENTIALS_URL_RE =
  /https?:\/\/[^:\s/"']+:(?!\$|\{\{|<|(?:YOUR_|(?:REDACTED|PLACEHOLDER|EXAMPLE|DUMMY)(?:_|(?![A-Za-z0-9]))))[^@\s"']{8,}@/i;

function scrubPrefixedPlaceholders(text) {
  return text ? text.replace(PREFIXED_PLACEHOLDER_RE, "YOUR_PLACEHOLDER") : text;
}

function normalizeTargetPath(rawPath) {
  if (!rawPath) return "";
  const p = String(rawPath).trim();
  if (!p) return "";
  const lastSep = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  const dir = lastSep >= 0 ? p.slice(0, lastSep + 1) : "";
  let base = lastSep >= 0 ? p.slice(lastSep + 1) : p;
  if (!(lastSep === -1 && /^[A-Za-z]:$/.test(base))) {
    for (let i = 0; i < 4; i++) {
      const next = base.replace(/:[^/\\]*$/, "").replace(/[.\s]+$/, "");
      if (next === base) break;
      base = next;
    }
  }
  return dir + base;
}

function extractRawTargetPath(args) {
  if (!args || typeof args !== "object") return "";
  return String(
    args.Path ??
      args.path ??
      args.file_path ??
      args.filePath ??
      args.filepath ??
      args.filename ??
      args.file ??
      args.TargetFile ??
      args.target_file ??
      args.targetFile ??
      "",
  ).trim();
}

function extractTargetPath(args) {
  return normalizeTargetPath(extractRawTargetPath(args));
}

function normalizeRawWindowOnce(text) {
  return text.replace(
    /\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([01][0-7]{2})|([nrt"\\/]))/g,
    (full, uBraceHex, uHex, xHex, octStr, esc) => {
      if (uBraceHex) {
        const cp = Number.parseInt(uBraceHex, 16);
        if (cp >= 0 && cp <= 0x10ffff) {
          try {
            return String.fromCodePoint(cp);
          } catch {
            return full;
          }
        }
        return full;
      }
      if (uHex) return String.fromCharCode(Number.parseInt(uHex, 16));
      if (xHex) return String.fromCharCode(Number.parseInt(xHex, 16));
      if (octStr) {
        const code = Number.parseInt(octStr, 8);
        if (code >= 32 && code <= 126) return String.fromCharCode(code);
        return full;
      }
      if (esc === "n" || esc === "r") return "\n";
      if (esc === "t") return " ";
      return esc;
    },
  );
}

function normalizeRawWindow(text, maxPasses = 6) {
  if (!text?.includes("\\")) return text;
  let current = text;
  for (let pass = 0; pass < maxPasses; pass++) {
    const next = normalizeRawWindowOnce(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

const PERCENT_HEX_RE = /%([0-9a-fA-F]{2})/;
const PERCENT_HEX_GLOBAL_RE = /%([0-9a-fA-F]{2})/g;

function decodePercentEncoding(text) {
  if (!text?.includes("%") || !PERCENT_HEX_RE.test(text)) return "";
  let current = text;
  for (let pass = 0; pass < 2; pass++) {
    const next = current.replace(PERCENT_HEX_GLOBAL_RE, (full, hex) => {
      const code = Number.parseInt(hex, 16);
      if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
        return String.fromCharCode(code);
      }
      return full;
    });
    if (next === current) break;
    current = next;
  }
  return current === text ? "" : current;
}

function decodeAnsiCQuotedBody(body) {
  return body.replace(
    /\\(?:([0-3][0-7]{2}|[0-7]{1,2})|x([0-9a-fA-F]{1,2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([abefnrtv\\'"?]))/g,
    (full, oct, xHex, uBraceHex, uHex, u8Hex, esc) => {
      if (oct) {
        const code = Number.parseInt(oct, 8);
        if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
          return String.fromCharCode(code);
        }
        return full;
      }
      if (xHex) {
        const code = Number.parseInt(xHex, 16);
        if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
          return String.fromCharCode(code);
        }
        return full;
      }
      const uniHex = uBraceHex ?? uHex ?? u8Hex;
      if (uniHex) {
        const cp = Number.parseInt(uniHex, 16);
        if (cp >= 0 && cp <= 0x10ffff) {
          try {
            return String.fromCodePoint(cp);
          } catch {
            return full;
          }
        }
        return full;
      }
      if (esc === "n" || esc === "r") return "\n";
      if (esc === "t") return " ";
      if (esc === "\\" || esc === "'" || esc === '"' || esc === "?") return esc;
      return full;
    },
  );
}

function foldDoubleQuotedLineContinuations(text) {
  if (!text || (!text.includes("\\\n") && !text.includes("\\\r\n"))) return text;
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    if (text[i] === "\\") {
      let bs = 0;
      while (i + bs < n && text[i + bs] === "\\") bs++;
      if (bs % 2 === 1) {
        const rest = text.slice(i + bs);
        const cont = /^\r?\n[ \t]*/.exec(rest);
        if (cont) {
          out += "\\".repeat(bs - 1);
          i += bs + cont[0].length;
          continue;
        }
      }
      out += text.slice(i, i + bs);
      i += bs;
      continue;
    }
    out += text[i];
    i++;
  }
  return out;
}

function splitShellArgs(str, maxArgs = 32) {
  const args = [];
  let i = 0;
  const n = str.length;
  while (i < n && args.length < maxArgs) {
    while (i < n && (str[i] === " " || str[i] === "\t")) i++;
    if (i >= n) break;
    let tok = "";
    let hasTok = false;
    while (i < n && str[i] !== " " && str[i] !== "\t") {
      const ch = str[i];
      if (ch === "'" || ch === '"') {
        const q = ch;
        hasTok = true;
        i++;
        while (i < n && str[i] !== q) {
          if (q === '"' && str[i] === "\\" && i + 1 < n) {
            i++;
          }
          tok += str[i++];
        }
        if (i < n && str[i] === q) i++;
      } else if (ch === "\\" && i + 1 < n) {
        hasTok = true;
        i++;
        tok += str[i++];
      } else {
        hasTok = true;
        tok += str[i++];
      }
    }
    if (hasTok) args.push(tok);
  }
  return args;
}

function splitFormatCallArgs(argList, maxArgs = 32) {
  const parts = [];
  let cur = "";
  let quote = "";
  let escaped = false;
  for (let i = 0; i < argList.length; i++) {
    const ch = argList[i];
    if (quote) {
      cur += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        quote = "";
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === ",") {
      parts.push(cur.trim());
      cur = "";
      if (parts.length >= maxArgs) break;
      continue;
    }
    cur += ch;
  }
  if (cur.trim().length > 0 && parts.length < maxArgs) {
    parts.push(cur.trim());
  }
  return parts;
}

function resolveSimpleExprToken(rawTok, bindings) {
  const tok = rawTok.trim();
  if (!tok) return undefined;
  if (tok.length >= 2 && tok[0] === '"' && tok[tok.length - 1] === '"') {
    return tok.slice(1, -1);
  }
  if (tok.length >= 2 && tok[0] === "'" && tok[tok.length - 1] === "'") {
    return tok.slice(1, -1);
  }
  if (/^[A-Za-z_$][A-Za-z0-9_$]{0,31}$/.test(tok) && bindings.has(tok)) {
    return bindings.get(tok);
  }
  return undefined;
}

function decodeNumericCodeList(nums) {
  const parts = nums.split(",");
  let out = "";
  for (const part of parts) {
    const trimmed = part.trim();
    const code =
      trimmed.startsWith("0x") || trimmed.startsWith("0X")
        ? Number.parseInt(trimmed.slice(2), 16)
        : Number.parseInt(trimmed, 10);
    if (Number.isNaN(code) || !(code === 10 || code === 13 || (code >= 32 && code <= 126))) {
      return null;
    }
    out += String.fromCharCode(code);
  }
  if (out.includes('"') || out.includes("\\")) {
    return out;
  }
  return `"${out}"`;
}

function foldStringConcats(text) {
  if (!text) return "";
  let folded = foldDoubleQuotedLineContinuations(text);
  if (folded.includes("$'")) {
    folded = folded.replace(/\$'((?:[^'\\\r\n]|\\[^\r\n]){1,512})'/g, (match, body) =>
      body.includes("\\") ? decodeAnsiCQuotedBody(body) : match,
    );
  }
  if (folded.includes("fromCharCode(") || folded.includes("fromCodePoint(")) {
    folded = folded.replace(
      /\b(?:String\s*\.\s*)?from(?:CharCode|CodePoint)\(\s*((?:(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})\s*,\s*){0,255}(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3}))\s*\)/g,
      (match, nums) => decodeNumericCodeList(nums) ?? match,
    );
  }
  if (folded.includes("bytes(") || folded.includes("bytearray(")) {
    folded = folded.replace(
      /\b(?:bytes|bytearray)\(\s*[[(]\s*((?:(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})\s*,\s*){1,255}(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3}))\s*[\])]\s*\)(?:\s*\.\s*decode\([^)\r\n]{0,32}\))?/g,
      (match, nums) => decodeNumericCodeList(nums) ?? match,
    );
  }
  if (folded.includes("chr(")) {
    folded = folded.replace(
      /\bchr\([ \t]*(0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})[ \t]*\)/g,
      (match, codeStr) => {
        const code =
          codeStr.startsWith("0x") || codeStr.startsWith("0X")
            ? Number.parseInt(codeStr.slice(2), 16)
            : Number.parseInt(codeStr, 10);
        if (code >= 32 && code <= 126 && code !== 34 && code !== 39 && code !== 92) {
          return `"${String.fromCharCode(code)}"`;
        }
        return match;
      },
    );
  }
  if (/\[char\]/i.test(folded)) {
    folded = folded.replace(
      /\[char\][ \t]*(0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})\b/gi,
      (match, codeStr) => {
        const code =
          codeStr.startsWith("0x") || codeStr.startsWith("0X")
            ? Number.parseInt(codeStr.slice(2), 16)
            : Number.parseInt(codeStr, 10);
        if (code >= 32 && code <= 126 && code !== 34 && code !== 39 && code !== 92) {
          return `"${String.fromCharCode(code)}"`;
        }
        return match;
      },
    );
  }
  if (/-f[ \t]*['"]/i.test(folded)) {
    folded = folded.replace(
      /(?:'([^'\r\n]{1,256})'|"([^"\r\n]{1,256})")[ \t]*-f[ \t]*((?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")(?:[ \t]*,[ \t]*(?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")){0,31})/gi,
      (match, tplSingle, tplDouble, argList) => {
        const tpl = tplSingle ?? tplDouble ?? "";
        if (!/\{\d{1,2}\}/.test(tpl)) return match;
        const fmtArgs = [];
        for (const m of argList.matchAll(/'([^'\r\n]*)'|"([^"\r\n]*)"/g)) {
          fmtArgs.push(m[1] ?? m[2] ?? "");
        }
        const formatted = tpl.replace(/\{(\d{1,2})\}/g, (ph, idxStr) => {
          const idx = Number.parseInt(idxStr, 10);
          return idx < fmtArgs.length ? fmtArgs[idx] : ph;
        });
        return `"${formatted}"`;
      },
    );
  }
  const joinQuotedList = (list, sep = "") =>
    list.replace(/(?:'([^'\r\n]*)'|"([^"\r\n]*)")|\s*,\s*/g, (_, s, d) =>
      s !== undefined ? s : d !== undefined ? d : sep,
    );
  if (folded.includes(".join(")) {
    folded = folded
      .replace(
        /(?:"([^"\r\n]{0,4})"|'([^'\r\n]{0,4})')[ \t]*\.join\(\s*[[(]\s*((?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")(?:\s*,\s*(?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")){1,63})(?:\s*,)?\s*[\])]\s*\)/g,
        (_, dSep, sSep, list) => `"${joinQuotedList(list, dSep ?? sSep ?? "")}"`,
      )
      .replace(
        /\[\s*((?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")(?:\s*,\s*(?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")){1,63})\s*\]\s*\.join\(\s*(?:"([^"\r\n]{0,4})"|'([^'\r\n]{0,4})')\s*\)/g,
        (_, list, dSep, sSep) => `"${joinQuotedList(list, dSep ?? sSep ?? "")}"`,
      );
  }
  // Fold TOML multiline basic/literal strings ("""...""" with line-ending backslash continuations, '''...''')
  if (folded.includes('"""')) {
    folded = folded.replace(/"""([\s\S]{1,4096}?)"""/g, (_m, body) => {
      let s = body.replace(/^\r?\n/, "");
      let out = "";
      let i = 0;
      while (i < s.length) {
        if (s[i] === "\\") {
          let bs = 0;
          while (i + bs < s.length && s[i + bs] === "\\") bs++;
          const cont = /^[ \t]*\r?\n[ \t\r\n]*/.exec(s.slice(i + bs));
          if (bs % 2 === 1 && cont) {
            out += "\\".repeat(bs - 1);
            i += bs + cont[0].length;
            continue;
          }
          out += s.slice(i, i + bs);
          i += bs;
          continue;
        }
        out += s[i];
        i++;
      }
      s = out.replace(/\r?\n$/, "");
      return `"${s}"`;
    });
  }
  if (folded.includes("'''")) {
    folded = folded.replace(
      /'''([\s\S]{1,4096}?)'''/g,
      (_m, body) => `'${body.replace(/^\r?\n/, "").replace(/\r?\n$/, "")}'`,
    );
  }
  if (/-join[ \t]*\(/i.test(folded)) {
    folded = folded.replace(
      /-join[ \t]*\([ \t]*((?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")(?:[ \t]*,[ \t]*(?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}"))+)[ \t]*\)/gi,
      (_, list) => joinQuotedList(list),
    );
  }
  if (/-join[ \t]*(?:''|"")/i.test(folded)) {
    folded = folded.replace(
      /((?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}")(?:[ \t]*,[ \t]*(?:'[^'\r\n]{0,256}'|"[^"\r\n]{0,256}"))+)[ \t]*\)?[ \t]*-join[ \t]*(?:''|"")/gi,
      (_, list) => joinQuotedList(list),
    );
  }
  if (folded.includes('""') || folded.includes("''")) {
    folded = folded.replace(/""|''/g, "");
  }
  const beforeImplicitConcat = folded;
  // Fold Python implicit adjacent/multiline string literal concatenation: ("sk_live_"\n  "...") or ("sk_live_" "...")
  if (folded.includes('"') || folded.includes("'")) {
    folded = folded
      .replace(/"[ \t]*\r?\n[ \t]*"/g, "")
      .replace(/'[ \t]*\r?\n[ \t]*'/g, "")
      .replace(
        /(\(\s*|[[=,:][ \t]*|\breturn[ \t]+)((?:"[^"\r\n]{1,256}"|'[^'\r\n]{1,256}')(?:[ \t]+(?:"[^"\r\n]{1,256}"|'[^'\r\n]{1,256}')){1,31})/g,
        (_m, prefix, seq) => {
          let combined = "";
          for (const qm of seq.matchAll(/"([^"\r\n]*)"|'([^'\r\n]*)'/g)) {
            combined += qm[1] ?? qm[2] ?? "";
          }
          return `${prefix}"${combined}"`;
        },
      );
  }
  if (folded.includes("\"'") || folded.includes("'\"")) {
    folded = folded.replace(/(?<=[A-Za-z0-9_/-])(?:"'|'")(?=[A-Za-z0-9_/-])/g, "");
  }
  if (folded.includes("+")) {
    folded = folded
      .replace(/"\s{0,32}\+\s{0,32}"/g, "")
      .replace(/'\s{0,32}\+\s{0,32}'/g, "")
      .replace(
        /(?<=[A-Za-z0-9_/-])(?:"\s{0,32}\+\s{0,32}'|'\s{0,32}\+\s{0,32}")(?=[A-Za-z0-9_/-])/g,
        "",
      );
  }
  if (
    folded.includes(".format(") ||
    (folded.includes("${") && folded.includes("`")) ||
    (folded.includes("{") && /[fF]['"]/.test(folded)) ||
    (folded.includes("+") && folded.includes("="))
  ) {
    const assignRe =
      /(?:^|[;,{\s])([A-Za-z_$][A-Za-z0-9_$]{0,31})(?:[ \t]*:[ \t]*([A-Za-z_$][A-Za-z0-9_$.[\]]{0,24})(?:[ \t]*\|[ \t]*[A-Za-z_][A-Za-z0-9_.[\]]{0,24}){0,2})?[ \t]*=[ \t]*(?:'([^'\r\n]{1,128})'|"([^"\r\n]{1,128})")/g;
    const typeKeywordRe = /^(?:str|string|any|unknown|bytes|object|never|number|boolean)$/;
    const plainIdentVarRe = /^[A-Za-z_$][A-Za-z0-9_$]{0,31}$/;
    const addChainRe =
      /(?<![A-Za-z0-9_$.+])((?:"[^"\r\n]{0,256}"|'[^'\r\n]{0,256}'|[A-Za-z_$][A-Za-z0-9_$]{0,31})(?:\s{0,32}\+\s{0,32}(?:"[^"\r\n]{0,256}"|'[^'\r\n]{0,256}'|[A-Za-z_$][A-Za-z0-9_$]{0,31})){1,15})(?![A-Za-z0-9_$.(+])/g;
    const addAtomRe = /"([^"\r\n]{0,256})"|'([^'\r\n]{0,256})'|([A-Za-z_$][A-Za-z0-9_$]{0,31})/g;
    for (let pass = 0; pass < 4; pass++) {
      const bindings = new Map();
      for (const m of folded.matchAll(assignRe)) {
        if (bindings.size >= 48) break;
        const val = m[3] ?? m[4] ?? "";
        bindings.set(m[1], val);
        if (m[2] && bindings.size < 48 && plainIdentVarRe.test(m[2]) && !typeKeywordRe.test(m[2])) {
          bindings.set(m[2], val);
        }
      }
      let next = folded;
      if (bindings.size > 0 && next.includes("${") && next.includes("`")) {
        next = next.replace(/`([^`\r\n]{2,512})`/g, (match, body) => {
          if (!body.includes("${")) return match;
          let changed = false;
          const resolved = body.replace(
            /\$\{[ \t]*([A-Za-z_$][A-Za-z0-9_$]{0,31})[ \t]*\}/g,
            (ph, name) => {
              if (bindings.has(name)) {
                changed = true;
                return bindings.get(name);
              }
              return ph;
            },
          );
          return changed ? `"${resolved}"` : match;
        });
      }
      if (bindings.size > 0 && next.includes("{") && /[fF]['"]/.test(next)) {
        next = next.replace(
          /(?<![A-Za-z0-9_])(?:[rR]?[fF]|[fF][rR]?)(?:"([^"\r\n]{2,512})"|'([^'\r\n]{2,512})')/g,
          (match, dBody, sBody) => {
            const body = dBody ?? sBody ?? "";
            if (!body.includes("{")) return match;
            let changed = false;
            const resolved = body.replace(
              /\{[ \t]*([A-Za-z_][A-Za-z0-9_]{0,31})[ \t]*\}/g,
              (ph, name) => {
                if (bindings.has(name)) {
                  changed = true;
                  return bindings.get(name);
                }
                return ph;
              },
            );
            return changed ? `"${resolved}"` : match;
          },
        );
      }
      if (next.includes(".format(")) {
        next = next.replace(
          /(?:"([^"\r\n]{1,256})"|'([^'\r\n]{1,256})')[ \t]*\.format\(\s*([^)\r\n]{1,512})\s*\)/g,
          (match, dTpl, sTpl, argList) => {
            const tpl = dTpl ?? sTpl ?? "";
            if (!tpl.includes("{")) return match;
            const rawArgs = splitFormatCallArgs(argList, 32);
            const posArgs = [];
            const kwArgs = new Map();
            for (const item of rawArgs) {
              const kwMatch = /^([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*([\s\S]+)$/.exec(item);
              if (kwMatch) {
                const val = resolveSimpleExprToken(kwMatch[2], bindings);
                if (val !== undefined) kwArgs.set(kwMatch[1], val);
              } else {
                posArgs.push(resolveSimpleExprToken(item, bindings));
              }
            }
            let autoIdx = 0;
            let changed = false;
            const formatted = tpl.replace(/\{([A-Za-z0-9_]{0,32})\}/g, (ph, key) => {
              if (key === "") {
                const v = posArgs[autoIdx++];
                if (v !== undefined) {
                  changed = true;
                  return v;
                }
                return ph;
              }
              if (/^\d+$/.test(key)) {
                const v = posArgs[Number.parseInt(key, 10)];
                if (v !== undefined) {
                  changed = true;
                  return v;
                }
                return ph;
              }
              if (kwArgs.has(key)) {
                changed = true;
                return kwArgs.get(key);
              }
              return ph;
            });
            return changed ? `"${formatted}"` : match;
          },
        );
      }
      if (bindings.size > 0 && next.includes("+")) {
        next = next.replace(addChainRe, (match, expr) => {
          let combined = "";
          let usedBinding = false;
          let count = 0;
          addAtomRe.lastIndex = 0;
          for (const am of expr.matchAll(addAtomRe)) {
            count++;
            if (am[1] !== undefined) {
              combined += am[1];
            } else if (am[2] !== undefined) {
              combined += am[2];
            } else if (am[3] !== undefined) {
              if (!bindings.has(am[3])) return match;
              usedBinding = true;
              combined += bindings.get(am[3]);
            }
          }
          return usedBinding && count >= 2 ? `"${combined}"` : match;
        });
      }
      if (next === folded) break;
      folded = next;
    }
  }
  const hasBashArraySyntax =
    beforeImplicitConcat.includes("=(") || folded.includes("=(") || folded.includes("]=");
  const hasBashDefaultSyntax = folded.includes("${");
  if (
    (folded.includes("$") && folded.includes("=")) ||
    hasBashArraySyntax ||
    hasBashDefaultSyntax
  ) {
    const shVars = new Map();
    const shArrays = new Map();
    if (hasBashArraySyntax) {
      const shArrCompoundRe =
        /(?:^|[;,{\s|&(])(?:(?:export|local|declare|typeset|readonly)(?:\s+-[a-zA-Z]+){0,3}\s+)?([A-Za-z_][A-Za-z0-9_]{0,31})=\(\s*([^)\r\n]{1,512})\s*\)/g;
      for (const m of beforeImplicitConcat.matchAll(shArrCompoundRe)) {
        if (shArrays.size >= 32) break;
        const elems = splitShellArgs(m[2], 32);
        if (elems.length > 0) shArrays.set(m[1], { elems, explicit: new Map() });
      }
      if (folded !== beforeImplicitConcat && folded.includes("=(")) {
        for (const m of folded.matchAll(shArrCompoundRe)) {
          if (shArrays.has(m[1]) || shArrays.size >= 32) continue;
          const elems = splitShellArgs(m[2], 32);
          if (elems.length > 0) shArrays.set(m[1], { elems, explicit: new Map() });
        }
      }
      const shArrIndexRe =
        /(?:^|[;,{\s|&(])(?:(?:export|local|declare|typeset|readonly)(?:\s+-[a-zA-Z]+){0,3}\s+)?([A-Za-z_][A-Za-z0-9_]{0,31})\[([0-9]{1,2})\]=(?:'([^'\r\n]{0,128})'|"([^"\r\n]{0,128})"|([^\s;'"&|)`]{1,128}))/g;
      for (const m of folded.matchAll(shArrIndexRe)) {
        if (shArrays.size >= 32 && !shArrays.has(m[1])) break;
        let entry = shArrays.get(m[1]);
        if (!entry) {
          entry = { elems: [], explicit: new Map() };
          shArrays.set(m[1], entry);
        }
        const idx = Number.parseInt(m[2], 10);
        entry.explicit.set(idx, m[3] ?? m[4] ?? m[5] ?? "");
      }
    }
    if (folded.includes("$") && folded.includes("=")) {
      const shAssignRe =
        /(?:^|[;,{\s|&(])(?:(?:export|local|declare|typeset|readonly)(?:\s+-[a-zA-Z]+){0,3}\s+)?\$?([A-Za-z_][A-Za-z0-9_]{0,31})[ \t]*=[ \t]*(?:'([^'\r\n]{1,128})'|"([^"\r\n]{1,128})"|([^\s;'"&|)(`]{1,128}))/g;
      for (const m of folded.matchAll(shAssignRe)) {
        if (shVars.size >= 48) break;
        const name = m[1];
        const val = m[2] ?? m[3] ?? m[4] ?? "";
        if (name && val) shVars.set(name, val);
      }
    }
    const origForShArr = folded;
    const hasZshCues =
      /\btypeset\b|\blocal\s+-[a-zA-Z]*a\b|\bprint[ \t]/.test(origForShArr) ||
      origForShArr.includes("${(j") ||
      origForShArr.includes("${(e)") ||
      origForShArr.includes("${(P)");
    const getJoinedArray = (entry, sep = "") => {
      if (entry.explicit.size === 0) return entry.elems.join(sep);
      if (entry.elems.length === 0) {
        return [...entry.explicit.entries()]
          .sort((a, b) => a[0] - b[0])
          .map(([, v]) => v)
          .join(sep);
      }
      const merged = entry.elems.slice();
      for (const [k, v] of entry.explicit.entries()) {
        merged[k] = v;
      }
      return merged.filter((item) => item !== undefined).join(sep);
    };
    const shZshJoinRe =
      /\$\{\((?:[ePrs]){0,3}j(?::([^:}\r\n]{0,4}):|\/([^/}\r\n]{0,4})\/|;([^;}\r\n]{0,4});)\)([A-Za-z_][A-Za-z0-9_]{0,31})\}/g;
    const shZshArrBareRefRe = /(?<!\{)\$([A-Za-z_][A-Za-z0-9_]{0,31})\[([0-9]{1,2}|[*@])\]/g;
    const shZshParamFlagRe = /\$\{\((e|P)\)([A-Za-z_][A-Za-z0-9_]{0,31})\}/g;
    const expandBashOnce = (s) => {
      let cur = s;
      if (shArrays.size > 0 && (cur.includes("${") || (cur.includes("$") && cur.includes("[")))) {
        if (cur.includes("${(")) {
          cur = cur.replace(shZshJoinRe, (ph, sepColon, sepSlash, sepSemi, name) => {
            const entry = shArrays.get(name);
            if (!entry) return ph;
            const sep = sepColon ?? sepSlash ?? sepSemi ?? "";
            return getJoinedArray(entry, sep);
          });
        }
        if (cur.includes("${")) {
          cur = cur.replace(
            /\$\{([A-Za-z_][A-Za-z0-9_]{0,31})\[([0-9]{1,2}|[*@])\]\}/g,
            (ph, name, idxStr) => {
              const entry = shArrays.get(name);
              if (!entry) return ph;
              if (idxStr === "*" || idxStr === "@") {
                return getJoinedArray(entry, "");
              }
              const n = Number.parseInt(idxStr, 10);
              if (entry.explicit.has(n)) return entry.explicit.get(n);
              if (entry.elems.length > 0) {
                const usesZeroIndex =
                  origForShArr.includes(`\${${name}[0]}`) ||
                  origForShArr.includes(`$${name}[0]`) ||
                  origForShArr.includes(`${name}[0]=`);
                const usesMaxOneBased =
                  origForShArr.includes(`\${${name}[${entry.elems.length}]}`) ||
                  origForShArr.includes(`$${name}[${entry.elems.length}]`);
                const useOneBased =
                  !usesZeroIndex &&
                  (hasZshCues ||
                    origForShArr.includes(`$${name}[`) ||
                    usesMaxOneBased ||
                    n === entry.elems.length);
                if (useOneBased) {
                  return n >= 1 && n <= entry.elems.length ? entry.elems[n - 1] : ph;
                }
                return entry.elems[n] !== undefined ? entry.elems[n] : ph;
              }
              return ph;
            },
          );
        }
        if (cur.includes("$") && cur.includes("[")) {
          cur = cur.replace(shZshArrBareRefRe, (ph, name, idxStr) => {
            const entry = shArrays.get(name);
            if (!entry) return ph;
            if (idxStr === "*" || idxStr === "@") {
              return getJoinedArray(entry, "");
            }
            const n = Number.parseInt(idxStr, 10);
            if (entry.explicit.has(n)) return entry.explicit.get(n);
            if (entry.elems.length > 0 && n >= 1 && n <= entry.elems.length) {
              return entry.elems[n - 1];
            }
            return ph;
          });
        }
      }
      if (shVars.size > 0 && cur.includes("${(")) {
        cur = cur.replace(shZshParamFlagRe, (ph, flag, name) => {
          if (flag === "e") {
            return shVars.has(name) ? shVars.get(name) : ph;
          }
          if (flag === "P") {
            const target = shVars.get(name);
            return target && shVars.has(target) ? shVars.get(target) : ph;
          }
          return ph;
        });
      }
      if (cur.includes("${")) {
        cur = cur.replace(
          /\$\{([A-Za-z_][A-Za-z0-9_]{0,31}):?[-=]([^}\r\n]{1,256})\}/g,
          (_ph, name, rawDef) => {
            if (shVars.has(name)) return shVars.get(name);
            let defVal = rawDef;
            if (
              defVal.length >= 2 &&
              ((defVal[0] === "'" && defVal[defVal.length - 1] === "'") ||
                (defVal[0] === '"' && defVal[defVal.length - 1] === '"'))
            ) {
              defVal = defVal.slice(1, -1);
            }
            return defVal;
          },
        );
      }
      if (shVars.size > 0) {
        cur = cur.replace(
          /\$\{([A-Za-z_][A-Za-z0-9_]{0,31})\}|(?<!\{)\$([A-Za-z_][A-Za-z0-9_]{0,31})(?![A-Za-z0-9_])/g,
          (ph, braced, bare) => {
            const key = braced ?? bare;
            return shVars.has(key) ? shVars.get(key) : ph;
          },
        );
      }
      return cur;
    };
    if (shVars.size > 0 || shArrays.size > 0 || hasBashDefaultSyntax) {
      for (let pass = 0; pass < 4; pass++) {
        let anyCh = false;
        for (const [k, v] of shVars.entries()) {
          if (!v.includes("$")) continue;
          const exp = expandBashOnce(v);
          if (exp !== v && exp.length <= 256) {
            shVars.set(k, exp);
            anyCh = true;
          }
        }
        if (!anyCh) break;
      }
      for (let pass = 0; pass < 4; pass++) {
        const next = expandBashOnce(folded);
        if (next === folded) break;
        folded = next;
      }
    }
  }
  if (folded.includes("print")) {
    let printfAssigned = false;
    folded = folded.replace(
      /\b(?:printf|print(?:\s+-[rRnNl]+){0,3}\s+-[rRnNl]*f)\s+(?:-v\s+([A-Za-z_][A-Za-z0-9_]{0,31})\s+)?(?:--\s+)?(?:'([^'\r\n]{2,128})'|"([^"\r\n]{2,128})")([ \t]+[^\r\n;|&>]{1,512})/g,
      (match, outVar, sFmt, dFmt, argTail) => {
        const fmt = sFmt ?? dFmt ?? "";
        if (!fmt.includes("%s")) return match;
        const pArgs = splitShellArgs(argTail, 32);
        if (pArgs.length === 0) return match;
        let argIdx = 0;
        let out = "";
        for (let round = 0; round < 16 && argIdx < pArgs.length; round++) {
          let consumed = false;
          out += fmt.replace(/%s|\\n/g, (tok) => {
            if (tok === "\\n") return "\n";
            if (argIdx < pArgs.length) {
              consumed = true;
              return pArgs[argIdx++];
            }
            return "";
          });
          if (!consumed) break;
        }
        if (outVar) {
          printfAssigned = true;
          return `${outVar}="${out}"`;
        }
        return `"${out}"`;
      },
    );
    if (printfAssigned && folded.includes("$")) {
      const pVars = new Map();
      for (const m of folded.matchAll(
        /(?:^|[;,{\s|&(])([A-Za-z_][A-Za-z0-9_]{0,31})="([^"\r\n]{1,256})"/g,
      )) {
        if (pVars.size >= 16) break;
        pVars.set(m[1], m[2]);
      }
      if (pVars.size > 0) {
        folded = folded.replace(
          /\$\{([A-Za-z_][A-Za-z0-9_]{0,31})\}|(?<!\{)\$([A-Za-z_][A-Za-z0-9_]{0,31})(?![A-Za-z0-9_])/g,
          (ph, braced, bare) => {
            const key = braced ?? bare;
            return pVars.has(key) ? pVars.get(key) : ph;
          },
        );
      }
    }
  }
  return folded === text ? "" : folded;
}

function foldYamlAnchors(text) {
  if (!text) return "";
  const hasLineCont = text.includes("\\\n") || text.includes("\\\r\n");
  const hasBlockScalar =
    (text.includes(">") || text.includes("|")) && text.includes(":") && text.includes("\n");
  const hasAnchorAlias = text.includes("&") && text.includes("*");
  if (!hasLineCont && !hasBlockScalar && !hasAnchorAlias) return "";

  let working = hasLineCont ? foldDoubleQuotedLineContinuations(text) : text;
  let changed = working !== text;
  const anchors = new Map();

  if (hasBlockScalar) {
    const lines = working.split(/\r?\n/);
    const outLines = [];
    const blockHeaderRe =
      /^(?:[A-Za-z_][A-Za-z0-9_]*: )?([ \t]*)([^:\r\n#]+?):[ \t]*(?:&([A-Za-z0-9_-]{1,64})[ \t]+)?([|>])(?:[+-]?[0-9]?|[0-9]?[+-]?)[ \t]*(?:#[^\r\n]*)?$/;
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      const hm = blockHeaderRe.exec(line);
      if (!hm) {
        outLines.push(line);
        i++;
        continue;
      }
      const keyIndent = hm[1].length;
      const keyPrefix = `${hm[1]}${hm[2]}: `;
      const anchorName = hm[3] || "";
      const collected = [];
      let totalChars = 0;
      let j = i + 1;
      while (j < lines.length && collected.length < 64 && totalChars < 4096) {
        const nextLine = lines[j];
        if (nextLine.trim().length === 0) {
          j++;
          continue;
        }
        const indentMatch = /^[ \t]*/.exec(nextLine);
        const nextIndent = indentMatch ? indentMatch[0].length : 0;
        if (nextIndent <= keyIndent) break;
        const trimmed = nextLine.trim();
        collected.push(trimmed);
        totalChars += trimmed.length;
        j++;
      }
      if (collected.length > 0) {
        changed = true;
        const spaceJoined = collected.join(" ");
        outLines.push(`${keyPrefix}${spaceJoined}`);
        const isSingleTokens =
          collected.length >= 2 &&
          collected.every((seg) => !/\s/.test(seg)) &&
          !/^(?:Bearer|Basic)$/i.test(collected[0]);
        const compactJoined = isSingleTokens ? collected.join("") : "";
        if (compactJoined && compactJoined !== spaceJoined) {
          outLines.push(`${keyPrefix}${compactJoined}`);
        }
        if (anchorName && anchors.size < 48) {
          anchors.set(anchorName, compactJoined || spaceJoined);
        }
        i = j;
        continue;
      }
      outLines.push(line);
      i++;
    }
    working = outLines.join("\n");
  }

  if (working.includes("&") && working.includes("*")) {
    const inlineAnchorRe =
      /&([A-Za-z0-9_-]{1,64})[ \t]+(?:"([^"\r\n]{1,256})"|'([^'\r\n]{1,256})'|([^\s#\r\n,}\]]{1,256}))/g;
    for (const m of working.matchAll(inlineAnchorRe)) {
      if (anchors.size >= 48) break;
      const name = m[1];
      const val = m[2] ?? m[3] ?? m[4] ?? "";
      if (name && val && val !== "|" && val !== ">" && !anchors.has(name)) anchors.set(name, val);
    }
    const blockAnchorRe = /&([A-Za-z0-9_-]{1,64})[ \t]*[|>][+-]?[ \t]*\r?\n[ \t]+([^\r\n]{1,256})/g;
    for (const m of working.matchAll(blockAnchorRe)) {
      if (anchors.size >= 48) break;
      const name = m[1];
      const val = (m[2] ?? "").trim();
      if (name && val && !anchors.has(name)) anchors.set(name, val);
    }
    if (anchors.size > 0) {
      const resolved = working.replace(
        /\*([A-Za-z0-9_-]{1,64})(?![A-Za-z0-9_-])/g,
        (full, name) => {
          if (anchors.has(name)) {
            changed = true;
            return anchors.get(name);
          }
          return full;
        },
      );
      working = resolved;
    }
  }
  return changed ? working : "";
}

function stripJsoncComments(text) {
  if (!text || (!text.includes("/*") && !text.includes("//"))) return "";
  let out = "";
  let inString = false;
  let escaped = false;
  let changed = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "/" && text[i + 1] === "/") {
      changed = true;
      i += 2;
      while (i < text.length && text[i] !== "\n" && text[i] !== "\r") i++;
      if (i < text.length) out += text[i];
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      changed = true;
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      if (i < text.length) i++;
      out += " ";
      continue;
    }
    out += ch;
  }
  return changed ? out : "";
}

function stripRawJsoncComments(text) {
  if (!text || (!text.includes("/*") && !text.includes("//"))) return "";
  const stripped = text.replace(/\/\*[\s\S]{0,2048}?\*\//g, " ").replace(/(?<!:)\/\/[^\r\n]*/g, "");
  return stripped === text ? "" : stripped;
}

function matchesHighConfidence(text, isDocs) {
  if (isDocs) {
    if (PEM_BODY_RE.test(text)) return true;
    const scrubbed = text.replace(AWS_DOC_EXAMPLE_RE, "");
    return HIGH_CONFIDENCE_SECRET_PATTERNS.some((pattern) => pattern.test(scrubbed));
  }
  if (PEM_HEADER_RE.test(text)) return true;
  return HIGH_CONFIDENCE_SECRET_PATTERNS.some((pattern) => pattern.test(text));
}

function hasHighConfidenceSecret(text, isDocs = false) {
  if (!text) return false;
  const checkVariant = (variant) => {
    if (matchesHighConfidence(variant, isDocs)) return true;
    const folded = foldStringConcats(variant);
    if (folded.length > 0 && matchesHighConfidence(folded, isDocs)) return true;
    const yamlResolved = foldYamlAnchors(variant);
    if (yamlResolved.length > 0 && matchesHighConfidence(yamlResolved, isDocs)) return true;
    const pct = decodePercentEncoding(variant);
    if (pct.length > 0) {
      if (matchesHighConfidence(pct, isDocs)) return true;
      const pctFolded = foldStringConcats(pct);
      if (pctFolded.length > 0 && matchesHighConfidence(pctFolded, isDocs)) return true;
    }
    const decodedBlobs = decodeEncodedCommandBlobs(variant);
    if (decodedBlobs.overflowed) return true;
    if (decodedBlobs.text.length > 0 && matchesHighConfidence(decodedBlobs.text, isDocs)) {
      return true;
    }
    return false;
  };
  if (checkVariant(text)) return true;
  if (text.includes("\\")) {
    const unescaped = normalizeRawWindow(text);
    if (unescaped !== text && checkVariant(unescaped)) return true;
  }
  return false;
}

function hasConfigSecret(text, targetPath = "") {
  if (!text) return false;
  const normPath = normalizeTargetPath(targetPath);
  const checkCandidate = (candidate) => {
    const scrubbed = scrubPrefixedPlaceholders(candidate);
    if (CONFIG_SECRET_PATTERNS.some((pattern) => pattern.test(scrubbed))) {
      return true;
    }
    const stripped = stripJsoncComments(scrubbed);
    if (stripped.length > 0 && CONFIG_SECRET_PATTERNS.some((pattern) => pattern.test(stripped))) {
      return true;
    }
    if (!stripped && (scrubbed.includes("/*") || scrubbed.includes("//"))) {
      const rawStripped = stripRawJsoncComments(scrubbed);
      if (
        rawStripped.length > 0 &&
        CONFIG_SECRET_PATTERNS.some((pattern) => pattern.test(rawStripped))
      ) {
        return true;
      }
    }
    if (normPath && NETRC_PATH_RE.test(normPath) && NETRC_PASSWORD_RE.test(scrubbed)) {
      return true;
    }
    if (
      normPath &&
      GIT_CREDENTIALS_PATH_RE.test(normPath) &&
      GIT_CREDENTIALS_URL_RE.test(scrubbed)
    ) {
      return true;
    }
    return false;
  };
  const checkVariant = (variant) => {
    if (checkCandidate(variant)) return true;
    const yamlResolved = foldYamlAnchors(variant);
    if (yamlResolved.length > 0 && checkCandidate(yamlResolved)) return true;
    const folded = foldStringConcats(variant);
    if (folded.length > 0 && checkCandidate(folded)) return true;
    const pct = decodePercentEncoding(variant);
    if (pct.length > 0) {
      if (checkCandidate(pct)) return true;
      const pctFolded = foldStringConcats(pct);
      if (pctFolded.length > 0 && checkCandidate(pctFolded)) return true;
    }
    const decodedBlobs = decodeEncodedCommandBlobs(variant);
    if (decodedBlobs.overflowed) return true;
    if (decodedBlobs.text.length > 0 && checkCandidate(decodedBlobs.text)) return true;
    return false;
  };
  if (checkVariant(text)) return true;
  if (text.includes("\\")) {
    const unescaped = normalizeRawWindow(text);
    if (unescaped !== text && checkVariant(unescaped)) return true;
  }
  return false;
}

function extractScannableText(root, initialPath = "") {
  const segments = [];
  const allParts = [];
  const seen = new WeakSet();
  const stack = [[root, normalizeTargetPath(initialPath)]];
  let visitedNodes = 0;
  let totalChars = 0;
  let capped = false;
  let bufParts = [];
  let bufPath = normalizeTargetPath(initialPath);

  const flushSegment = () => {
    if (bufParts.length === 0) return;
    segments.push({ text: bufParts.join("\n"), path: bufPath });
    bufParts = [];
  };

  while (stack.length > 0) {
    if (visitedNodes >= MAX_TRAVERSAL_NODES || totalChars >= MAX_SCANNABLE_CHARS) {
      capped = true;
      break;
    }
    const [current, curPath] = stack.pop();
    visitedNodes++;
    if (current === null || current === undefined) continue;
    if (curPath !== bufPath) {
      flushSegment();
      bufPath = curPath;
    }
    if (typeof current === "string") {
      bufParts.push(current);
      allParts.push(current);
      totalChars += current.length;
      continue;
    }
    if (typeof current !== "object") continue;
    if (seen.has(current)) continue;
    seen.add(current);
    if (Array.isArray(current)) {
      for (let i = current.length - 1; i >= 0; i--) {
        stack.push([current[i], curPath]);
      }
      continue;
    }
    const nodePath = extractTargetPath(current) || curPath;
    if (nodePath !== bufPath) {
      flushSegment();
      bufPath = nodePath;
    }
    const entries = Object.entries(current);
    for (let i = entries.length - 1; i >= 0; i--) {
      const [key, val] = entries[i];
      if (typeof val === "string") {
        const line = `${key}: ${val}`;
        bufParts.push(line);
        allParts.push(line);
        totalChars += line.length;
      } else {
        bufParts.push(key);
        allParts.push(key);
        totalChars += key.length;
        stack.push([val, nodePath]);
      }
    }
  }
  flushSegment();

  return { text: allParts.join("\n"), segments, capped };
}

function mapOffsetAfterMatches(pos, matchStarts, targetLen, replLen, isEnd) {
  let lo = 0;
  let hi = matchStarts.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (matchStarts[mid] < pos) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  const delta = replLen - targetLen;
  if (lo > 0) {
    const prevStart = matchStarts[lo - 1];
    const prevEnd = prevStart + targetLen;
    if (pos < prevEnd) {
      return prevStart + (lo - 1) * delta + (isEnd ? replLen : 0);
    }
  }
  return pos + lo * delta;
}

function mergeSpans(spans, radius = 0, maxLen = Number.POSITIVE_INFINITY) {
  if (spans.length === 0) return [];
  const sorted = spans
    .map(([s, e]) => [Math.max(0, s - radius), Math.min(maxLen, e + radius)])
    .sort((a, b) => a[0] - b[0]);
  const merged = [sorted[0]];
  for (let i = 1; i < sorted.length; i++) {
    const prev = merged[merged.length - 1];
    const curr = sorted[i];
    if (curr[0] <= prev[1]) {
      if (curr[1] > prev[1]) prev[1] = curr[1];
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

function extractContextWindows(text, spans, radius) {
  const merged = mergeSpans(spans, radius, text.length);
  return merged.map(([s, e]) => text.slice(s, e)).join("\n");
}

function applyReplacement(source, target, replacement, replaceAll, existingSpans) {
  if (typeof target !== "string" || typeof replacement !== "string") {
    return { text: source, changed: false, spans: existingSpans };
  }
  const normTarget = target.replace(/\r\n/g, "\n");
  const normReplacement = replacement.replace(/\r\n/g, "\n");
  if (normTarget.length === 0) {
    const start = source.length;
    const text = `${source}${normReplacement}`;
    return {
      text,
      changed: true,
      spans: mergeSpans([...existingSpans, [start, text.length]]),
    };
  }
  const firstIdx = source.indexOf(normTarget);
  if (firstIdx === -1) {
    return { text: source, changed: false, spans: existingSpans };
  }
  if (!replaceAll) {
    const text =
      source.slice(0, firstIdx) + normReplacement + source.slice(firstIdx + normTarget.length);
    const matchStarts = [firstIdx];
    const shifted = existingSpans.map(([s, e]) => [
      mapOffsetAfterMatches(s, matchStarts, normTarget.length, normReplacement.length, false),
      mapOffsetAfterMatches(e, matchStarts, normTarget.length, normReplacement.length, true),
    ]);
    shifted.push([firstIdx, firstIdx + normReplacement.length]);
    return { text, changed: true, spans: mergeSpans(shifted) };
  }

  let pos = 0;
  let out = "";
  const matchStarts = [];
  const newSpans = [];
  let nextIdx = firstIdx;
  while (nextIdx !== -1) {
    matchStarts.push(nextIdx);
    out += source.slice(pos, nextIdx);
    const start = out.length;
    out += normReplacement;
    newSpans.push([start, out.length]);
    pos = nextIdx + normTarget.length;
    nextIdx = source.indexOf(normTarget, pos);
  }
  out += source.slice(pos);
  const shifted = existingSpans.map(([s, e]) => [
    mapOffsetAfterMatches(s, matchStarts, normTarget.length, normReplacement.length, false),
    mapOffsetAfterMatches(e, matchStarts, normTarget.length, normReplacement.length, true),
  ]);
  return { text: out, changed: true, spans: mergeSpans([...shifted, ...newSpans]) };
}

function collectEditOperations(args) {
  const ops = [];
  if (!args || typeof args !== "object") return ops;

  if (typeof args.Target === "string" && typeof args.Replacement === "string") {
    ops.push({ target: args.Target, replacement: args.Replacement, replaceAll: true });
  }
  if (typeof args.TargetContent === "string" && typeof args.ReplacementContent === "string") {
    ops.push({
      target: args.TargetContent,
      replacement: args.ReplacementContent,
      replaceAll: Boolean(args.AllowMultiple),
    });
  }
  if (typeof args.old_string === "string" && typeof args.new_string === "string") {
    ops.push({
      target: args.old_string,
      replacement: args.new_string,
      replaceAll: Boolean(args.replace_all),
    });
  }
  if (typeof args.oldString === "string" && typeof args.newString === "string") {
    ops.push({
      target: args.oldString,
      replacement: args.newString,
      replaceAll: Boolean(args.replaceAll),
    });
  }
  if (typeof args.old_str === "string" && typeof args.new_str === "string") {
    ops.push({
      target: args.old_str,
      replacement: args.new_str,
      replaceAll: Boolean(args.replace_all ?? args.replaceAll),
    });
  }

  for (const list of [args.Edits, args.edits, args.ReplacementChunks, args.replacements]) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      if (typeof item.Target === "string" && typeof item.Replacement === "string") {
        ops.push({ target: item.Target, replacement: item.Replacement, replaceAll: true });
      } else if (
        typeof item.TargetContent === "string" &&
        typeof item.ReplacementContent === "string"
      ) {
        ops.push({
          target: item.TargetContent,
          replacement: item.ReplacementContent,
          replaceAll: Boolean(item.AllowMultiple),
        });
      } else if (typeof item.old_string === "string" && typeof item.new_string === "string") {
        ops.push({
          target: item.old_string,
          replacement: item.new_string,
          replaceAll: Boolean(item.replace_all),
        });
      } else if (typeof item.oldString === "string" && typeof item.newString === "string") {
        ops.push({
          target: item.oldString,
          replacement: item.newString,
          replaceAll: Boolean(item.replaceAll),
        });
      } else if (typeof item.old_str === "string" && typeof item.new_str === "string") {
        ops.push({
          target: item.old_str,
          replacement: item.new_str,
          replaceAll: Boolean(item.replace_all ?? item.replaceAll),
        });
      }
    }
  }
  return ops;
}

function simulateEditContent(evt, args, targetPath) {
  if (!targetPath) return null;
  const toolName = extractToolName(evt).toLowerCase();
  if (toolName && !EDIT_TOOL_NAMES.has(toolName)) return null;
  const ops = collectEditOperations(args);
  if (ops.length === 0) return null;

  try {
    const resolvedPath = path.isAbsolute(targetPath)
      ? targetPath
      : typeof evt?.cwd === "string" && evt.cwd.trim().length > 0
        ? path.resolve(evt.cwd, targetPath)
        : path.resolve(targetPath);
    const stat = fs.statSync(resolvedPath);
    if (!stat.isFile() || stat.size > MAX_EDIT_SIMULATION_BYTES) {
      return null;
    }
    let current = fs.readFileSync(resolvedPath, "utf8").replace(/\r\n/g, "\n");
    let anyChanged = false;
    let spans = [];
    for (const op of ops) {
      const next = applyReplacement(current, op.target, op.replacement, op.replaceAll, spans);
      current = next.text;
      spans = next.spans;
      if (next.changed) anyChanged = true;
    }
    return anyChanged
      ? {
          windowsText: extractContextWindows(current, spans, EDIT_CONTEXT_WINDOW_CHARS),
          hasMcpServers: /mcpServers|mcp_servers|context_servers/i.test(current),
        }
      : null;
  } catch {
    return null;
  }
}

function isCommandTool(evt, args, targetPath) {
  return isCommandToolPayload(evt, args, targetPath);
}

function tryParseCompleteJsonObject(rawInput) {
  const cleaned = rawInput.replace(/^\uFEFF/, "").trim();
  if (!cleaned.startsWith("{") || !cleaned.endsWith("}")) {
    return null;
  }
  try {
    const parsed = JSON.parse(cleaned);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {
    // Incomplete or malformed JSON chunk; wait for subsequent chunks or EOF.
  }
  return null;
}

function evaluateEvent(evt, rawInput = "") {
  const host = detectHost(evt);
  const args = extractArgs(evt);
  const rawTargetPath = extractRawTargetPath(args);
  const targetPath = normalizeTargetPath(rawTargetPath);
  const isDocs = targetPath.length > 0 && DOCS_PATH_RE.test(targetPath);
  const isCommand = isCommandTool(evt, args, targetPath);
  const { text: content, segments, capped } = extractScannableText(args, targetPath);

  const simulated = simulateEditContent(evt, args, rawTargetPath);

  // Per-node { text, path } segment check (closes P1-07 nested-path decoy bypass)
  let anyNonDocsSegment = false;
  let anyNestedConfigPath = false;
  for (const seg of segments) {
    const segPath = normalizeTargetPath(seg.path);
    const segIsDocs = segPath.length > 0 && DOCS_PATH_RE.test(segPath);
    if (!segIsDocs) anyNonDocsSegment = true;
    if (hasHighConfidenceSecret(seg.text, segIsDocs)) {
      return buildDenyResponse(host);
    }
    const segIsExplicitConfig =
      segPath.length > 0 &&
      (CONFIG_PATH_RE.test(segPath) ||
        (SETTINGS_PATH_RE.test(segPath) &&
          (/mcpServers|mcp_servers|context_servers/i.test(seg.text) ||
            /mcpServers|mcp_servers|context_servers/i.test(content) ||
            Boolean(simulated?.hasMcpServers))));
    if (segIsExplicitConfig) {
      anyNestedConfigPath = true;
      if (hasConfigSecret(seg.text, segPath)) {
        return buildDenyResponse(host);
      }
    } else if (!isCommand && segPath.length === 0 && hasConfigSecret(seg.text, segPath)) {
      return buildDenyResponse(host);
    }
  }

  const effectiveIsDocs = isDocs && !anyNonDocsSegment;
  if (hasHighConfidenceSecret(content, effectiveIsDocs)) {
    return buildDenyResponse(host);
  }

  if (simulated !== null && hasHighConfidenceSecret(simulated.windowsText, isDocs)) {
    return buildDenyResponse(host);
  }

  if (isCommand) {
    const cmdText = extractInlineCommandText(args) || content;
    if (hasInlineCommandSecret(cmdText)) {
      return buildDenyResponse(host);
    }
    if (capped && rawInput) {
      const normalizedRawOnce = normalizeRawWindow(rawInput, 1);
      const normalizedRaw = normalizeRawWindow(normalizedRawOnce, 6);
      const deobfRaw = deobfuscatePowerShellBackticks(normalizedRaw);
      if (
        hasHighConfidenceSecret(normalizedRaw, false) ||
        (deobfRaw !== normalizedRaw && hasHighConfidenceSecret(deobfRaw, false))
      ) {
        return buildDenyResponse(host);
      }
      const rawDecodedRes = decodeEncodedCommandBlobs(deobfRaw);
      if (rawDecodedRes.overflowed) {
        return buildDenyResponse(host);
      }
      const rawDecoded = rawDecodedRes.text;
      if (rawDecoded && hasHighConfidenceSecret(rawDecoded, false)) {
        return buildDenyResponse(host);
      }
      if (
        hasCliInlineCredential(normalizedRaw) ||
        (deobfRaw !== normalizedRaw && hasCliInlineCredential(deobfRaw)) ||
        (rawDecoded && hasCliInlineCredential(rawDecoded))
      ) {
        return buildDenyResponse(host);
      }
      if (
        (COMMAND_HTTP_CLIENT_RE.test(normalizedRawOnce) ||
          COMMAND_HTTP_CLIENT_RE.test(normalizedRaw) ||
          COMMAND_HTTP_CLIENT_RE.test(deobfRaw) ||
          (rawDecoded && COMMAND_HTTP_CLIENT_RE.test(rawDecoded))) &&
        (AUTH_BEARER_HEADER_RE.test(normalizedRaw) ||
          (deobfRaw !== normalizedRaw && AUTH_BEARER_HEADER_RE.test(deobfRaw)) ||
          (rawDecoded && AUTH_BEARER_HEADER_RE.test(rawDecoded)))
      ) {
        return buildDenyResponse(host);
      }
      if (
        (COMMAND_WRITE_OP_RE.test(normalizedRawOnce) ||
          COMMAND_WRITE_OP_RE.test(normalizedRaw) ||
          COMMAND_WRITE_OP_RE.test(deobfRaw) ||
          (rawDecoded && COMMAND_WRITE_OP_RE.test(rawDecoded))) &&
        (COMMAND_CONFIG_FILE_RE.test(normalizedRawOnce) ||
          COMMAND_CONFIG_FILE_RE.test(normalizedRaw) ||
          COMMAND_CONFIG_FILE_RE.test(deobfRaw) ||
          (rawDecoded && COMMAND_CONFIG_FILE_RE.test(rawDecoded))) &&
        (hasCommandConfigSecret(normalizedRaw, normalizedRawOnce, deobfRaw) ||
          (deobfRaw !== normalizedRaw &&
            hasCommandConfigSecret(deobfRaw, normalizedRawOnce, deobfRaw)) ||
          (rawDecoded && hasCommandConfigSecret(rawDecoded, rawDecoded, deobfRaw)))
      ) {
        return buildDenyResponse(host);
      }
    }
    if (!targetPath || !CONFIG_PATH_RE.test(targetPath)) {
      return buildAllowResponse(host);
    }
  }

  const isMcpConfig =
    targetPath.length === 0 ||
    anyNestedConfigPath ||
    CONFIG_PATH_RE.test(targetPath) ||
    (SETTINGS_PATH_RE.test(targetPath) &&
      (/mcpServers|mcp_servers|context_servers/i.test(content) ||
        Boolean(simulated?.hasMcpServers)));

  if (capped && rawInput) {
    const normalizedRaw = normalizeRawWindow(rawInput);
    if (hasHighConfidenceSecret(normalizedRaw, effectiveIsDocs)) {
      return buildDenyResponse(host);
    }
    if (isMcpConfig && hasConfigSecret(normalizedRaw, targetPath)) {
      return buildDenyResponse(host);
    }
  }

  if (!isMcpConfig) {
    return buildAllowResponse(host);
  }

  if (hasConfigSecret(content, targetPath)) {
    return buildDenyResponse(host);
  }
  if (simulated !== null && hasConfigSecret(simulated.windowsText, targetPath)) {
    return buildDenyResponse(host);
  }

  return buildAllowResponse(host);
}

function isStreamSecretBlocked() {
  if (streamHardSecretDetected) {
    return true;
  }
  const effectiveDocsTarget = streamIsDocsTarget && !streamHasNonDocsTarget;
  if (streamDocExemptibleDetected && !effectiveDocsTarget) {
    return true;
  }
  if (streamDecodeOverflowed && (streamHasDecodeHint || streamHasRevHint || streamHasRot13Hint)) {
    return true;
  }
  if (
    streamIsCommandTool &&
    (streamDeferredCmdHardSecret || (streamDeferredCmdDocSecret && !effectiveDocsTarget))
  ) {
    return true;
  }
  if (streamIsCommandTool && streamCmdHasHttpClient && streamAuthBearerHeaderDetected) {
    return true;
  }
  if (streamIsCommandTool && streamCliInlineCredDetected) {
    return true;
  }
  if (streamDeferredHexHardSecret && streamHasDecodeHint) {
    return true;
  }
  if (streamDeferredRevHardSecret && streamHasRevHint) {
    return true;
  }
  if (streamDeferredRot13HardSecret && streamHasRot13Hint) {
    return true;
  }
  const effectiveConfigTarget =
    streamIsConfigTarget ||
    (streamIsSettingsTarget && streamHasMcpServersKey) ||
    (streamIsCommandTool && streamCmdHasWriteOp && streamCmdHasConfigFile) ||
    (!streamTargetPathSeen && !streamIsCommandTool);
  if (
    (streamConfigSecretDetected ||
      (streamDecodedConfigSecret && streamHasDecodeHint) ||
      (streamDeferredHexConfigSecret && streamHasDecodeHint) ||
      (streamDeferredRevConfigSecret && streamHasRevHint) ||
      (streamDeferredRot13ConfigSecret && streamHasRot13Hint)) &&
    effectiveConfigTarget
  ) {
    return true;
  }
  if (
    streamNetrcPasswordDetected &&
    (streamIsNetrcTarget || (streamIsCommandTool && streamCmdHasWriteOp && streamCmdHasNetrc))
  ) {
    return true;
  }
  if (
    streamGitCredentialsUrlDetected &&
    (streamIsGitCredentialsTarget ||
      (streamIsCommandTool && streamCmdHasWriteOp && streamCmdHasGitCredentials))
  ) {
    return true;
  }
  return false;
}

function evaluatePayload(rawInput) {
  if (truncated) {
    if (isStreamSecretBlocked()) {
      return buildDenyResponse(detectHostFromRaw(rawInput));
    }
    if (!editBufferTruncated && editBufferChars > 0 && editBufferChars <= MAX_EDIT_PAYLOAD_CHARS) {
      const cleanedEdit = editRaw.replace(/^\uFEFF/, "").trim();
      if (cleanedEdit.startsWith("{") && cleanedEdit.endsWith("}")) {
        try {
          const parsedEdit = JSON.parse(cleanedEdit);
          if (parsedEdit && typeof parsedEdit === "object" && !Array.isArray(parsedEdit)) {
            return evaluateEvent(parsedEdit, cleanedEdit);
          }
        } catch {
          // Fall through to streaming decision below
        }
      }
    }
    if (editBufferTruncated && (streamIsEditTool || streamHasEditField)) {
      return buildDenyResponse(detectHostFromRaw(rawInput), EDIT_PAYLOAD_TOO_LARGE_REASON);
    }
    return buildAllowResponse(detectHostFromRaw(rawInput));
  }
  const cleaned = rawInput.replace(/^\uFEFF/, "").trim();
  if (!cleaned) {
    return buildAllowResponse(detectHost(null));
  }
  let evt = {};
  try {
    evt = JSON.parse(cleaned);
  } catch {
    if (isStreamSecretBlocked()) {
      return buildDenyResponse(detectHostFromRaw(cleaned));
    }
    if (hasHighConfidenceSecret(normalizeRawWindow(cleaned), streamIsDocsTarget)) {
      return buildDenyResponse(detectHostFromRaw(cleaned));
    }
    return buildAllowResponse(detectHostFromRaw(cleaned));
  }
  return evaluateEvent(evt, cleaned);
}

let finished = false;
function writeAndExit(payload) {
  if (finished) return;
  finished = true;
  clearTimeout(stdinTimer);
  try {
    process.stdin.pause();
  } catch {
    // Ignore stdin teardown errors
  }
  const line = `${JSON.stringify(payload)}\n`;
  try {
    fs.writeSync(1, line);
    process.exit(0);
  } catch {
    const exitFailsafe = setTimeout(() => {
      process.exit(0);
    }, 100);
    exitFailsafe.unref();
    try {
      process.stdout.write(line, () => {
        clearTimeout(exitFailsafe);
        process.exit(0);
      });
    } catch {
      clearTimeout(exitFailsafe);
      process.exit(0);
    }
  }
}

const MAX_BUFFER_CHARS = 512_000;
const MAX_EDIT_PAYLOAD_CHARS = 2_000_000;
const STREAM_OVERLAP_CHARS = 4096;
const STREAM_EDIT_TOOL_RE =
  /"(?:name|tool_name|toolName|tool)"\s*:\s*"(?:edit_file|replace_file_content|multi_replace_file_content|edit|multiedit|notebookedit|str_replace_editor|str_replace|strreplace|str_replace_based_edit_tool|apply_patch)"/gi;
const STREAM_EDIT_FIELD_RE =
  /"(?:old_string|new_string|oldString|newString|old_str|new_str|TargetContent|ReplacementContent|ReplacementChunks|Replacement|Edits|edits|replacements|patch)"\s*:/gi;
let raw = "";
let truncated = false;
let editRaw = "";
let editBufferChars = 0;
let editBufferTruncated = false;
let streamIsEditTool = false;
let streamHasEditField = false;
let streamTail = "";
let streamDetectedHost = null;
let streamTargetPathSeen = false;
let streamIsConfigTarget = false;
let streamIsDocsTarget = false;
let streamHasNonDocsTarget = false;
let streamIsNetrcTarget = false;
let streamIsGitCredentialsTarget = false;
let streamIsSettingsTarget = false;
let streamHasMcpServersKey = false;
let streamIsCommandTool = false;
let streamCmdHasWriteOp = false;
let streamCmdHasConfigFile = false;
let streamCmdHasNetrc = false;
let streamCmdHasGitCredentials = false;
let streamCmdHasHttpClient = false;
let streamAuthBearerHeaderDetected = false;
let streamCliInlineCredDetected = false;
let streamHasDecodeHint = false;
let streamHasRevHint = false;
let streamHasRot13Hint = false;
let streamDecodeOverflowed = false;
let streamDecodedConfigSecret = false;
let streamDeferredHexHardSecret = false;
let streamDeferredHexConfigSecret = false;
let streamDeferredRevHardSecret = false;
let streamDeferredRevConfigSecret = false;
let streamDeferredRot13HardSecret = false;
let streamDeferredRot13ConfigSecret = false;
let streamDeferredCmdHardSecret = false;
let streamDeferredCmdDocSecret = false;
let streamHardSecretDetected = false;
let streamDocExemptibleDetected = false;
let streamConfigSecretDetected = false;
let streamNetrcPasswordDetected = false;
let streamGitCredentialsUrlDetected = false;

function scanStreamChunk(chunk) {
  const combined = streamTail + chunk;
  const safeDecoded = decodeSafeUnicodeEscapes(combined);
  if (!streamDetectedHost && /"toolCall"\s*:\s*\{/.test(safeDecoded)) {
    streamDetectedHost = "antigravity";
  }
  if (
    !streamIsCommandTool &&
    (hasUnescapedRegexMatch(safeDecoded, STREAM_CMD_FIELD_RE) ||
      hasUnescapedRegexMatch(safeDecoded, STREAM_CMD_TOOL_RE))
  ) {
    streamIsCommandTool = true;
  }
  if (!streamIsEditTool && hasUnescapedRegexMatch(safeDecoded, STREAM_EDIT_TOOL_RE)) {
    streamIsEditTool = true;
  }
  if (!streamHasEditField && hasUnescapedRegexMatch(safeDecoded, STREAM_EDIT_FIELD_RE)) {
    streamHasEditField = true;
  }

  STREAM_TARGET_PATH_RE.lastIndex = 0;
  for (const match of combined.matchAll(STREAM_TARGET_PATH_RE)) {
    if (hasOddPrecedingBackslashes(combined, match.index ?? 0)) {
      continue;
    }
    const candidatePath = normalizeTargetPath(normalizeRawWindow(match[1], 1));
    if (!candidatePath) continue;
    streamTargetPathSeen = true;
    if (CONFIG_PATH_RE.test(candidatePath)) streamIsConfigTarget = true;
    if (DOCS_PATH_RE.test(candidatePath)) {
      streamIsDocsTarget = true;
    } else {
      streamHasNonDocsTarget = true;
    }
    if (NETRC_PATH_RE.test(candidatePath)) streamIsNetrcTarget = true;
    if (GIT_CREDENTIALS_PATH_RE.test(candidatePath)) streamIsGitCredentialsTarget = true;
    if (SETTINGS_PATH_RE.test(candidatePath)) streamIsSettingsTarget = true;
  }

  const normalizedOnce = normalizeRawWindow(combined, 1);
  const normalized = normalizeRawWindow(normalizedOnce, 6);
  const deobfAll = normalized.includes("`")
    ? deobfuscatePowerShellBackticks(normalized)
    : normalized;
  const deobf = streamIsCommandTool ? deobfAll : normalized;
  const chunkHasDecodeHint =
    COMMAND_DECODE_HINT_RE.test(deobfAll) ||
    COMMAND_BASE32_HINT_RE.test(deobfAll) ||
    COMMAND_BASE85_HINT_RE.test(deobfAll) ||
    COMMAND_URL_DECODE_HINT_RE.test(deobfAll) ||
    COMMAND_TR_SPACE_HINT_RE.test(deobfAll);
  const chunkHasRevHint = COMMAND_REV_HINT_RE.test(deobfAll);
  const chunkHasRot13Hint = COMMAND_ROT13_HINT_RE.test(deobfAll);
  if (chunkHasDecodeHint) {
    streamHasDecodeHint = true;
  }
  if (chunkHasRevHint) {
    streamHasRevHint = true;
  }
  if (chunkHasRot13Hint) {
    streamHasRot13Hint = true;
  }
  const decodedRes =
    streamIsCommandTool || chunkHasDecodeHint || chunkHasRevHint || chunkHasRot13Hint
      ? decodeEncodedCommandBlobs(deobfAll)
      : { text: "", overflowed: false };
  if (decodedRes.overflowed) {
    streamDecodeOverflowed = true;
  }
  const decodedBlobs = decodedRes.text;
  if (!streamHardSecretDetected || !streamDecodedConfigSecret) {
    const b64Scan = scanStreamBase64Candidates(deobfAll);
    if (b64Scan.hard) {
      streamHardSecretDetected = true;
    }
    if (b64Scan.config) {
      streamDecodedConfigSecret = true;
    }
    if (b64Scan.overflowed) {
      streamDecodeOverflowed = true;
    }
  }
  if (
    !streamDeferredHexHardSecret ||
    !streamDeferredHexConfigSecret ||
    !streamDeferredRevHardSecret ||
    !streamDeferredRevConfigSecret ||
    !streamDeferredRot13HardSecret ||
    !streamDeferredRot13ConfigSecret
  ) {
    const hrScan = scanStreamHexAndRevCandidates(deobfAll);
    if (hrScan.hexHard) streamDeferredHexHardSecret = true;
    if (hrScan.hexConfig) streamDeferredHexConfigSecret = true;
    if (hrScan.revHard) streamDeferredRevHardSecret = true;
    if (hrScan.revConfig) streamDeferredRevConfigSecret = true;
    if (hrScan.rot13Hard) streamDeferredRot13HardSecret = true;
    if (hrScan.rot13Config) streamDeferredRot13ConfigSecret = true;
    if (hrScan.overflowed) streamDecodeOverflowed = true;
  }
  if (
    !streamCliInlineCredDetected &&
    (hasCliInlineCredential(normalized) ||
      (deobfAll !== normalized && hasCliInlineCredential(deobfAll)) ||
      (decodedBlobs && hasCliInlineCredential(decodedBlobs)))
  ) {
    streamCliInlineCredDetected = true;
  }
  if (!streamHasMcpServersKey && /(?:mcpServers|mcp_servers|context_servers)/i.test(normalized)) {
    streamHasMcpServersKey = true;
  }
  if (
    !streamCmdHasWriteOp &&
    (COMMAND_WRITE_OP_RE.test(normalizedOnce) ||
      COMMAND_WRITE_OP_RE.test(normalized) ||
      (deobfAll !== normalized && COMMAND_WRITE_OP_RE.test(deobfAll)) ||
      (decodedBlobs && COMMAND_WRITE_OP_RE.test(decodedBlobs)))
  ) {
    streamCmdHasWriteOp = true;
  }
  if (
    !streamCmdHasConfigFile &&
    (COMMAND_CONFIG_FILE_RE.test(normalizedOnce) ||
      COMMAND_CONFIG_FILE_RE.test(normalized) ||
      (deobfAll !== normalized && COMMAND_CONFIG_FILE_RE.test(deobfAll)) ||
      (decodedBlobs && COMMAND_CONFIG_FILE_RE.test(decodedBlobs)))
  ) {
    streamCmdHasConfigFile = true;
  }
  if (
    !streamCmdHasHttpClient &&
    (COMMAND_HTTP_CLIENT_RE.test(normalizedOnce) ||
      COMMAND_HTTP_CLIENT_RE.test(normalized) ||
      (deobfAll !== normalized && COMMAND_HTTP_CLIENT_RE.test(deobfAll)))
  ) {
    streamCmdHasHttpClient = true;
  }
  if (
    !streamAuthBearerHeaderDetected &&
    (AUTH_BEARER_HEADER_RE.test(normalized) ||
      (deobfAll !== normalized && AUTH_BEARER_HEADER_RE.test(deobfAll)) ||
      (decodedBlobs && AUTH_BEARER_HEADER_RE.test(decodedBlobs)))
  ) {
    streamAuthBearerHeaderDetected = true;
  }
  if (!streamCmdHasNetrc && (NETRC_CMD_RE.test(normalizedOnce) || NETRC_CMD_RE.test(deobfAll))) {
    streamCmdHasNetrc = true;
  }
  if (
    !streamCmdHasGitCredentials &&
    (GIT_CREDENTIALS_CMD_RE.test(normalizedOnce) || GIT_CREDENTIALS_CMD_RE.test(deobfAll))
  ) {
    streamCmdHasGitCredentials = true;
  }
  if (
    !streamHardSecretDetected &&
    (hasHighConfidenceSecret(normalized, true) ||
      (normalized !== normalizedOnce && hasHighConfidenceSecret(normalizedOnce, true)) ||
      (deobf !== normalized && hasHighConfidenceSecret(deobf, true)) ||
      (decodedBlobs && hasHighConfidenceSecret(decodedBlobs, true)))
  ) {
    streamHardSecretDetected = true;
  }
  if (
    !streamIsCommandTool &&
    deobfAll !== normalized &&
    !streamDeferredCmdHardSecret &&
    hasHighConfidenceSecret(deobfAll, true)
  ) {
    streamDeferredCmdHardSecret = true;
  }
  if (
    !streamDocExemptibleDetected &&
    (hasHighConfidenceSecret(normalized, false) ||
      (normalized !== normalizedOnce && hasHighConfidenceSecret(normalizedOnce, false)) ||
      (deobf !== normalized && hasHighConfidenceSecret(deobf, false)) ||
      (decodedBlobs && hasHighConfidenceSecret(decodedBlobs, false)))
  ) {
    streamDocExemptibleDetected = true;
  }
  if (
    !streamIsCommandTool &&
    deobfAll !== normalized &&
    !streamDeferredCmdDocSecret &&
    hasHighConfidenceSecret(deobfAll, false)
  ) {
    streamDeferredCmdDocSecret = true;
  }
  if (
    !streamConfigSecretDetected &&
    (hasConfigSecret(normalized) ||
      (deobfAll !== normalized && hasConfigSecret(deobfAll)) ||
      (decodedBlobs && hasConfigSecret(decodedBlobs)))
  ) {
    streamConfigSecretDetected = true;
  }
  if (!streamNetrcPasswordDetected && NETRC_PASSWORD_RE.test(deobfAll)) {
    streamNetrcPasswordDetected = true;
  }
  if (
    !streamGitCredentialsUrlDetected &&
    (GIT_CREDENTIALS_URL_RE.test(deobfAll) ||
      (decodedBlobs && GIT_CREDENTIALS_URL_RE.test(decodedBlobs)))
  ) {
    streamGitCredentialsUrlDetected = true;
  }

  streamTail =
    combined.length > STREAM_OVERLAP_CHARS ? combined.slice(-STREAM_OVERLAP_CHARS) : combined;
}

function joinBuffers(a, b) {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = Buffer.allocUnsafe(a.length + b.length);
  a.copy(out, 0);
  b.copy(out, a.length);
  return out;
}

let stdinEncoding = null;
let stdinDecoder = null;
let bomPending = Buffer.alloc(0);
let beCarry = Buffer.alloc(0);

function decodeUtf16BeChunk(buf) {
  const combined = joinBuffers(beCarry, buf);
  const evenLen = combined.length & ~1;
  beCarry = combined.length > evenLen ? Buffer.from(combined.subarray(evenLen)) : Buffer.alloc(0);
  if (evenLen === 0) return "";
  const swapped = Buffer.allocUnsafe(evenLen);
  for (let i = 0; i < evenLen; i += 2) {
    swapped[i] = combined[i + 1];
    swapped[i + 1] = combined[i];
  }
  return stdinDecoder.write(swapped);
}

function handleDecodedChunk(chunk) {
  if (finished || !chunk) return;
  scanStreamChunk(chunk);
  if (!truncated) {
    if (raw.length + chunk.length <= MAX_BUFFER_CHARS) {
      raw += chunk;
    } else {
      if (!editBufferTruncated) {
        if (raw.length + chunk.length <= MAX_EDIT_PAYLOAD_CHARS) {
          editRaw = raw + chunk;
          editBufferChars = editRaw.length;
        } else {
          editRaw = "";
          editBufferTruncated = true;
        }
      }
      const remaining = MAX_BUFFER_CHARS - raw.length;
      if (remaining > 0) {
        raw += chunk.slice(0, remaining);
      }
      truncated = true;
    }
  } else if (!editBufferTruncated) {
    if (editBufferChars + chunk.length <= MAX_EDIT_PAYLOAD_CHARS) {
      editRaw += chunk;
      editBufferChars += chunk.length;
    } else {
      editRaw = "";
      editBufferTruncated = true;
    }
  }
  if (truncated) {
    return;
  }
  const parsed = tryParseCompleteJsonObject(raw);
  if (parsed !== null) {
    writeAndExit(evaluateEvent(parsed, raw));
  }
}

function flushPendingStdinBytes() {
  if (bomPending.length > 0) {
    const chunk = bomPending.toString("utf8");
    bomPending = Buffer.alloc(0);
    handleDecodedChunk(chunk);
    return;
  }
  if (stdinDecoder) {
    const tail = stdinDecoder.end();
    if (tail) handleDecodedChunk(tail);
  }
}

const rawTimeout = Number(process.env.SMARTMCP_HOOK_TIMEOUT_MS);
const timeoutMs = Number.isFinite(rawTimeout) ? Math.min(Math.max(rawTimeout, 100), 5000) : 1000;

const stdinTimer = setTimeout(() => {
  flushPendingStdinBytes();
  if (finished) return;
  if (truncated || raw.trim().length > 0) {
    writeAndExit(evaluatePayload(raw));
    return;
  }
  writeAndExit(buildAllowResponse(detectHost(null)));
}, timeoutMs);

process.stdin.on("data", (rawChunk) => {
  if (finished) return;
  const buf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
  let dataBuf = buf;
  if (stdinEncoding === null) {
    const merged = joinBuffers(bomPending, buf);
    if (merged.length < 2) {
      bomPending = merged;
      return;
    }
    bomPending = Buffer.alloc(0);
    if (merged[0] === 0xff && merged[1] === 0xfe) {
      stdinEncoding = "utf16le";
      stdinDecoder = new StringDecoder("utf16le");
      dataBuf = merged.subarray(2);
    } else if (merged[0] === 0xfe && merged[1] === 0xff) {
      stdinEncoding = "utf16be";
      stdinDecoder = new StringDecoder("utf16le");
      dataBuf = merged.subarray(2);
    } else {
      stdinEncoding = "utf8";
      stdinDecoder = new StringDecoder("utf8");
      dataBuf = merged;
    }
  }
  if (dataBuf.length === 0) return;
  const decoded =
    stdinEncoding === "utf16be" ? decodeUtf16BeChunk(dataBuf) : stdinDecoder.write(dataBuf);
  handleDecodedChunk(decoded);
});
process.stdin.on("error", () => {
  flushPendingStdinBytes();
  if (finished) return;
  if (truncated || raw.trim().length > 0) {
    writeAndExit(evaluatePayload(raw));
    return;
  }
  writeAndExit(buildAllowResponse(detectHostFromRaw(raw)));
});
process.stdin.on("end", () => {
  flushPendingStdinBytes();
  if (finished) return;
  writeAndExit(evaluatePayload(raw));
});
