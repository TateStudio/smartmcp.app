#!/usr/bin/env node
/**
 * Fail-closed safety & link audit for the public SmartMCP open-source repository.
 * Ensures zero proprietary paths, zero leaked secrets, zero internal brand terms,
 * zero invalid JSON manifests, and zero broken relative Markdown links.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const EXPECTED_REPO = "TateStudio/smartmcp.app";
const FORBIDDEN_PATHS = [
  /^services\//i,
  /^apps\//i,
  /^crates\//i,
  /^docker\//i,
  /^infra\//i,
  /^packages\/db-schema\//i,
  /^packages\/contracts\//i,
  /^packages\/ui\//i,
  /^\.agents\//i,
  /^\.claude\//i,
  /^notebooks\//i,
  /(^|\/)\.env(\.|$)/i,
  /\.(pem|key|crt|p12|pyc)$/i,
];

const FORBIDDEN_BRANDS = [
  /\bopenbao\b/i,
  /\bvalkey\b/i,
  /\bfalkordb\b/i,
  /\bgraphiti\b/i,
  /\bobsidian\b/i,
  /\brustfs\b/i,
  /\bminio\b/i,
  /\bsupabase\b/i,
  /\bkyverno\b/i,
  /\bSmartMCP\s+v2\b/i,
  /\bself-?host(?:ed|ing)?\b/i,
  /\bdocker[\s-]+compose\b/i,
  /\bagent-desktop\b/i,
  /\bconcat\b/i,
  /\bastryx\b/i,
  /\bsuperpowers\b/i,
  /\bprism\b/i,
  /\bpowertools\b/i,
  /\bcomposio\b/i,
  /\bhindsight\b/i,
  /\bskillspector\b/i,
];

const BRAND_SKIP = new Set([
  "packages/sdk-ts/scripts/verify-pack.mjs",
  "scripts/verify-public-safety.mjs",
]);

const SECRET_RULES = [
  /\bsk_live_[0-9A-Za-z]{20,}\b/,
  /\bsk-ant-api03-[0-9A-Za-z_-]{20,}\b/,
  /\bsk-proj-[0-9A-Za-z_-]{20,}\b/,
  /\bgh[pousr]_[0-9A-Za-z]{24,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
];

const SECRET_SKIP = new Set(["tests/public-smoke.test.mjs"]);

function walk(dir, relBase = "", out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules" || entry.name === "dist" || entry.name === "__pycache__") {
      continue;
    }
    const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, rel, out);
    else if (entry.isFile()) out.push({ rel, full });
  }
  return out;
}

const files = walk(ROOT);
const errors = [];

for (const { rel, full } of files) {
  for (const re of FORBIDDEN_PATHS) {
    if (re.test(rel)) errors.push(`FORBIDDEN_PATH: ${rel}`);
  }

  const ext = path.extname(rel).toLowerCase();
  const isText =
    [".md", ".ts", ".js", ".mjs", ".json", ".py", ".sh", ".ps1", ".rb", ".yaml", ".yml", ".toml", ".txt", ".svg"].includes(ext) ||
    path.basename(rel) === "LICENSE";
  if (!isText) continue;

  const text = fs.readFileSync(full, "utf8");

  if (ext === ".json") {
    try {
      JSON.parse(text);
    } catch (err) {
      errors.push(`INVALID_JSON: ${rel} (${err.message})`);
    }
  }

  if (!BRAND_SKIP.has(rel)) {
    for (const re of FORBIDDEN_BRANDS) {
      const m = re.exec(text);
      if (m) errors.push(`BRAND_LEAK: ${rel} matched ${JSON.stringify(m[0])}`);
    }
  }

  if (!SECRET_SKIP.has(rel)) {
    for (const re of SECRET_RULES) {
      const m = re.exec(text);
      if (m) errors.push(`SECRET_LEAK: ${rel} matched ${re}`);
    }
  }

  if (ext === ".md") {
    const lines = text.split(/\r?\n/);
    let inFence = false;
    for (const line of lines) {
      if (/^\s*```/.test(line)) {
        inFence = !inFence;
        continue;
      }
      if (inFence) continue;
      for (const m of line.matchAll(/\[[^\]]*\]\(([^)]+)\)|(?:href|src|srcset)="([^"]+)"/g)) {
        const href = (m[1] || m[2] || "").trim();
        if (!href || href.startsWith("#") || /^https?:\/\//i.test(href) || href.startsWith("mailto:")) continue;
        const clean = href.split("#")[0].split("?")[0];
        if (!clean) continue;
        if (clean.startsWith("/")) {
          errors.push(`BARE_WEB_ROOT_LINK: ${rel} -> ${href}`);
          continue;
        }
        const resolved = path.resolve(path.dirname(full), clean);
        if (!fs.existsSync(resolved)) {
          errors.push(`BROKEN_REL_LINK: ${rel} -> ${href}`);
        }
      }
    }
  }
}

if (errors.length > 0) {
  console.error(`Public safety verification FAILED (${errors.length} issue(s)):`);
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log(`Public safety verification PASSED (${files.length} files verified for ${EXPECTED_REPO}, 0 leaks, 0 broken links).`);
