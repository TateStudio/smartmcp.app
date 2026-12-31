import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pkgRoot = path.resolve(__dirname, "..");
const isWindows = process.platform === "win32";

const FORBIDDEN_BRAND_PATTERNS = [
  /smartmcp\s*v2/i,
  /self-host/i,
  /docker\s+compose/i,
  /\bopenbao\b/i,
  /\bvalkey\b/i,
  /\bfalkordb\b/i,
  /\bgraphiti\b/i,
  /\bobsidian\b/i,
  /\brustfs\b/i,
  /\bminio\b/i,
  /\bsupabase\b/i,
  /\bagent-desktop\b/i,
  /\bconcat\b/i,
  /\bastryx\b/i,
  /\bsuperpowers\b/i,
  /\bprism\b/i,
  /\bpowertools\b/i,
];

function runCmd(cmd, args, cwd = pkgRoot) {
  if (isWindows) {
    return execFileSync("cmd.exe", ["/d", "/s", "/c", cmd, ...args], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  }
  return execFileSync(cmd, args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function collectFilesRecursive(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursive(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

const pkgJsonPath = path.join(pkgRoot, "package.json");
const pkgJson = JSON.parse(readFileSync(pkgJsonPath, "utf8"));

assert.equal(pkgJson.name, "@smartmcp/sdk");
assert.equal(pkgJson.private, undefined, "Publishable package must NOT set private: true");
assert.equal(pkgJson.type, "module");
assert.equal(pkgJson.sideEffects, false);
assert.equal(pkgJson.license, "Apache-2.0");
assert.deepEqual(pkgJson.dependencies, {});
assert.deepEqual(pkgJson.devDependencies, {});

for (const [subpath, target] of Object.entries(pkgJson.exports)) {
  if (subpath === "./package.json") continue;
  assert.equal(typeof target, "object", `Export ${subpath} must be an object`);
  const keys = Object.keys(target);
  assert.equal(keys[0], "types", `Export ${subpath} must declare "types" condition first`);
  assert.ok(keys.includes("import"), `Export ${subpath} must declare "import" condition`);
  assert.ok(keys.includes("default"), `Export ${subpath} must declare "default" condition`);
}

console.log("[verify-pack] Building clean dist/...");
rmSync(path.join(pkgRoot, "dist"), { recursive: true, force: true });
runCmd("npm", ["run", "build"]);

console.log("[verify-pack] Running npm pack --json...");
const packJsonRaw = runCmd("npm", ["pack", "--json"]);
const packRecords = JSON.parse(packJsonRaw);
assert.ok(Array.isArray(packRecords) && packRecords.length === 1, "Expected 1 pack record");
const packInfo = packRecords[0];
const tgzPath = path.join(pkgRoot, packInfo.filename);
const tempRoot = mkdtempSync(path.join(os.tmpdir(), "smartmcp-sdk-pack-"));

try {
  assert.ok(existsSync(tgzPath), `Packed tarball missing at ${tgzPath}`);

  const packedPaths = packInfo.files.map((f) => f.path);
  for (const filePath of packedPaths) {
    const allowed =
      filePath === "package.json" ||
      filePath === "README.md" ||
      filePath === "LICENSE" ||
      filePath.startsWith("dist/");
    assert.ok(allowed, `Unexpected file included in npm tarball: ${filePath}`);
    assert.ok(!filePath.startsWith("src/"), `Source file leaked into tarball: ${filePath}`);
    assert.ok(!filePath.includes(".test."), `Test file leaked into tarball: ${filePath}`);
    assert.ok(!filePath.startsWith("scripts/"), `Script file leaked into tarball: ${filePath}`);
  }

  for (const requiredFile of [
    "package.json",
    "README.md",
    "LICENSE",
    "dist/index.js",
    "dist/index.d.ts",
  ]) {
    assert.ok(packedPaths.includes(requiredFile), `Tarball missing required file: ${requiredFile}`);
  }

  const extractDir = path.join(tempRoot, "extracted");
  mkdirSync(extractDir, { recursive: true });
  execFileSync("tar", ["-xzf", tgzPath, "-C", extractDir], { stdio: "pipe" });

  const unpackedPkgDir = path.join(extractDir, "package");
  assert.ok(
    existsSync(path.join(unpackedPkgDir, "package.json")),
    "Extracted package/package.json missing",
  );

  // Verify every declaration & JS entrypoint referenced in package.json exists in extracted tarball
  assert.ok(existsSync(path.join(unpackedPkgDir, pkgJson.main)), `Missing main: ${pkgJson.main}`);
  assert.ok(
    existsSync(path.join(unpackedPkgDir, pkgJson.types)),
    `Missing types: ${pkgJson.types}`,
  );
  for (const [subpath, target] of Object.entries(pkgJson.exports)) {
    if (typeof target === "string") {
      assert.ok(
        existsSync(path.join(unpackedPkgDir, target)),
        `Missing export ${subpath} -> ${target}`,
      );
      continue;
    }
    for (const [cond, rel] of Object.entries(target)) {
      const resolved = path.join(unpackedPkgDir, rel);
      assert.ok(existsSync(resolved), `Missing export ${subpath} (${cond}) -> ${rel}`);
      assert.ok(statSync(resolved).size > 0, `Empty export file ${subpath} (${cond}) -> ${rel}`);
    }
  }

  // Brand firewall check on unpacked package contents
  for (const file of collectFilesRecursive(unpackedPkgDir)) {
    if (file.endsWith(".map")) continue;
    const text = readFileSync(file, "utf8");
    for (const pattern of FORBIDDEN_BRAND_PATTERNS) {
      assert.ok(
        !pattern.test(text),
        `Brand firewall violation (${pattern}) in packed file ${path.relative(unpackedPkgDir, file)}`,
      );
    }
  }

  // Simulate real consumer resolution via node_modules/@smartmcp/sdk
  const consumerDir = path.join(tempRoot, "consumer");
  const consumerPkgDir = path.join(consumerDir, "node_modules", "@smartmcp", "sdk");
  mkdirSync(path.dirname(consumerPkgDir), { recursive: true });
  cpSync(unpackedPkgDir, consumerPkgDir, { recursive: true });
  writeFileSync(
    path.join(consumerDir, "package.json"),
    JSON.stringify({ name: "consumer-smoke", type: "module", private: true }),
  );
  writeFileSync(
    path.join(consumerDir, "verify.mjs"),
    `import assert from "node:assert/strict";
import * as root from "@smartmcp/sdk";
import * as vercel from "@smartmcp/sdk/vercel";
import * as openai from "@smartmcp/sdk/openai";
import * as anthropic from "@smartmcp/sdk/anthropic";
import * as gemini from "@smartmcp/sdk/gemini";
import * as langchain from "@smartmcp/sdk/langchain";

assert.equal(typeof root.SmartMcpClient, "function");
assert.equal(typeof root.SmartMcpError, "function");
assert.equal(typeof root.SmartMcpRateLimitError, "function");
assert.equal(typeof root.SmartMcpApprovalRequiredError, "function");
assert.equal(typeof root.SmartMcpAuthRequiredError, "function");
assert.equal(typeof root.SmartMcpPolicyDeniedError, "function");
assert.equal(typeof root.SmartMcpToolQuarantinedError, "function");
assert.equal(typeof root.SmartMcpOAuth.discoverAuthMetadata, "function");
assert.equal(typeof root.SmartMcpOAuth.generatePkcePair, "function");
assert.equal(typeof root.SmartMcpOAuth.validateAuthorizationCallback, "function");
assert.equal(typeof root.validateAuthorizationCallback, "function");
assert.equal(typeof root.verifySmartMcpWebhook, "function");
assert.equal(typeof root.toVercelAiTools, "function");

assert.equal(typeof vercel.toVercelAiTools, "function");
assert.equal(typeof openai.toOpenAiTools, "function");
assert.equal(typeof openai.handleOpenAiToolCall, "function");
assert.equal(typeof openai.handleOpenAiResponseToolCall, "function");
assert.equal(typeof openai.toOpenAiAgentsMcpConfig, "function");
assert.equal(typeof anthropic.toAnthropicTools, "function");
assert.equal(typeof anthropic.handleAnthropicToolUse, "function");
assert.equal(typeof anthropic.handleAnthropicMessage, "function");
assert.equal(typeof gemini.toGeminiFunctionDeclarations, "function");
assert.equal(typeof gemini.toGeminiTools, "function");
assert.equal(typeof gemini.handleGeminiFunctionCall, "function");
assert.equal(typeof langchain.toLangChainTools, "function");
assert.equal(typeof langchain.wrapLangChainTools, "function");

const client = new root.SmartMcpClient({ apiKey: "smcp_test_1234", profileSlug: "eng" });
assert.equal(client.getMcpUrl(), "https://smartmcp.app/mcp/eng");
assert.equal(typeof client.discoverServer, "function");
assert.equal(typeof client.getTask, "function");
assert.equal(typeof client.updateTask, "function");
assert.equal(typeof client.cancelTask, "function");
assert.equal(typeof client.listResources, "function");
assert.equal(typeof client.readResource, "function");
assert.equal(typeof client.listSkills, "function");
assert.equal(typeof client.getSkill, "function");
assert.equal(JSON.stringify(client).includes("smcp_test_1234"), false);
console.log("CONSUMER_ESM_VERIFY_OK");
`,
  );

  const verifyOut = execFileSync(process.execPath, [path.join(consumerDir, "verify.mjs")], {
    cwd: consumerDir,
    encoding: "utf8",
  });
  assert.match(verifyOut, /CONSUMER_ESM_VERIFY_OK/);

  console.log("[verify-pack] Tarball:", packInfo.filename);
  console.log(
    `[verify-pack] Packed size: ${packInfo.size} bytes; Unpacked size: ${packInfo.unpackedSize} bytes`,
  );
  console.log(`[verify-pack] Packed files (${packedPaths.length}): ${packedPaths.join(", ")}`);
  console.log(
    "[verify-pack] All subpath imports, .d.ts declarations, brand firewall, and consumer smoke checks PASSED.",
  );
} finally {
  rmSync(tempRoot, { recursive: true, force: true });
  rmSync(tgzPath, { force: true });
}
