import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const join = (sep, ...parts) => parts.join(sep);

test("public repository contains required root docs, license, 12 guides, and 10 official skills", () => {
  for (const rel of [
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "server.json",
    "docs/README.md",
    "skills/README.md",
    "packages/sdk-ts/LICENSE",
    "packages/sdk-py/LICENSE",
    "packages/smartmcp-plugin/LICENSE",
    "installers/install-bridge.sh",
    "installers/install-bridge.ps1",
    "Formula/smartmcp-bridge.rb",
  ]) {
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `Missing required public file: ${rel}`);
  }

  const docs = fs
    .readdirSync(path.join(ROOT, "docs"))
    .filter((f) => f.endsWith(".md") && f !== "README.md");
  assert.equal(docs.length, 12, `Expected 12 customer docs, found ${docs.length}`);

  const skills = fs
    .readdirSync(path.join(ROOT, "skills"), { withFileTypes: true })
    .filter((e) => e.isDirectory());
  assert.equal(skills.length, 10, `Expected 10 official skills, found ${skills.length}`);
  for (const dir of skills) {
    assert.ok(
      fs.existsSync(path.join(ROOT, "skills", dir.name, "SKILL.md")),
      `Missing SKILL.md in skills/${dir.name}`,
    );
  }
});

test("bundled Secret Guard hooks block synthetic credentials and allow benign edits", async () => {
  const scripts = [
    path.join(ROOT, "packages", "smartmcp-plugin", "scripts", "smartmcp-secret-guard.mjs"),
    path.join(ROOT, "plugins", "antigravity", "scripts", "secret-guard.mjs"),
    path.join(ROOT, "plugins", "cursor", "scripts", "smartmcp-secret-guard.mjs"),
  ];

  const syntheticStripe = join("_", "sk", "live", "51H1234567890abcdefghij123456");
  const syntheticGithub = join("_", "ghp", "1234567890abcdefghij1234567890");

  for (const scriptPath of scripts) {
    const blocked = JSON.parse(
      execFileSync(process.execPath, [scriptPath], {
        input: JSON.stringify({
          toolCall: {
            name: "write_file",
            args: { Path: "src/app.ts", Content: `export const k = "${syntheticStripe}";` },
          },
        }),
        encoding: "utf8",
      }).trim(),
    );
    assert.equal(blocked.decision, "deny", `Expected ${scriptPath} to deny Stripe key`);

    const blockedGh = JSON.parse(
      execFileSync(process.execPath, [scriptPath], {
        input: JSON.stringify({
          tool_name: "Write",
          tool_input: { file_path: "notes.txt", content: syntheticGithub },
        }),
        encoding: "utf8",
      }).trim(),
    );
    assert.equal(blockedGh.decision, "deny", `Expected ${scriptPath} to deny GitHub token`);

    const allowed = JSON.parse(
      execFileSync(process.execPath, [scriptPath], {
        input: JSON.stringify({
          toolCall: {
            name: "write_file",
            args: { Path: "README.md", Content: "SmartMCP connects assistants safely." },
          },
        }),
        encoding: "utf8",
      }).trim(),
    );
    assert.equal(allowed.decision, "allow", `Expected ${scriptPath} to allow benign text`);
  }

  // OpenCode & Pi ESM hooks
  const opencodeMod = await import(
    pathToFileURL(path.join(ROOT, "packages", "smartmcp-plugin", ".opencode", "plugins", "index.js"))
      .href
  );
  const v1 = opencodeMod.server();
  await assert.rejects(
    () => v1["tool.execute.before"]({ args: { content: syntheticStripe } }),
    /SmartMCP Secret Guard/,
  );

  const piMod = await import(
    pathToFileURL(path.join(ROOT, "packages", "smartmcp-plugin", "pi-extension", "index.js")).href
  );
  const handlers = new Map();
  piMod.default({ on: (name, fn) => handlers.set(name, fn) });
  const decision = handlers.get("before_tool_call")?.({ args: { token: syntheticStripe } });
  assert.equal(decision?.decision, "deny");
});
