#!/usr/bin/env node
/**
 * SmartMCP Outbound Bridge Relay Executor for Google Antigravity (`agy` CLI & Desktop App).
 *
 * Bundled standalone copy for the Antigravity sidecar plugin.
 * Connects this workstation's local Antigravity environment to SmartMCP Cloud's
 * Universal Native Agent Mediator (`/v1/bridge/agents/{agentId}/*`) over authenticated
 * outbound HTTPS/SSE — zero open inbound ports, zero shell interpolation, zero secrets on disk.
 *
 * Execution Modes (`--execution-mode` / `SMARTMCP_ANTIGRAVITY_EXECUTION_MODE`):
 *   - headless    (default; preserves existing background `agy --print` behavior)
 *   - visible     (creates/updates genuine visible native Antigravity Desktop conversations via agentapi)
 *   - interactive (streaming Antigravity CLI terminal surface, labeled separately from Desktop App)
 *   - automatic   (selects visible when Desktop App + project are available, else headless unless visibility=required)
 *
 * Required environment variables:
 *   SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN (or SMARTMCP_BRIDGE_TOKEN)
 *   SMARTMCP_ANTIGRAVITY_AGENT_ID     (or --agent-id <uuid>)
 */

import { createBridgeRuntime } from "./bridge-core.mjs";
import { parseConfig, validateGatewayUrl } from "./config.mjs";
import { runDoctor } from "./doctor.mjs";

async function main() {
  const opts = parseConfig(process.argv.slice(2), process.env);
  if (opts.doctor) {
    const report = runDoctor(opts);
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.ok ? 0 : 1);
  }
  if (!opts.token) {
    console.error("ERROR: Set SMARTMCP_ANTIGRAVITY_BRIDGE_TOKEN (or SMARTMCP_BRIDGE_TOKEN).");
    process.exit(1);
  }
  if (!opts.agentId) {
    console.error("ERROR: Set SMARTMCP_ANTIGRAVITY_AGENT_ID or pass --agent-id <uuid>.");
    process.exit(1);
  }
  validateGatewayUrl(opts.gatewayUrl);

  const runtime = createBridgeRuntime(opts);

  const shutdown = async (signal) => {
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        component: "smartmcp-antigravity-bridge",
        event: "shutdown_signal",
        signal,
      }),
    );
    await runtime.stop();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));

  await runtime.start();
}

main().catch((err) => {
  console.error(`[bridge] fatal: ${err.message}`);
  process.exit(1);
});
