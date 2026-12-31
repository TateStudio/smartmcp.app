# `smartmcp` — Official Python SDK

Zero-dependency, fully typed Python (`>=3.11`) SDK for **SmartMCP Managed Cloud** (`MCP 2026-07-28` Streamable HTTP, typed discovery/tasks/resources/skills RPCs, RFC 9449 DPoP, REST tool adapters, OAuth 2.1 + PKCE + RFC 9207 `iss` validation, webhook verification, and Control Plane APIs).

## Installation

```bash
pip install smartmcp
```

Zero required runtime dependencies — built purely on Python's standard library (`urllib.request`, `asyncio`, `hashlib`, `hmac`, `secrets`, `json`, `dataclasses`).

Optional extras for native framework integrations and `httpx` connection pooling:

```bash
pip install "smartmcp[async]"       # httpx AsyncClient transport
pip install "smartmcp[openai]"      # OpenAI Chat / Responses / Agents SDK
pip install "smartmcp[anthropic]"   # Anthropic Messages API
pip install "smartmcp[google-adk]"  # Google ADK FunctionTool & Streamable HTTP
pip install "smartmcp[langchain]"   # LangChain StructuredTool
pip install "smartmcp[crewai]"      # CrewAI BaseTool
pip install "smartmcp[all]"
```

## Quick Start (Sync & Async)

```python
import os
from smartmcp import SmartMcpClient

with SmartMcpClient(
    base_url="https://smartmcp.app",
    api_key=os.environ["SMARTMCP_API_KEY"],
    profile_slug="engineering",
    default_servers=["github", "linear"],
    max_retries=2,  # honors 429 Retry-After; retries 503 only on GET/HEAD, safe read RPCs, or explicit idempotency_key
) as client:
    discovered = client.discover_server()
    client.initialize()
    tools = client.list_tools()
    result = client.call_tool("github__list_issues", {"state": "open"})
    skills = client.list_skills()
    resources = client.list_resources()
```

### MCP `2026-07-28` Typed Helpers & RFC 9449 DPoP

Both `SmartMcpClient` and `AsyncSmartMcpClient` expose typed wrappers for MCP `2026-07-28` capabilities — `discover_server()`, `get_task()`, `update_task()`, `cancel_task()`, `list_resources()`, `read_resource()`, `list_skills()`, and `get_skill()` — as well as `dpop_proof_provider` (sync or async `(method, url, access_token[, nonce]) -> str`) to attach RFC 9449 `Authorization: DPoP <token>` + `DPoP` sender-constrained proofs with automatic single-retry `DPoP-Nonce` challenge handling (§8/§9) on every gateway, Control Plane, and OAuth token request. All HTTP requests (including OAuth discovery and token exchanges) reject HTTP 3xx redirects fail-closed.

Async usage (`httpx` when installed, or automatic `asyncio.to_thread` stdlib fallback):

```python
import asyncio, os
from smartmcp import AsyncSmartMcpClient

async def main() -> None:
    async with AsyncSmartMcpClient(
        api_key=os.environ["SMARTMCP_API_KEY"],
        profile_slug="engineering",
    ) as client:
        await client.initialize()
        res = await client.call_tool("github__list_issues", {"state": "open"})
        print(res)

asyncio.run(main())
```

## Drop-In Framework Adapters

```python
from smartmcp.adapters.openai import (
    to_openai_tools,
    to_openai_responses_tools,
    handle_openai_tool_call,
    handle_openai_response_tool_call,
    openai_agents_mcp_params,
)
from smartmcp.adapters.anthropic import (
    to_anthropic_tools,
    handle_anthropic_tool_use,
    handle_anthropic_message,
)
from smartmcp.adapters.gemini import to_gemini_tools, handle_gemini_function_call
from smartmcp.adapters.google_adk import google_adk_connection_params, to_google_adk_functions
from smartmcp.adapters.langchain import to_langchain_tools
from smartmcp.adapters.crewai import to_crewai_tools
```

### OpenAI Agents SDK & Google ADK Native MCP

```python
params = openai_agents_mcp_params(client)
# MCPServerStreamableHttp(params=params)

adk_params = google_adk_connection_params(client)
# StreamableHTTPConnectionParams(**adk_params)
```

## Connect Links, MRTR Approvals & Governance

```python
# Hosted end-user OAuth Connect Link
link = client.create_connect_link(profile_id, server_id, external_user_id="user_123")
print("Open to authorize:", link["connectUrl"])
completed = client.wait_for_connect_link(link["id"], timeout_sec=300)

# Human MRTR approvals & Active Immune skill scanning
approvals = client.list_approvals(status="pending")
client.decide_approval(approvals[0]["id"], "approved", note="Verified change ticket")

scan = client.scan_skill(content="# My Skill\nSafe read-only instructions.")
assert not scan["blocked"]

runs = client.list_delegation_runs(profile_id=profile_id)
roi = client.get_net_roi(days=30, profile_id=profile_id)
```

## OAuth 2.1 + PKCE (`S256`) & Signed Webhooks

```python
from smartmcp.oauth import (
    discover_auth_metadata,
    create_authorization_request,
    validate_authorization_callback,
    exchange_authorization_code,
    refresh_access_token,
)
from smartmcp.webhook import verify_smartmcp_webhook

meta = discover_auth_metadata("https://smartmcp.app", profile_slug="engineering")
auth_req = create_authorization_request(
    meta,
    client_id="my-client-id",
    redirect_uri="http://127.0.0.1:8765/callback",
)
# Redirect user to auth_req.authorization_url, validate RFC 9207 iss & CSRF state, then exchange:
validate_authorization_callback(
    auth_req,
    returned_state=callback_params["state"],
    returned_iss=callback_params.get("iss"),
)
tokens = exchange_authorization_code(
    meta,
    code=callback_params["code"],
    redirect_uri=auth_req.redirect_uri,
    client_id=auth_req.client_id,
    code_verifier=auth_req.code_verifier,
)

# Verify inbound SmartMCP webhook deliveries (ISO-8601 or Unix epoch + replay nonce cache):
seen_nonces: set[str] = set()
valid = verify_smartmcp_webhook(
    raw_body,
    request_headers["X-SmartMCP-Timestamp"],
    request_headers["X-SmartMCP-Nonce"],
    request_headers["X-SmartMCP-Signature-256"],
    signing_secret,
    seen_nonces=seen_nonces,
)
```

## Typed Security & Governance Errors

- `SmartMcpRateLimitError` (`429` / `-32048` / `-32043` with `retry_after_sec`, `limit`, `remaining`, `reset`)
- `SmartMcpApprovalRequiredError` (MRTR approval pause with `approval_id`, `approval_url`, `elicitation`)
- `SmartMcpAuthRequiredError` (`401` / `-32001` with `authorization_url`, `connect_url`, `elicitation`)
- `SmartMcpPolicyDeniedError` (`403` / `-32041` / `-32042` / `-32045` / `-32046` / `-32047`)
- `SmartMcpToolQuarantinedError` (`409` / `-32040` rug-pull manifest quarantine)
- `SmartMcpTimeoutError` (wait timeout for `wait_for_approval` / `wait_for_connect_link`)

## Security Guarantee

`smartmcp` only sends your scoped SmartMCP API key (`smcp_...`) or SmartMCP OAuth 2.1 access token to your configured SmartMCP gateway. Raw upstream vendor secrets stay sealed inside SmartMCP Vault and are injected solely by SmartMCP's egress supervisor.
