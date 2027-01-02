"""Unit tests for sync & async SmartMCP Python clients using a local HTTP stub."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
import json
import threading
from typing import Any
import unittest
from unittest import mock

from smartmcp import (
    PROTOCOL_VERSION,
    AsyncSmartMcpClient,
    SmartMcpApprovalRequiredError,
    SmartMcpAuthRequiredError,
    SmartMcpClient,
    SmartMcpConfig,
    SmartMcpError,
    SmartMcpPolicyDeniedError,
    SmartMcpRateLimitError,
    SmartMcpTimeoutError,
    SmartMcpToolQuarantinedError,
)
from smartmcp.models import McpTaskResult


class _StubState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.force_rate_limit_count = 0
        self.force_503_count = 0
        self.force_dpop_nonce_count = 0
        self.force_error_mode: str | None = None
        self.approval_polls = 0
        self.connect_link_polls = 0


def _start_stub_server() -> tuple[ThreadingHTTPServer, _StubState, str]:
    state = _StubState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_json(self) -> Any:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            return json.loads(raw.decode("utf-8")) if raw else None

        def _send_json(
            self,
            payload: Any,
            status: int = 200,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            encoded = json.dumps(payload).encode("utf-8") if payload is not None else b""
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            if extra_headers:
                for key, val in extra_headers.items():
                    self.send_header(key, val)
            self.end_headers()
            if encoded:
                self.wfile.write(encoded)

        def _record(self, method: str, body: Any = None) -> None:
            state.requests.append(
                {
                    "method": method,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
            )

        def _maybe_force_error(self) -> bool:
            if state.force_dpop_nonce_count > 0:
                state.force_dpop_nonce_count -= 1
                self._send_json(
                    {"error": "use_dpop_nonce", "message": "Fresh DPoP nonce required"},
                    status=401,
                    extra_headers={
                        "WWW-Authenticate": 'DPoP algs="ES256 EdDSA", error="use_dpop_nonce"',
                        "DPoP-Nonce": "py-srv-nonce-1",
                    },
                )
                return True
            if state.force_rate_limit_count > 0:
                state.force_rate_limit_count -= 1
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32048,
                            "message": "Rate limit exceeded",
                            "data": {"retryAfterSec": 10},
                        },
                    },
                    status=429,
                    extra_headers={
                        "Retry-After": "22",
                        "X-RateLimit-Limit": "60",
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": "1797483000",
                    },
                )
                return True
            if state.force_503_count > 0:
                state.force_503_count -= 1
                self._send_json(
                    {"error": "CIRCUIT_BREAKER_OPEN", "message": "Transient 503"},
                    status=503,
                    extra_headers={"Retry-After": "0"},
                )
                return True
            if state.force_error_mode == "quarantined":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32040,
                            "message": "Tool manifest changed",
                            "data": {
                                "tool": "github__list_issues",
                                "trustStatus": "quarantined",
                                "codeKey": "TOOL_QUARANTINED",
                            },
                        },
                    },
                    status=409,
                )
                return True
            if state.force_error_mode == "policy_denied":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32041,
                            "message": "Blocked by CEL policy",
                            "data": {"codeKey": "POLICY_DENIED_CEL"},
                        },
                    },
                    status=403,
                )
                return True
            if state.force_error_mode == "prompt_injection_403":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32047,
                            "message": "Prompt injection blocked",
                            "data": {"codeKey": "PROMPT_INJECTION_BLOCKED"},
                        },
                    },
                    status=403,
                )
                return True
            if state.force_error_mode == "prompt_injection_bare_200":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32047,
                            "message": "Prompt injection blocked without codeKey",
                        },
                    },
                    status=200,
                )
                return True
            if state.force_error_mode == "upstream_rate_limit_32042":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32042,
                            "message": "Upstream rate limit hit",
                            "data": {"codeKey": "UPSTREAM_RATE_LIMITED", "retryAfterSec": 6},
                        },
                    },
                    status=200,
                )
                return True
            if state.force_error_mode == "rate_limit_32048_200":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32048,
                            "message": "Rate limit exceeded in 200 envelope",
                            "data": {"codeKey": "RATE_LIMIT_EXCEEDED", "retryAfterSec": 8},
                        },
                    },
                    status=200,
                )
                return True
            if state.force_error_mode == "auth_required":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32001,
                            "message": "Upstream OAuth sign-in required",
                            "data": {
                                "codeKey": "UPSTREAM_AUTH_REQUIRED",
                                "serverId": "srv-1",
                                "connectUrl": "https://smartmcp.app/catalog?connectServer=srv-1",
                                "authorizationUrl": "https://smartmcp.app/oauth/start?server=srv-1",
                                "elicitation": {
                                    "method": "elicitation/create",
                                    "mode": "url",
                                    "url": "https://smartmcp.app/catalog?connectServer=srv-1",
                                },
                            },
                        },
                    },
                    status=401,
                )
                return True
            if state.force_error_mode == "approval_pending_rpc":
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {
                            "code": -32041,
                            "message": "MRTR approval pending",
                            "data": {
                                "approvalId": "apr-pending-1",
                                "approvalUrl": "https://smartmcp.app/approvals?id=apr-pending-1",
                                "status": "pending",
                            },
                        },
                    },
                    status=202,
                )
                return True
            return False

        def do_DELETE(self) -> None:
            self._record("DELETE")
            if self.path.startswith("/api/v1/triggers"):
                self._send_json({"deletedId": "trg-1"})
                return
            if self.path.startswith("/api/v1/servers/srv-1/oauth/disconnect"):
                self._send_json({"revokedCount": 1, "serverId": "srv-1"})
                return
            if self.path.startswith("/mcp") or self.path.startswith("/v1/p/"):
                self._send_json(None, status=204)
                return
            self._send_json({"error": "not_found"}, status=404)

        def do_GET(self) -> None:
            self._record("GET")
            if self._maybe_force_error():
                return

            if self.path.startswith("/mcp/eng/tools") or self.path.startswith("/v1/p/prof-1/tools"):
                fmt = "gemini" if "format=gemini" in self.path else "openai"
                self._send_json(
                    {
                        "tools": [
                            {
                                "type": "function",
                                "function": {"name": "github__list_issues"},
                            }
                            if fmt == "openai"
                            else {
                                "name": "github__list_issues",
                                "description": "List GitHub issues",
                                "parameters": {"type": "object", "properties": {}},
                            }
                        ]
                    }
                )
                return

            if self.path == "/api/v1/redirect-300":
                self.send_response(300)
                self.send_header("Location", "https://evil.example/multiple-choices")
                self.send_header("Content-Type", "application/json")
                body = b'{"error":"multiple_choices"}'
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/api/v1/profiles"):
                self._send_json(
                    {"profiles": [{"id": "prof-1", "slug": "eng", "name": "Engineering"}]}
                )
                return

            if self.path.startswith("/api/v1/approvals/mrtr"):
                state.approval_polls += 1
                status = "approved" if state.approval_polls >= 2 else "pending"
                self._send_json(
                    {
                        "approvals": [
                            {
                                "id": "apr-1",
                                "toolName": "stripe__refund",
                                "status": status,
                            }
                        ]
                    }
                )
                return

            if self.path.startswith("/api/v1/access-requests"):
                self._send_json({"requests": [{"id": "req-1", "status": "pending"}]})
                return

            if self.path.startswith("/api/v1/a2a/runs"):
                self._send_json({"runs": [{"id": "run-1", "mode": "swarm"}]})
                return

            if self.path.startswith("/api/v1/triggers"):
                self._send_json({"triggers": [{"id": "trg-1", "providerSlug": "github"}]})
                return

            if self.path.startswith("/api/v1/analytics/net-roi"):
                self._send_json({"windowDays": 30, "summary": {"totalCalls": 42}})
                return

            if self.path.startswith("/api/v1/topology"):
                self._send_json({"tenantId": "ten-1", "profiles": [], "servers": []})
                return

            if self.path == "/api/v1/connect-links/lnk-1":
                state.connect_link_polls += 1
                status = "completed" if state.connect_link_polls >= 2 else "pending"
                self._send_json(
                    {
                        "connectLink": {
                            "id": "lnk-1",
                            "status": status,
                            "connectUrl": "https://smartmcp.app/connect/lnk-1",
                        }
                    }
                )
                return

            if self.path.startswith("/api/v1/connect-links"):
                self._send_json({"connectLinks": [{"id": "lnk-1", "status": "pending"}]})
                return

            if self.path == "/api/v1/servers/srv-1/oauth/status":
                self._send_json({"serverId": "srv-1", "hasUserGrant": True})
                return

            self._send_json({"error": "not_found"}, status=404)

        def do_PATCH(self) -> None:
            body = self._read_json()
            self._record("PATCH", body)
            if self.path == "/api/v1/access-requests":
                self._send_json(
                    {
                        "request": {
                            "id": body["id"],
                            "status": body["decision"],
                            "decisionNote": body.get("decisionNote"),
                        }
                    }
                )
                return
            self._send_json({"error": "not_found"}, status=404)

        def do_POST(self) -> None:
            body = self._read_json()
            self._record("POST", body)
            if self._maybe_force_error():
                return

            if self.path.startswith("/mcp/eng/tools/") or self.path.startswith("/v1/p/prof-1/tools/"):
                self._send_json(
                    {
                        "ok": True,
                        "tool": "github__list_issues",
                        "result": {"content": [{"type": "text", "text": "ok"}]},
                    }
                )
                return

            if self.path.startswith("/mcp") or self.path.startswith("/v1/p/"):
                rpc_method = body.get("method")
                rpc_id = body.get("id")
                if rpc_method == "initialize":
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "protocolVersion": PROTOCOL_VERSION,
                                "capabilities": {"tools": {}},
                            },
                        },
                        extra_headers={"Mcp-Session-Id": "py-sess-42"},
                    )
                    return
                if rpc_method == "server/discover":
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "protocolVersion": PROTOCOL_VERSION,
                                "supportedVersions": [PROTOCOL_VERSION],
                                "serverInfo": {"name": "smartmcp-dataplane", "version": "1.0.0"},
                                "capabilities": {
                                    "tools": {},
                                    "resources": {},
                                    "extensions": {
                                        "io.modelcontextprotocol/tasks": {},
                                        "io.modelcontextprotocol/skills": {"directoryRead": True},
                                    },
                                },
                                "instructions": "SmartMCP unified gateway.",
                            },
                        }
                    )
                    return
                if rpc_method == "tasks/get":
                    tid = (body.get("params") or {}).get("taskId")
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "resultType": "complete",
                                "taskId": tid,
                                "status": "working",
                                "tier": "tier_2_elevated",
                                "cancelRequested": False,
                                "delegationRunId": "run-42",
                                "tainted": True,
                                "taintSourceTool": "web__fetch",
                                "responsibleSub": "usr_alice",
                                "inputRequests": {},
                                "errorCode": -32042,
                                "protocolVersion": PROTOCOL_VERSION,
                            },
                        }
                    )
                    return
                if rpc_method == "tasks/update":
                    params = body.get("params") or {}
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "taskId": params.get("taskId"),
                                "status": "completed",
                                "approvalStatus": "approved",
                                "protocolVersion": PROTOCOL_VERSION,
                            },
                        }
                    )
                    return
                if rpc_method == "tasks/cancel":
                    tid = (body.get("params") or {}).get("taskId")
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "taskId": tid,
                                "status": "cancelled",
                                "protocolVersion": PROTOCOL_VERSION,
                            },
                        }
                    )
                    return
                if rpc_method == "resources/list":
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "resources": [
                                    {
                                        "uri": "smartmcp://catalog/map",
                                        "name": "connected-catalog-map",
                                        "mimeType": "text/plain",
                                    }
                                ]
                            },
                        }
                    )
                    return
                if rpc_method == "resources/read":
                    uri = (body.get("params") or {}).get("uri")
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "contents": [
                                    {
                                        "uri": uri,
                                        "mimeType": "text/plain",
                                        "text": "github: list_issues",
                                    }
                                ]
                            },
                        }
                    )
                    return
                if rpc_method == "skills/list":
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "skills": [
                                    {
                                        "uri": "skill://smartmcp-quickstart/SKILL.md",
                                        "slug": "smartmcp-quickstart",
                                        "name": "SmartMCP Cloud Quickstart",
                                        "description": "Quickstart",
                                    }
                                ],
                                "ttlMs": 300000,
                                "cacheScope": "public",
                            },
                        }
                    )
                    return
                if rpc_method == "skills/get":
                    params = body.get("params") or {}
                    slug = params.get("slug") or "smartmcp-quickstart"
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "skill": {
                                    "slug": slug,
                                    "uri": f"skill://{slug}/SKILL.md",
                                },
                                "content": "# Quickstart\n",
                                "ttlMs": 300000,
                                "cacheScope": "public",
                            },
                        }
                    )
                    return
                if rpc_method == "tools/list":
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "github__list_issues",
                                        "description": "List GitHub issues",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {"state": {"type": "string"}},
                                        },
                                    }
                                ]
                            },
                        }
                    )
                    return
                if rpc_method == "tools/call":
                    tool_name = (body.get("params") or {}).get("name")
                    if tool_name == "stripe__refund":
                        self._send_json(
                            {
                                "jsonrpc": "2.0",
                                "id": rpc_id,
                                "result": {
                                    "content": [{"type": "text", "text": "Approval required"}],
                                    "isError": False,
                                    "approvalRequired": True,
                                    "mrtrStatus": "input_required",
                                    "approvalId": "apr-mrtr-9",
                                    "approvalUrl": "https://smartmcp.app/approvals?id=apr-mrtr-9",
                                    "requestState": "v1.payload.sig",
                                    "elicitation": {"method": "elicitation/create", "mode": "url"},
                                },
                            }
                        )
                        return
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "content": [{"type": "text", "text": "[]"}],
                                "isError": False,
                            },
                        }
                    )
                    return

            if self.path == "/api/v1/profiles":
                self._send_json(
                    {"profile": {"id": "prof-new", "name": body["name"], "slug": "eng-new"}},
                    status=201,
                )
                return

            if self.path == "/api/v1/approvals/mrtr":
                self._send_json(
                    {
                        "approval": {
                            "id": body["approvalId"],
                            "status": body["decision"],
                            "decisionReason": body.get("reason"),
                        }
                    }
                )
                return

            if self.path == "/api/v1/access-requests":
                self._send_json(
                    {"request": {"id": "req-2", "catalogSlug": "stripe", "status": "pending"}},
                    status=201,
                )
                return

            if self.path == "/api/v1/skills/scan":
                if body.get("format") == "sarif":
                    self._send_json({"version": "2.1.0", "runs": []})
                else:
                    self._send_json(
                        {"report": {"verdict": "safe", "riskScore": 0, "blocked": False}}
                    )
                return

            if self.path == "/api/v1/triggers":
                self._send_json(
                    {
                        "trigger": {"id": "trg-2", "providerSlug": body["providerSlug"]},
                        "ingressToken": "smcp_trg_123",
                        "ingressUrl": "https://smartmcp.app/api/v1/triggers/ingest/trg-2",
                    },
                    status=201,
                )
                return

            if self.path == "/api/v1/connect-links":
                self._send_json(
                    {
                        "connectLink": {
                            "id": "lnk-1",
                            "status": "pending",
                            "connectUrl": "https://smartmcp.app/connect/lnk-1",
                        }
                    },
                    status=201,
                )
                return

            if self.path == "/api/v1/servers/srv-1/oauth/connect":
                self._send_json(
                    {
                        "authorizationUrl": "https://provider.example/auth",
                        "state": "st-1",
                    }
                )
                return

            self._send_json({"error": "not_found"}, status=404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, state, f"http://{host}:{port}"


class SmartMcpClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.state, self.base_url = _start_stub_server()
        self.client = SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_test_py_key",
            profile_slug="eng",
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_mcp_lifecycle_context_manager_and_delete_cleanup(self) -> None:
        with SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_test_py_key",
            profile_slug="eng",
            surface="shared_channel",
            acting_user="alice@acme.io",
            validation_mode="tool_result",
            default_servers=["github"],
            default_tools=["github__*"],
            hide_sensitive=True,
        ) as client:
            init_res = client.initialize()
            self.assertEqual(init_res["protocolVersion"], PROTOCOL_VERSION)
            self.assertEqual(client.session_id, "py-sess-42")
            self.assertEqual(
                client.mcp_url,
                f"{self.base_url}/mcp/eng?servers=github&tools=github__%2A&hide_sensitive=true",
            )
            hdrs = client.auth_headers()
            self.assertEqual(hdrs["Authorization"], "Bearer smcp_test_py_key")
            self.assertEqual(hdrs["MCP-Protocol-Version"], PROTOCOL_VERSION)
            self.assertEqual(hdrs["X-SmartMCP-Surface"], "shared_channel")
            self.assertEqual(hdrs["X-SmartMCP-Acting-User"], "alice@acme.io")
            self.assertEqual(hdrs["X-SmartMCP-Validation-Mode"], "tool_result")

            listed = client.list_tools()
            self.assertEqual(len(listed["tools"]), 1)

            called = client.call_tool(
                "github__list_issues",
                {"state": "open"},
                max_response_tokens=1024,
                idempotency_key="idem-py-1",
                timeout_sec=12.0,
            )
            self.assertFalse(called["isError"])

        self.assertIsNone(client.session_id)
        self.assertEqual(len(self.state.requests), 4)
        req0, req1, req2, req3 = self.state.requests
        self.assertEqual(req0["headers"]["mcp-method"], "initialize")
        self.assertEqual(req0["headers"]["x-smartmcp-surface"], "shared_channel")
        self.assertEqual(req0["headers"]["x-smartmcp-acting-user"], "alice@acme.io")
        self.assertEqual(req0["headers"]["x-smartmcp-validation-mode"], "tool_result")

        self.assertIn("servers=github", req1["path"])
        self.assertIn("hide_sensitive=true", req1["path"])
        self.assertEqual(req1["headers"]["mcp-session-id"], "py-sess-42")

        self.assertEqual(req2["headers"]["mcp-name"], "github__list_issues")
        self.assertEqual(req2["body"]["params"]["maxResponseTokens"], 1024)
        self.assertEqual(
            req2["body"]["params"]["_meta"],
            {"io.smartmcp/idempotencyKey": "idem-py-1"},
        )

        self.assertEqual(req3["method"], "DELETE")
        self.assertEqual(req3["path"], "/mcp/eng")
        self.assertEqual(req3["headers"]["mcp-session-id"], "py-sess-42")
        self.assertEqual(req3["headers"]["mcp-protocol-version"], PROTOCOL_VERSION)

    def test_profile_id_and_default_routing_modes(self) -> None:
        by_id = SmartMcpClient(
            base_url=self.base_url,
            token_provider=lambda: "smcp_dynamic_tok",
            profile_id="prof-1",
        )
        self.assertEqual(by_id.mcp_url, f"{self.base_url}/v1/p/prof-1")
        tools = by_id.get_tools("gemini")
        self.assertEqual(tools["format"], "gemini")
        self.assertEqual(self.state.requests[0]["path"], "/v1/p/prof-1/tools?format=gemini")
        self.assertEqual(
            self.state.requests[0]["headers"]["authorization"],
            "Bearer smcp_dynamic_tok",
        )

        root_client = SmartMcpClient(base_url=self.base_url, api_key="smcp_root")
        self.assertEqual(root_client.mcp_url, f"{self.base_url}/mcp")
        root_client.initialize()
        self.assertEqual(self.state.requests[1]["path"], "/mcp")

    def test_rest_tools_validation_and_control_plane_helpers(self) -> None:
        with self.assertRaises(ValueError):
            self.client.get_tools("invalid_fmt")

        tools_res = self.client.get_tools(format="openai", defer_tools=True)
        self.assertEqual(tools_res["format"], "openai")
        self.assertIn("format=openai", self.state.requests[0]["path"])
        self.assertIn("defer_tools=true", self.state.requests[0]["path"])

        exec_res = self.client.execute_tool(
            "github__list_issues",
            {"state": "open"},
            max_response_tokens=512,
            idempotency_key="rest-1",
        )
        self.assertTrue(exec_res["ok"])
        self.assertEqual(self.state.requests[1]["headers"]["idempotency-key"], "rest-1")

        profiles = self.client.list_profiles()
        self.assertEqual(profiles[0]["id"], "prof-1")
        created_profile = self.client.create_profile("New Profile", slug="eng-new")
        self.assertEqual(created_profile["id"], "prof-new")

        approvals = self.client.list_approvals(status="pending")
        self.assertEqual(approvals[0]["id"], "apr-1")

        decision = self.client.decide_approval("apr-1", "approved", note="Reviewed in ticket")
        self.assertEqual(decision["approval"]["id"], "apr-1")
        self.assertEqual(decision["approval"]["status"], "approved")
        self.assertEqual(decision["approval"]["decisionReason"], "Reviewed in ticket")

        waited = self.client.wait_for_approval("apr-1", interval_sec=0.01, timeout_sec=2.0)
        self.assertEqual(waited["status"], "approved")

        created_req = self.client.create_access_request(
            catalog_slug="stripe",
            requested_scope="mcp:tools:call",
            justification="Invoice reconciliation",
        )
        self.assertEqual(created_req["id"], "req-2")
        decided_req = self.client.decide_access_request(
            "req-2", "approved", decision_note="Granted"
        )
        self.assertEqual(decided_req["status"], "approved")

        runs = self.client.list_delegation_runs(profile_id="prof-1", status="completed", limit=10)
        self.assertEqual(runs[0]["mode"], "swarm")
        a2a_reqs = [r for r in self.state.requests if r["path"].startswith("/api/v1/a2a/runs")]
        self.assertEqual(len(a2a_reqs), 1)
        self.assertIn("limit=10", a2a_reqs[0]["path"])

        report = self.client.scan_skill(content="# Safe skill\nRead issues.")
        self.assertFalse(report["blocked"])
        sarif = self.client.scan_skill(
            files=[{"path": "SKILL.md", "content": "# Safe"}],
            format="sarif",
        )
        self.assertEqual(sarif["version"], "2.1.0")

        triggers = self.client.list_triggers(profile_id="prof-1")
        self.assertEqual(triggers[0]["id"], "trg-1")
        created_trg = self.client.create_trigger(
            profile_id="prof-1",
            provider_slug="github",
            event_type="issues.opened",
        )
        self.assertEqual(created_trg["ingressToken"], "smcp_trg_123")
        deleted_trg = self.client.delete_trigger("trg-1")
        self.assertEqual(deleted_trg["deletedId"], "trg-1")

        roi = self.client.get_net_roi(days=30, profile_id="prof-1")
        self.assertEqual(roi["windowDays"], 30)
        topo = self.client.get_topology(profile_id="prof-1")
        self.assertEqual(topo["tenantId"], "ten-1")

    def test_connect_links_and_direct_server_oauth(self) -> None:
        created = self.client.create_connect_link(
            "prof-1",
            "srv-1",
            scopes=["repo"],
            external_user_id="usr_99",
            expires_in_sec=600,
        )
        self.assertEqual(created["id"], "lnk-1")
        self.assertEqual(created["connectUrl"], "https://smartmcp.app/connect/lnk-1")

        listed = self.client.list_connect_links(profile_id="prof-1", status="pending", limit=5)
        self.assertEqual(listed[0]["id"], "lnk-1")

        completed = self.client.wait_for_connect_link("lnk-1", interval_sec=0.01, timeout_sec=2.0)
        self.assertEqual(completed["status"], "completed")

        oauth_start = self.client.start_server_oauth("srv-1")
        self.assertEqual(oauth_start["authorizationUrl"], "https://provider.example/auth")
        oauth_status = self.client.get_server_oauth_status("srv-1")
        self.assertTrue(oauth_status["hasUserGrant"])
        oauth_disc = self.client.disconnect_server_oauth("srv-1", reset_client=True)
        self.assertEqual(oauth_disc["revokedCount"], 1)

    def test_typed_errors_and_retry_after_backoff(self) -> None:
        self.state.force_rate_limit_count = 1
        with self.assertRaises(SmartMcpRateLimitError) as ctx:
            self.client.call_tool("github__list_issues", {})
        err = ctx.exception
        self.assertIsInstance(err, SmartMcpError)
        self.assertEqual(err.status, 429)
        self.assertEqual(err.code, -32048)
        self.assertTrue(err.retryable)
        self.assertEqual(err.retry_after_sec, 22)
        self.assertEqual(err.limit, 60)
        self.assertEqual(err.remaining, 0)
        self.assertEqual(err.reset, "1797483000")

        # Retrying client honors Retry-After on 429 and idempotent 503
        retrying = SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_retry_key",
            profile_slug="eng",
            max_retries=2,
        )
        self.state.force_rate_limit_count = 1
        self.state.force_503_count = 1
        with mock.patch("smartmcp.client.time.sleep") as sleep_mock:
            res = retrying.call_tool(
                "github__list_issues",
                {},
                idempotency_key="idem-retry-503",
            )
        self.assertFalse(res["isError"])
        self.assertEqual(sleep_mock.call_count, 1)
        sleep_mock.assert_called_with(22.0)

        # Non-idempotent call_tool and execute_tool MUST NOT retry 503
        self.state.requests.clear()
        self.state.force_503_count = 2
        with self.assertRaises(SmartMcpError) as no_retry_ctx:
            retrying.call_tool("stripe__charge", {"amount": 500})
        self.assertEqual(no_retry_ctx.exception.status, 503)
        self.assertEqual(len(self.state.requests), 1)

        self.state.requests.clear()
        self.state.force_503_count = 2
        with self.assertRaises(SmartMcpError) as no_retry_rest_ctx:
            retrying.execute_tool("stripe__charge", {"amount": 500})
        self.assertEqual(no_retry_rest_ctx.exception.status, 503)
        self.assertEqual(len(self.state.requests), 1)

        # Safe read-only RPCs (e.g. list_tools) and GET routes DO retry 503
        self.state.requests.clear()
        self.state.force_503_count = 1
        listed_retry = retrying.list_tools()
        self.assertEqual(len(listed_retry["tools"]), 1)
        self.assertEqual(len(self.state.requests), 2)

        self.state.requests.clear()
        self.state.force_503_count = 1
        exec_idem = retrying.execute_tool(
            "stripe__charge",
            {"amount": 500},
            idempotency_key="idem-rest-503",
        )
        self.assertTrue(exec_idem["ok"])
        self.assertEqual(len(self.state.requests), 2)

        self.state.force_error_mode = "quarantined"
        with self.assertRaises(SmartMcpToolQuarantinedError) as q_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertEqual(q_ctx.exception.code, -32040)
        self.assertEqual(q_ctx.exception.trust_status, "quarantined")

        self.state.force_error_mode = "policy_denied"
        with self.assertRaises(SmartMcpPolicyDeniedError) as p_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertEqual(p_ctx.exception.code, -32041)

        self.state.force_error_mode = "prompt_injection_403"
        with self.assertRaises(SmartMcpPolicyDeniedError) as inj_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertEqual(inj_ctx.exception.status, 403)
        self.assertEqual(inj_ctx.exception.code, -32047)
        self.assertEqual(inj_ctx.exception.code_key, "PROMPT_INJECTION_BLOCKED")
        self.assertFalse(inj_ctx.exception.retryable)

        self.state.force_error_mode = "prompt_injection_bare_200"
        with self.assertRaises(SmartMcpPolicyDeniedError) as inj2_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertEqual(inj2_ctx.exception.code, -32047)
        self.assertEqual(inj2_ctx.exception.code_key, "PROMPT_INJECTION_BLOCKED")
        self.assertFalse(inj2_ctx.exception.retryable)

        self.state.force_error_mode = "upstream_rate_limit_32042"
        with self.assertRaises(SmartMcpRateLimitError) as rl_legacy_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertTrue(rl_legacy_ctx.exception.retryable)
        self.assertEqual(rl_legacy_ctx.exception.retry_after_sec, 6)

        self.state.force_error_mode = "rate_limit_32048_200"
        with self.assertRaises(SmartMcpRateLimitError) as rl_200_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertEqual(rl_200_ctx.exception.code, -32048)
        self.assertTrue(rl_200_ctx.exception.retryable)
        self.assertEqual(rl_200_ctx.exception.retry_after_sec, 8)

        self.state.force_error_mode = "auth_required"
        with self.assertRaises(SmartMcpAuthRequiredError) as a_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertEqual(
            a_ctx.exception.connect_url,
            "https://smartmcp.app/catalog?connectServer=srv-1",
        )
        self.assertEqual(
            a_ctx.exception.authorization_url,
            "https://smartmcp.app/oauth/start?server=srv-1",
        )
        self.assertEqual(a_ctx.exception.elicitation["mode"], "url")

        self.state.force_error_mode = "approval_pending_rpc"
        with self.assertRaises(SmartMcpApprovalRequiredError) as apr_ctx:
            self.client.call_tool("github__list_issues", {})
        self.assertEqual(apr_ctx.exception.approval_id, "apr-pending-1")
        self.assertEqual(
            apr_ctx.exception.approval_url,
            "https://smartmcp.app/approvals?id=apr-pending-1",
        )

        # Optional raise_on_approval_required=True on HTTP 200 MRTR pause
        self.state.force_error_mode = None
        strict_client = SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_test",
            profile_slug="eng",
            raise_on_approval_required=True,
        )
        with self.assertRaises(SmartMcpApprovalRequiredError) as mrtr_ctx:
            strict_client.call_tool("stripe__refund", {"amount": 500})
        self.assertEqual(mrtr_ctx.exception.approval_id, "apr-mrtr-9")
        self.assertEqual(mrtr_ctx.exception.elicitation["mode"], "url")

    def test_security_redaction_and_validation(self) -> None:
        with self.assertRaises(ValueError):
            SmartMcpClient(base_url="https://user:pass@smartmcp.app")
        cfg = SmartMcpConfig(base_url=self.base_url, api_key="smcp_super_secret_value")
        self.assertNotIn("smcp_super_secret_value", repr(cfg))
        client = SmartMcpClient(cfg)
        self.assertNotIn("smcp_super_secret_value", repr(client))

        with self.assertRaises(SmartMcpTimeoutError):
            self.client.wait_for_approval("non-existent", interval_sec=0.01, timeout_sec=0.03)

    def test_dpop_proof_provider_and_mcp_2026_rpc_methods(self) -> None:
        seen_dpop_args: list[tuple[str, str, str | None]] = []

        def make_dpop(method: str, url: str, access_token: str | None) -> str:
            seen_dpop_args.append((method, url, access_token))
            return f"dpop-proof:{method}:{url}:{access_token}"

        dpop_client = SmartMcpClient(
            base_url=self.base_url,
            token_provider=lambda: "oauth_tok_123",
            dpop_proof_provider=make_dpop,
            profile_slug="eng",
        )
        hdrs = dpop_client.auth_headers()
        self.assertEqual(hdrs["Authorization"], "DPoP oauth_tok_123")
        self.assertEqual(hdrs["DPoP"], f"dpop-proof:POST:{self.base_url}/mcp/eng:oauth_tok_123")

        discovered = dpop_client.discover_server()
        self.assertEqual(discovered["protocolVersion"], PROTOCOL_VERSION)
        self.assertIn("io.modelcontextprotocol/tasks", discovered["capabilities"]["extensions"])
        self.assertEqual(
            self.state.requests[-1]["headers"]["authorization"],
            "DPoP oauth_tok_123",
        )
        self.assertEqual(
            self.state.requests[-1]["headers"]["dpop"],
            f"dpop-proof:POST:{self.base_url}/mcp/eng:oauth_tok_123",
        )

        # RFC 9449 §9 Resource Server 401 use_dpop_nonce single-retry (even with max_retries=0)
        nonce_calls: list[str | None] = []

        def make_nonce_dpop(
            method: str,
            url: str,
            access_token: str | None,
            nonce: str | None = None,
        ) -> str:
            nonce_calls.append(nonce)
            return f"nonce-dpop:{method}:{url}:{access_token}:{nonce or 'none'}"

        nonce_client = SmartMcpClient(
            base_url=self.base_url,
            access_token="oauth_bound_tok",
            dpop_proof_provider=make_nonce_dpop,
            profile_slug="eng",
            max_retries=0,
        )
        self.state.requests.clear()
        self.state.force_dpop_nonce_count = 1
        listed_nonce = nonce_client.list_tools()
        self.assertEqual(len(listed_nonce["tools"]), 1)
        self.assertEqual(nonce_calls, [None, "py-srv-nonce-1"])
        self.assertEqual(nonce_client.dpop_nonce, "py-srv-nonce-1")
        self.assertEqual(len(self.state.requests), 2)
        self.assertEqual(self.state.requests[0]["headers"]["authorization"], "DPoP oauth_bound_tok")
        self.assertEqual(
            self.state.requests[1]["headers"]["dpop"],
            f"nonce-dpop:POST:{self.base_url}/mcp/eng:oauth_bound_tok:py-srv-nonce-1",
        )

        # SmartMCP `smcp_` API keys remain Bearer even when a dpop_proof_provider is set
        api_key_hdrs = SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_api_key_example",
            dpop_proof_provider=make_dpop,
            profile_slug="eng",
        ).auth_headers()
        self.assertEqual(api_key_hdrs["Authorization"], "Bearer smcp_api_key_example")

        task = dpop_client.get_task("task-123")
        self.assertEqual(task["taskId"], "task-123")
        self.assertEqual(task["status"], "working")

        updated = dpop_client.update_task(
            "task-123",
            action="approve",
            input_responses={"decision": "approved"},
            reason="Verified change",
        )
        self.assertEqual(updated["approvalStatus"], "approved")
        self.assertEqual(self.state.requests[-1]["body"]["params"]["reason"], "Verified change")

        cancelled = dpop_client.cancel_task("task-123")
        self.assertEqual(cancelled["status"], "cancelled")

        resources = dpop_client.list_resources()
        self.assertEqual(resources["resources"][0]["uri"], "smartmcp://catalog/map")

        read_res = dpop_client.read_resource("smartmcp://catalog/map")
        self.assertEqual(read_res["contents"][0]["text"], "github: list_issues")
        self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], "smartmcp://catalog/map")

        skills = dpop_client.list_skills(category="Onboarding", limit=10)
        self.assertEqual(skills["skills"][0]["slug"], "smartmcp-quickstart")

        skill = dpop_client.get_skill(slug="smartmcp-quickstart")
        self.assertEqual(skill["skill"]["slug"], "smartmcp-quickstart")
        self.assertIn("# Quickstart", skill["content"])
        self.assertGreaterEqual(len(seen_dpop_args), 8)

    def test_mcp_task_result_typed_fields_and_sep2243_non_ascii_headers(self) -> None:
        required_keys = {
            "tier",
            "inputRequests",
            "cancelRequested",
            "delegationRunId",
            "errorCode",
            "resultType",
            "tainted",
            "taintSourceTool",
            "responsibleSub",
        }
        self.assertTrue(
            required_keys.issubset(set(McpTaskResult.__annotations__.keys())),
            f"Missing McpTaskResult keys: {required_keys - set(McpTaskResult.__annotations__.keys())}",
        )

        task = self.client.get_task("task-fields-1")
        self.assertEqual(task["tier"], "tier_2_elevated")
        self.assertEqual(task["resultType"], "complete")
        self.assertEqual(task["cancelRequested"], False)
        self.assertEqual(task["delegationRunId"], "run-42")
        self.assertEqual(task["tainted"], True)
        self.assertEqual(task["taintSourceTool"], "web__fetch")
        self.assertEqual(task["responsibleSub"], "usr_alice")
        self.assertEqual(task["inputRequests"], {})
        self.assertEqual(task["errorCode"], -32042)

        unicode_tool = "docs__検索"
        expected_tool_hdr = (
            f"=?base64?{base64.b64encode(unicode_tool.encode('utf-8')).decode('ascii')}?="
        )
        res = self.client.call_tool(unicode_tool, {"q": "test"})
        self.assertFalse(res["isError"])
        self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], expected_tool_hdr)
        self.assertEqual(self.state.requests[-1]["body"]["params"]["name"], unicode_tool)

        unicode_uri = "smartmcp://docs/résumé-仕様.md"
        expected_uri_hdr = (
            f"=?base64?{base64.b64encode(unicode_uri.encode('utf-8')).decode('ascii')}?="
        )
        read_res = self.client.read_resource(unicode_uri)
        self.assertEqual(read_res["contents"][0]["uri"], unicode_uri)
        self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], expected_uri_hdr)
        self.assertEqual(self.state.requests[-1]["body"]["params"]["uri"], unicode_uri)

        ctrl_tool = "docs__bell\x07tool"
        expected_ctrl_hdr = (
            f"=?base64?{base64.b64encode(ctrl_tool.encode('utf-8')).decode('ascii')}?="
        )
        self.client.call_tool(ctrl_tool, {})
        self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], expected_ctrl_hdr)

        # Pure printable ASCII remains unencoded
        self.client.call_tool("github__list_issues", {})
        self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], "github__list_issues")

        # SEP-2243 + RFC 9110 §5.5: leading/trailing whitespace must be base64-sentinel encoded
        padded_tool = " padded_tool "
        expected_padded_hdr = (
            f"=?base64?{base64.b64encode(padded_tool.encode('utf-8')).decode('ascii')}?="
        )
        self.client.call_tool(padded_tool, {})
        self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], expected_padded_hdr)


class AsyncSmartMcpClientTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.server, self.state, self.base_url = _start_stub_server()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    async def test_async_lifecycle_and_governance_parity(self) -> None:
        async def get_tok() -> str:
            return "smcp_async_token"

        async def make_async_dpop(
            method: str,
            url: str,
            access_token: str | None,
            nonce: str | None = None,
        ) -> str:
            return f"async-dpop:{method}:{url}:{access_token}:{nonce or 'none'}"

        async with AsyncSmartMcpClient(
            base_url=self.base_url,
            token_provider=get_tok,
            dpop_proof_provider=make_async_dpop,
            profile_slug="eng",
            max_retries=1,
        ) as client:
            init_res = await client.initialize()
            self.assertEqual(init_res["protocolVersion"], PROTOCOL_VERSION)
            self.assertEqual(client.session_id, "py-sess-42")
            hdrs = await client.auth_headers()
            self.assertEqual(hdrs["Authorization"], "Bearer smcp_async_token")
            self.assertEqual(
                hdrs["DPoP"],
                f"async-dpop:POST:{self.base_url}/mcp/eng:smcp_async_token:none",
            )

            # RFC 9449 §9 async 401 use_dpop_nonce retry
            self.state.requests.clear()
            self.state.force_dpop_nonce_count = 1
            listed_async_nonce = await client.list_tools()
            self.assertEqual(len(listed_async_nonce["tools"]), 1)
            self.assertEqual(client.dpop_nonce, "py-srv-nonce-1")
            self.assertEqual(len(self.state.requests), 2)
            self.assertEqual(
                self.state.requests[1]["headers"]["dpop"],
                f"async-dpop:POST:{self.base_url}/mcp/eng:smcp_async_token:py-srv-nonce-1",
            )

            # Non-idempotent call_tool must NOT retry 503
            self.state.requests.clear()
            self.state.force_503_count = 1
            with self.assertRaises(SmartMcpError) as async_no_retry:
                await client.call_tool("stripe__charge", {"amount": 500})
            self.assertEqual(async_no_retry.exception.status, 503)
            self.assertEqual(len(self.state.requests), 1)

            # Idempotent call_tool DOES retry 503
            self.state.force_503_count = 1
            res = await client.call_tool(
                "github__list_issues",
                {"state": "open"},
                idempotency_key="async-idem-1",
            )
            self.assertFalse(res["isError"])

            # Safe MCP 2026-07-28 methods (discover_server retries 503 safely)
            self.state.force_503_count = 1
            discovered = await client.discover_server()
            self.assertEqual(discovered["protocolVersion"], PROTOCOL_VERSION)

            task = await client.get_task("task-async-1")
            self.assertEqual(task["taskId"], "task-async-1")
            updated = await client.update_task("task-async-1", action="approve")
            self.assertEqual(updated["approvalStatus"], "approved")
            cancelled = await client.cancel_task("task-async-1")
            self.assertEqual(cancelled["status"], "cancelled")

            resources = await client.list_resources()
            self.assertEqual(resources["resources"][0]["uri"], "smartmcp://catalog/map")
            read_res = await client.read_resource("smartmcp://catalog/map")
            self.assertEqual(read_res["contents"][0]["uri"], "smartmcp://catalog/map")

            skills = await client.list_skills()
            self.assertEqual(skills["skills"][0]["slug"], "smartmcp-quickstart")
            skill = await client.get_skill(uri="skill://smartmcp-quickstart/SKILL.md")
            self.assertIn("# Quickstart", skill["content"])

            tools = await client.get_tools("openai")
            self.assertEqual(tools["format"], "openai")

            runs = await client.list_delegation_runs(profile_id="prof-1")
            self.assertEqual(runs[0]["id"], "run-1")

            link = await client.create_connect_link("prof-1", "srv-1")
            self.assertEqual(link["id"], "lnk-1")
            done = await client.wait_for_connect_link("lnk-1", interval_sec=0.01, timeout_sec=2.0)
            self.assertEqual(done["status"], "completed")

            approval = await client.decide_approval("apr-1", "approved", note="Async ok")
            self.assertEqual(approval["approval"]["status"], "approved")

        delete_reqs = [r for r in self.state.requests if r["method"] == "DELETE"]
        self.assertEqual(len(delete_reqs), 1)
        self.assertEqual(delete_reqs[0]["path"], "/mcp/eng")
        self.assertEqual(delete_reqs[0]["headers"]["mcp-session-id"], "py-sess-42")

    async def test_async_non_ascii_sep2243_and_http_300_rejection(self) -> None:
        async with AsyncSmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_async_key",
            profile_slug="eng",
        ) as client:
            unicode_tool = "docs__検索"
            expected_tool_hdr = (
                f"=?base64?{base64.b64encode(unicode_tool.encode('utf-8')).decode('ascii')}?="
            )
            res = await client.call_tool(unicode_tool, {"q": "async"})
            self.assertFalse(res["isError"])
            self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], expected_tool_hdr)

            unicode_uri = "smartmcp://docs/résumé-仕様.md"
            expected_uri_hdr = (
                f"=?base64?{base64.b64encode(unicode_uri.encode('utf-8')).decode('ascii')}?="
            )
            read_res = await client.read_resource(unicode_uri)
            self.assertEqual(read_res["contents"][0]["uri"], unicode_uri)
            self.assertEqual(self.state.requests[-1]["headers"]["mcp-name"], expected_uri_hdr)

            # HTTP 300 Multiple Choices must be rejected fail-closed (httpx transport when installed)
            with self.assertRaises(SmartMcpError) as redir_300:
                await client._request("GET", "/api/v1/redirect-300")
            self.assertEqual(redir_300.exception.status, 300)

        # Also verify stdlib urllib fallback path rejects HTTP 300 and encodes non-ASCII Mcp-Name
        async with AsyncSmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_async_key",
            profile_slug="eng",
            use_httpx=False,
        ) as stdlib_client:
            res_stdlib = await stdlib_client.call_tool("docs__検索", {"q": "stdlib"})
            self.assertFalse(res_stdlib["isError"])
            with self.assertRaises(SmartMcpError) as stdlib_300:
                await stdlib_client._request("GET", "/api/v1/redirect-300")
            self.assertEqual(stdlib_300.exception.status, 300)

        # Also verify HTTP 300 rejection on injected httpx-like async transport
        class _FakeResponse:
            status_code = 300
            headers = {"Location": "https://evil.example/300", "Content-Type": "application/json"}
            content = b'{"error":"multiple_choices"}'

        class _FakeHttpxClient:
            async def request(self, *args: Any, **kwargs: Any) -> _FakeResponse:
                return _FakeResponse()

        async with AsyncSmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_async_key",
            profile_slug="eng",
            http_client=_FakeHttpxClient(),
        ) as fake_client:
            with self.assertRaises(SmartMcpError) as httpx_300:
                await fake_client.list_profiles()
            self.assertEqual(httpx_300.exception.status, 300)

    def test_explicit_profile_id_override_beats_configured_profile_slug(self) -> None:
        client = SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_key",
            profile_slug="default",
        )
        # Explicit per-call profile_id without profile_slug MUST route via /v1/p/{profile_id}
        self.assertEqual(client._resolve_mcp_path(profile_id="prof-123"), "/v1/p/prof-123")
        self.assertEqual(
            client._resolve_rest_tools_base(profile_id="prof-123"),
            ("/v1/p/prof-123", None, "prof-123"),
        )
        # Explicit per-call profile_slug overrides configured profile_slug
        self.assertEqual(client._resolve_mcp_path(profile_slug="other"), "/mcp/other")
        self.assertEqual(
            client._resolve_rest_tools_base(profile_slug="other"),
            ("/mcp/other", "other", None),
        )
        # Explicit profile_slug + profile_id uses profile_slug for path
        self.assertEqual(
            client._resolve_mcp_path(profile_slug="other", profile_id="prof-123"),
            "/mcp/other",
        )
        self.assertEqual(
            client._resolve_rest_tools_base(profile_slug="other", profile_id="prof-123"),
            ("/mcp/other", "other", "prof-123"),
        )
        # Neither per-call arg falls back to configured profile_slug
        self.assertEqual(client._resolve_mcp_path(), "/mcp/default")
        self.assertEqual(
            client._resolve_rest_tools_base(),
            ("/mcp/default", "default", None),
        )

        # Fallback to configured profile_id when only profile_id is configured
        id_client = SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_key",
            profile_id="prof-default",
        )
        self.assertEqual(id_client._resolve_mcp_path(), "/v1/p/prof-default")
        self.assertEqual(
            id_client._resolve_rest_tools_base(),
            ("/v1/p/prof-default", None, "prof-default"),
        )
        self.assertEqual(id_client._resolve_mcp_path(profile_slug="override"), "/mcp/override")
        self.assertEqual(
            id_client._resolve_rest_tools_base(profile_slug="override"),
            ("/mcp/override", "override", None),
        )


if __name__ == "__main__":
    unittest.main()
