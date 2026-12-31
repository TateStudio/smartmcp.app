"""Unit tests for SmartMCP OAuth 2.1 + PKCE, webhook verification, and all 6 framework adapters."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import sys
import threading
import types
from typing import Any
import unittest
from urllib import parse as urllib_parse

from smartmcp import (
    PROTOCOL_VERSION,
    SmartMcpClient,
    SmartMcpOAuth,
    create_authorization_request,
    discover_auth_metadata,
    exchange_authorization_code,
    generate_pkce_pair,
    refresh_access_token,
    sign_smartmcp_webhook,
    validate_authorization_callback,
    verify_smartmcp_webhook,
    verify_smartmcp_webhook_headers,
)
from smartmcp.adapters.anthropic import (
    handle_anthropic_message,
    handle_anthropic_tool_use,
    to_anthropic_tools,
)
from smartmcp.adapters.crewai import CrewAiToolSpec, to_crewai_tools
from smartmcp.adapters.gemini import handle_gemini_function_call, to_gemini_tools
from smartmcp.adapters.google_adk import (
    google_adk_connection_params,
    to_google_adk_functions,
)
from smartmcp.adapters.langchain import LangChainToolSpec, to_langchain_tools
from smartmcp.adapters.openai import (
    handle_openai_response_tool_call,
    handle_openai_tool_call,
    openai_agents_mcp_params,
    to_openai_responses_tools,
    to_openai_tools,
)


def _start_adapter_and_oauth_stub() -> tuple[ThreadingHTTPServer, dict[str, Any], str]:
    state: dict[str, Any] = {
        "token_requests": [],
        "rpc_calls": [],
        "fail_policy": False,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(
            self,
            payload: Any,
            status: int = 200,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            if extra_headers:
                for key, val in extra_headers.items():
                    self.send_header(key, val)
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            host_base = f"http://{self.headers.get('Host')}"
            if self.path == "/redirect-prm":
                self.send_response(302)
                self.send_header("Location", f"{host_base}/.well-known/oauth-protected-resource/mcp/eng")
                self.end_headers()
                return
            if self.path == "/.well-known/oauth-protected-resource/mcp/redirect-test":
                self.send_response(302)
                self.send_header("Location", "https://evil.example/steal")
                self.end_headers()
                return
            if self.path == "/.well-known/oauth-protected-resource/mcp/tenant-path":
                self._send_json(
                    {
                        "resource": f"{host_base}/mcp/tenant-path",
                        "authorization_servers": [f"{host_base}/tenant1"],
                    }
                )
                return
            if self.path == "/.well-known/oauth-authorization-server/tenant1":
                self._send_json(
                    {
                        "issuer": f"{host_base}/tenant1",
                        "authorization_endpoint": f"{host_base}/tenant1/authorize",
                        "token_endpoint": f"{host_base}/tenant1/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                )
                return
            if self.path == "/.well-known/oauth-protected-resource/mcp/eng":
                self._send_json(
                    {
                        "resource": f"{host_base}/mcp/eng",
                        "authorization_servers": [host_base],
                        "scopes_supported": ["mcp:tools:read", "mcp:tools:call"],
                    }
                )
                return
            if self.path == "/.well-known/oauth-authorization-server":
                self._send_json(
                    {
                        "issuer": host_base,
                        "authorization_endpoint": f"{host_base}/api/auth/oauth2/authorize",
                        "token_endpoint": f"{host_base}/api/auth/oauth2/token",
                        "code_challenge_methods_supported": ["S256"],
                        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
                        "client_id_metadata_document_supported": True,
                        "authorization_response_iss_parameter_supported": True,
                    }
                )
                return

            if self.path.startswith("/mcp/eng/tools"):
                qs = urllib_parse.parse_qs(urllib_parse.urlsplit(self.path).query)
                fmt = (qs.get("format") or ["mcp"])[0]
                raw_schema = {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "state": {"type": "string", "description": "Issue state"},
                        "limit": {"type": "integer", "description": "Max items"},
                    },
                    "required": ["state"],
                }
                if fmt == "openai":
                    tools = [
                        {
                            "type": "function",
                            "function": {
                                "name": "github__list_issues",
                                "description": "List GitHub issues",
                                "parameters": raw_schema,
                                "strict": False,
                            },
                        }
                    ]
                elif fmt == "anthropic":
                    tools = [
                        {
                            "name": "github__list_issues",
                            "description": "List GitHub issues",
                            "input_schema": raw_schema,
                        }
                    ]
                elif fmt == "gemini":
                    tools = [
                        {
                            "name": "github__list_issues",
                            "description": "List GitHub issues",
                            "parameters": {
                                "type": "object",
                                "properties": raw_schema["properties"],
                                "required": ["state"],
                            },
                        }
                    ]
                else:
                    tools = [
                        {
                            "name": "github__list_issues",
                            "description": "List GitHub issues",
                            "inputSchema": raw_schema,
                            "annotations": {"readOnlyHint": True},
                        }
                    ]
                self._send_json({"tools": tools})
                return

            self._send_json({"error": "not_found"}, status=404)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""

            if self.path == "/api/auth/oauth2/token-redirect":
                self.send_response(307)
                self.send_header("Location", "https://evil.example/steal-secret")
                self.end_headers()
                return

            if self.path == "/api/auth/oauth2/token-dpop-nonce":
                dpop_hdr = self.headers.get("DPoP", "")
                state["token_requests"].append(
                    {
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "form": {k: v[0] for k, v in urllib_parse.parse_qs(raw).items()},
                    }
                )
                if "as-nonce-py-1" not in dpop_hdr:
                    self._send_json(
                        {"error": "use_dpop_nonce"},
                        status=400,
                        extra_headers={"DPoP-Nonce": "as-nonce-py-1"},
                    )
                    return
                self._send_json(
                    {
                        "access_token": "smcp_dpop_access_1",
                        "token_type": "DPoP",
                        "expires_in": 3600,
                    }
                )
                return

            if self.path == "/api/auth/oauth2/token":
                parsed = urllib_parse.parse_qs(raw)
                state["token_requests"].append(
                    {
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "form": {k: v[0] for k, v in parsed.items()},
                    }
                )
                self._send_json(
                    {
                        "access_token": "smcp_oauth_access_1",
                        "refresh_token": "smcp_oauth_refresh_1",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": "mcp:tools:read mcp:tools:call",
                    }
                )
                return

            if self.path.startswith("/mcp/eng"):
                body = json.loads(raw)
                state["rpc_calls"].append(body)
                if state["fail_policy"]:
                    self._send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": body.get("id"),
                            "error": {
                                "code": -32041,
                                "message": "Denied by CEL",
                                "data": {"codeKey": "POLICY_DENIED_CEL"},
                            },
                        },
                        status=403,
                    )
                    return
                params = body.get("params") or {}
                args = params.get("arguments") or {}
                self._send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(
                                        {"issues": [{"id": 1, "state": args.get("state", "open")}]}
                                    ),
                                }
                            ],
                            "isError": False,
                        },
                    }
                )
                return

            self._send_json({"error": "not_found"}, status=404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, state, f"http://{host}:{port}"


class OAuthAndWebhookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.state, self.base_url = _start_adapter_and_oauth_stub()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_pkce_s256_and_oauth_flow(self) -> None:
        pkce = generate_pkce_pair()
        self.assertGreaterEqual(len(pkce.code_verifier), 43)
        expected_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(pkce.code_verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        self.assertEqual(pkce.code_challenge, expected_challenge)
        self.assertEqual(pkce.code_challenge_method, "S256")
        self.assertNotIn(pkce.code_verifier, repr(pkce))

        meta = discover_auth_metadata(self.base_url, profile_slug="eng")
        self.assertEqual(meta.resource, f"{self.base_url}/mcp/eng")
        self.assertTrue(meta.client_id_metadata_document_supported)
        self.assertTrue(meta.authorization_response_iss_parameter_supported)

        auth_req = create_authorization_request(
            meta,
            client_id="cli-1",
            redirect_uri="http://127.0.0.1:8765/callback",
            scopes=["mcp:tools:read", "mcp:tools:call"],
            pkce=pkce,
        )
        qs = urllib_parse.parse_qs(urllib_parse.urlsplit(auth_req.authorization_url).query)
        self.assertEqual(qs["code_challenge"], [pkce.code_challenge])
        self.assertEqual(qs["code_challenge_method"], ["S256"])
        self.assertEqual(qs["resource"], [f"{self.base_url}/mcp/eng"])

        validate_authorization_callback(
            auth_req,
            returned_state=auth_req.state,
            returned_iss=self.base_url,
            require_iss=True,
        )
        with self.assertRaises(ValueError):
            validate_authorization_callback(auth_req, returned_state="tampered")

        # Strict RFC 9207 §2.4 exact string comparison (no case-folding or trailing-slash stripping)
        tenant_req = create_authorization_request(
            {
                "authorization_endpoint": f"{self.base_url}/api/auth/oauth2/authorize",
                "issuer": "https://smartmcp.app/TenantA",
                "resource": f"{self.base_url}/mcp/eng",
            },
            client_id="cli-1",
            redirect_uri="http://127.0.0.1:8765/callback",
            pkce=pkce,
        )
        validate_authorization_callback(
            tenant_req,
            returned_state=tenant_req.state,
            returned_iss="https://smartmcp.app/TenantA",
            require_iss=True,
        )
        for bad_iss in (
            "https://smartmcp.app/tenanta/",
            "https://smartmcp.app/tenanta",
            "https://smartmcp.app/TenantA/",
            "https://SMARTMCP.APP/TenantA",
        ):
            with self.assertRaises(ValueError, msg=f"Expected rejection for iss={bad_iss}"):
                validate_authorization_callback(
                    tenant_req,
                    returned_state=tenant_req.state,
                    returned_iss=bad_iss,
                    require_iss=True,
                )
        with self.assertRaises(ValueError):
            validate_authorization_callback(
                tenant_req,
                returned_state=tenant_req.state,
                returned_iss=None,
                require_iss=True,
            )

        tokens = exchange_authorization_code(
            meta,
            code="auth-code-1",
            redirect_uri=auth_req.redirect_uri,
            client_id="cli-1",
            code_verifier=auth_req.code_verifier,
        )
        self.assertEqual(tokens["access_token"], "smcp_oauth_access_1")
        self.assertEqual(self.state["token_requests"][0]["form"]["code_verifier"], pkce.code_verifier)

        refreshed = refresh_access_token(
            meta,
            refresh_token="smcp_oauth_refresh_1",
            client_id="cli-1",
            scopes=["mcp:tools:read"],
        )
        self.assertEqual(refreshed["access_token"], "smcp_oauth_access_1")
        self.assertEqual(self.state["token_requests"][1]["form"]["scope"], "mcp:tools:read")

        oauth_helper = SmartMcpOAuth(
            client_id="cli-1",
            redirect_uri="http://127.0.0.1:8765/callback",
            base_url=self.base_url,
            profile_slug="eng",
        )
        started = oauth_helper.start_authorization()
        self.assertIn("code_challenge=", started.authorization_url)

        # Fail-closed 3xx redirect rejection on OAuth discovery and token POST
        from smartmcp.errors import SmartMcpError

        with self.assertRaises(SmartMcpError) as redir_get:
            discover_auth_metadata(self.base_url, profile_slug="redirect-test")
        self.assertEqual(redir_get.exception.status, 302)

        with self.assertRaises(SmartMcpError) as redir_post:
            exchange_authorization_code(
                f"{self.base_url}/api/auth/oauth2/token-redirect",
                code="auth-code-1",
                redirect_uri="http://127.0.0.1:8765/callback",
                client_id="cli-1",
                client_secret="top-secret",
                code_verifier=pkce.code_verifier,
            )
        self.assertEqual(redir_post.exception.status, 307)

        # RFC 8414 §3.1 path-inserted AS metadata discovery for issuer with path component
        tenant_meta = discover_auth_metadata(self.base_url, profile_slug="tenant-path")
        self.assertEqual(tenant_meta.issuer, f"{self.base_url}/tenant1")
        self.assertEqual(tenant_meta.token_endpoint, f"{self.base_url}/tenant1/token")

        # RFC 9449 §8 Token Endpoint 400 use_dpop_nonce single-retry
        dpop_tokens = exchange_authorization_code(
            f"{self.base_url}/api/auth/oauth2/token-dpop-nonce",
            code="auth-code-dpop",
            redirect_uri="http://127.0.0.1:8765/callback",
            client_id="cli-1",
            code_verifier=pkce.code_verifier,
            dpop_proof_provider=lambda method, url, nonce=None: (
                f"as-dpop:{method}:{url}:{nonce or 'none'}"
            ),
        )
        self.assertEqual(dpop_tokens["access_token"], "smcp_dpop_access_1")
        self.assertEqual(dpop_tokens["token_type"], "DPoP")
        self.assertEqual(
            self.state["token_requests"][-1]["headers"]["dpop"],
            f"as-dpop:POST:{self.base_url}/api/auth/oauth2/token-dpop-nonce:as-nonce-py-1",
        )

    def test_webhook_hmac_verification_iso_and_epoch(self) -> None:
        secret = "whsec_test_secret_12345"
        body = b'{"event":"mrtr.approved","data":{"approvalId":"apr-1"}}'
        now_epoch = 1797486378.0
        ts_iso = datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat()
        nonce = "nonce-abc-1"
        sig = sign_smartmcp_webhook(body, ts_iso, nonce, secret)
        seen: set[str] = set()

        self.assertTrue(
            verify_smartmcp_webhook(
                body,
                ts_iso,
                nonce,
                sig,
                secret,
                seen_nonces=seen,
                now=now_epoch + 5,
            )
        )
        # Replay nonce rejected
        self.assertFalse(
            verify_smartmcp_webhook(
                body,
                ts_iso,
                nonce,
                sig,
                secret,
                seen_nonces=seen,
                now=now_epoch + 5,
            )
        )
        # Stale timestamp rejected
        self.assertFalse(
            verify_smartmcp_webhook(
                body,
                ts_iso,
                "nonce-abc-2",
                sign_smartmcp_webhook(body, ts_iso, "nonce-abc-2", secret),
                secret,
                tolerance_sec=60,
                now=now_epoch + 120,
            )
        )
        # Tampered body rejected
        self.assertFalse(
            verify_smartmcp_webhook(
                b'{"event":"tampered"}',
                ts_iso,
                "nonce-abc-3",
                sig,
                secret,
                now=now_epoch,
            )
        )
        # Numeric epoch header verification
        epoch_str = str(int(now_epoch))
        epoch_sig = sign_smartmcp_webhook(body, epoch_str, "nonce-epoch", secret)
        self.assertTrue(
            verify_smartmcp_webhook_headers(
                body,
                {
                    "X-SmartMCP-Timestamp": epoch_str,
                    "X-SmartMCP-Nonce": "nonce-epoch",
                    "X-SmartMCP-Signature-256": epoch_sig,
                },
                secret,
                now=now_epoch + 1,
            )
        )


class SixAdaptersTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.state, self.base_url = _start_adapter_and_oauth_stub()
        self.client = SmartMcpClient(
            base_url=self.base_url,
            api_key="smcp_adapter_key",
            profile_slug="eng",
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_openai_adapter(self) -> None:
        tools = to_openai_tools(self.client)
        self.assertEqual(tools[0]["function"]["name"], "github__list_issues")

        responses_tools = to_openai_responses_tools(self.client)
        self.assertEqual(responses_tools[0]["type"], "function")
        self.assertEqual(responses_tools[0]["name"], "github__list_issues")
        self.assertNotIn("function", responses_tools[0])
        self.assertEqual(responses_tools[0]["strict"], False)

        # Dict tool_call
        res_dict = handle_openai_tool_call(
            self.client,
            {
                "id": "call_1",
                "function": {"name": "github__list_issues", "arguments": '{"state":"closed"}'},
            },
        )
        self.assertEqual(res_dict["role"], "tool")
        self.assertEqual(res_dict["tool_call_id"], "call_1")
        self.assertIn("closed", res_dict["content"])

        # OpenAI SDK object style (.id, .function.name, .function.arguments)
        @dataclass
        class _Fn:
            name: str
            arguments: str

        @dataclass
        class _Tc:
            id: str
            function: _Fn

        res_obj = handle_openai_tool_call(
            self.client,
            _Tc(id="call_2", function=_Fn(name="github__list_issues", arguments='{"state":"open"}')),
        )
        self.assertEqual(res_obj["tool_call_id"], "call_2")
        self.assertIn("open", res_obj["content"])

        # Responses API call_id / name / arguments
        resp_out = handle_openai_response_tool_call(
            self.client,
            {"call_id": "fc_9", "name": "github__list_issues", "arguments": '{"state":"open"}'},
        )
        self.assertEqual(resp_out["type"], "function_call_output")
        self.assertEqual(resp_out["call_id"], "fc_9")
        self.assertIn("issues", resp_out["output"])

        mcp_params = openai_agents_mcp_params(self.client)
        self.assertEqual(mcp_params["url"], f"{self.base_url}/mcp/eng")
        self.assertEqual(mcp_params["headers"]["Authorization"], "Bearer smcp_adapter_key")
        self.assertEqual(mcp_params["headers"]["MCP-Protocol-Version"], PROTOCOL_VERSION)

    def test_anthropic_adapter(self) -> None:
        tools = to_anthropic_tools(self.client)
        self.assertEqual(tools[0]["name"], "github__list_issues")

        tool_res = handle_anthropic_tool_use(
            self.client,
            {"type": "tool_use", "id": "toolu_1", "name": "github__list_issues", "input": {"state": "open"}},
        )
        self.assertEqual(tool_res["type"], "tool_result")
        self.assertEqual(tool_res["tool_use_id"], "toolu_1")
        self.assertFalse(tool_res["is_error"])

        @dataclass
        class _Block:
            type: str
            id: str = ""
            name: str = ""
            input: dict[str, Any] | None = None
            text: str = ""

        @dataclass
        class _Message:
            content: list[_Block]

        msg = _Message(
            content=[
                _Block(type="text", text="Checking issues..."),
                _Block(
                    type="tool_use",
                    id="toolu_2",
                    name="github__list_issues",
                    input={"state": "closed"},
                ),
            ]
        )
        self.state["fail_policy"] = True
        msg_results = handle_anthropic_message(self.client, msg)
        self.assertEqual(len(msg_results), 1)
        self.assertEqual(msg_results[0]["tool_use_id"], "toolu_2")
        self.assertTrue(msg_results[0]["is_error"])
        self.assertIn("POLICY_DENIED_CEL", msg_results[0]["content"])

    def test_gemini_adapter(self) -> None:
        tools = to_gemini_tools(self.client)
        self.assertEqual(tools[0]["name"], "github__list_issues")
        self.assertNotIn("$schema", json.dumps(tools))

        out = handle_gemini_function_call(
            self.client,
            {"name": "github__list_issues", "args": {"state": "open"}},
        )
        self.assertEqual(out["function_response"]["name"], "github__list_issues")
        self.assertEqual(out["function_response"]["response"]["issues"][0]["state"], "open")

    def test_google_adk_adapter(self) -> None:
        conn = google_adk_connection_params(self.client)
        self.assertEqual(conn["url"], f"{self.base_url}/mcp/eng")
        self.assertIn("Authorization", conn["headers"])

        fns = to_google_adk_functions(self.client)
        self.assertEqual(len(fns), 1)
        fn = fns[0]
        self.assertEqual(fn.__name__, "github__list_issues")
        self.assertIn("List GitHub issues", fn.__doc__ or "")
        sig = inspect.signature(fn)
        self.assertIn("state", sig.parameters)
        self.assertIn("limit", sig.parameters)
        self.assertIs(sig.parameters["state"].default, inspect.Parameter.empty)
        self.assertIsNone(sig.parameters["limit"].default)
        out = fn(state="open")
        self.assertIn("issues", out)

    def test_langchain_adapter_zero_dep_and_optional_interop(self) -> None:
        lc_tools = to_langchain_tools(self.client)
        self.assertEqual(len(lc_tools), 1)
        tool = lc_tools[0]
        self.assertIsInstance(tool, LangChainToolSpec)
        self.assertEqual(tool.name, "github__list_issues")
        self.assertIn("properties", tool.args_schema)
        out = tool.invoke({"state": "open"})
        self.assertIn("issues", out)

        # Simulate optional langchain_core installed
        fake_lc_pkg = types.ModuleType("langchain_core")
        fake_lc_tools = types.ModuleType("langchain_core.tools")

        class _FakeStructuredTool:
            @classmethod
            def from_function(cls, *, func: Any, name: str, description: str, args_schema: Any = None) -> Any:
                return {
                    "kind": "StructuredTool",
                    "name": name,
                    "description": description,
                    "func": func,
                    "args_schema": args_schema,
                }

        fake_lc_tools.StructuredTool = _FakeStructuredTool  # type: ignore[attr-defined]
        with unittest.mock.patch.dict(
            sys.modules,
            {"langchain_core": fake_lc_pkg, "langchain_core.tools": fake_lc_tools},
        ):
            real_lc = to_langchain_tools(self.client)
        self.assertEqual(real_lc[0]["kind"], "StructuredTool")
        self.assertIn("issues", real_lc[0]["func"](state="closed"))

    def test_crewai_adapter_zero_dep_and_optional_interop(self) -> None:
        crew_tools = to_crewai_tools(self.client)
        self.assertEqual(len(crew_tools), 1)
        tool = crew_tools[0]
        self.assertIsInstance(tool, CrewAiToolSpec)
        self.assertEqual(tool.name, "github__list_issues")
        out = tool._run(state="open")
        self.assertIn("issues", out)

        # Simulate optional crewai installed
        fake_crew_pkg = types.ModuleType("crewai")
        fake_crew_tools = types.ModuleType("crewai.tools")

        class _FakeBaseTool:
            name: str = ""
            description: str = ""

        fake_crew_tools.BaseTool = _FakeBaseTool  # type: ignore[attr-defined]
        with unittest.mock.patch.dict(
            sys.modules,
            {"crewai": fake_crew_pkg, "crewai.tools": fake_crew_tools},
        ):
            real_crew = to_crewai_tools(self.client)
        self.assertIsInstance(real_crew[0], _FakeBaseTool)
        self.assertEqual(real_crew[0].name, "github__list_issues")
        self.assertIn("issues", real_crew[0]._run(state="closed"))


if __name__ == "__main__":
    unittest.main()
