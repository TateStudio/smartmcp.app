"""Asynchronous SmartMCP Cloud client (`httpx` when installed, else zero-dep `asyncio`)."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
import inspect
import json
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from .client import (
    _NO_REDIRECT_OPENER,
    _SmartMcpBase,
    _invoke_dpop_provider,
    _is_dpop_nonce_challenge,
    _split_auth_scheme,
    can_retry_503,
)
from .errors import (
    SmartMcpApprovalRequiredError,
    SmartMcpError,
    SmartMcpRateLimitError,
    SmartMcpTimeoutError,
    build_smartmcp_error,
    header_get,
    parse_wire_payload,
)
from .models import (
    DEFAULT_BASE_URL,
    PROTOCOL_VERSION,
    DpopProofProvider,
    SmartMcpConfig,
    Surface,
    TokenProvider,
    ValidationMode,
    validate_no_control_chars,
)

try:  # Optional async transport (`pip install smartmcp[async]`)
    import httpx as _httpx  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - stdlib fallback tested unconditionally
    _httpx = None  # type: ignore[assignment]


class AsyncSmartMcpClient(_SmartMcpBase):
    """Asynchronous SmartMCP Cloud client supporting `async with` and `httpx` or stdlib fallback."""

    def __init__(
        self,
        config: SmartMcpConfig | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        access_token: str | None = None,
        token_provider: TokenProvider | None = None,
        dpop_proof_provider: DpopProofProvider | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        surface: Surface | None = None,
        acting_user: str | None = None,
        validation_mode: ValidationMode | None = None,
        default_servers: Sequence[str] | None = None,
        default_tools: Sequence[str] | None = None,
        hide_sensitive: bool = False,
        protocol_version: str = PROTOCOL_VERSION,
        timeout_sec: float = 60.0,
        max_retries: int = 0,
        client_name: str = "smartmcp-sdk-py",
        client_version: str = "1.0.0",
        default_headers: dict[str, str] | None = None,
        raise_on_approval_required: bool = False,
        http_client: Any = None,
        use_httpx: bool = True,
    ) -> None:
        super().__init__(
            config,
            base_url=base_url,
            api_key=api_key,
            access_token=access_token,
            token_provider=token_provider,
            dpop_proof_provider=dpop_proof_provider,
            profile_slug=profile_slug,
            profile_id=profile_id,
            surface=surface,
            acting_user=acting_user,
            validation_mode=validation_mode,
            default_servers=default_servers,
            default_tools=default_tools,
            hide_sensitive=hide_sensitive,
            protocol_version=protocol_version,
            timeout_sec=timeout_sec,
            max_retries=max_retries,
            client_name=client_name,
            client_version=client_version,
            default_headers=default_headers,
            raise_on_approval_required=raise_on_approval_required,
        )
        self._external_http_client = http_client is not None
        self._httpx_client: Any = http_client
        self._use_httpx = bool(use_httpx and _httpx is not None)

    async def __aenter__(self) -> AsyncSmartMcpClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def _resolve_bearer_token(self) -> str | None:
        if self._config.token_provider is not None:
            raw = self._config.token_provider()
            if inspect.isawaitable(raw):
                raw = await raw
            if not isinstance(raw, str):
                raise TypeError("token_provider must return a string.")
            cleaned = raw.strip()
            return validate_no_control_chars(cleaned, "token_provider") if cleaned else None
        return self._config.api_key or self._config.access_token

    async def _resolve_dpop_proof(
        self,
        method: str,
        url: str,
        access_token: str | None,
    ) -> str | None:
        provider = self._config.dpop_proof_provider
        if provider is None:
            return None
        _, raw_token = _split_auth_scheme(access_token)
        raw = _invoke_dpop_provider(provider, method.upper(), url, raw_token, self._dpop_nonce)
        if inspect.isawaitable(raw):
            raw = await raw
        if not isinstance(raw, str):
            raise TypeError("dpop_proof_provider must return a string.")
        cleaned = raw.strip()
        return validate_no_control_chars(cleaned, "dpop_proof_provider") if cleaned else None

    async def auth_headers(
        self,
        *,
        method: str = "POST",
        url: str | None = None,
    ) -> dict[str, str]:
        """Return ready-to-use HTTP auth + MCP headers (supporting async token/DPoP providers)."""
        bearer_token = await self._resolve_bearer_token()
        target_url = url or self.mcp_url
        dpop_proof = await self._resolve_dpop_proof(method, target_url, bearer_token)
        return self._resolve_auth_headers_with_token(bearer_token, dpop_proof=dpop_proof)

    def _get_httpx_client(self) -> Any:
        if self._httpx_client is None and _httpx is not None and self._use_httpx:
            self._httpx_client = _httpx.AsyncClient(
                timeout=self._config.timeout_sec,
                follow_redirects=False,
            )
        return self._httpx_client

    def _sync_urllib_once(
        self,
        method: str,
        url: str,
        data_bytes: bytes | None,
        req_headers: dict[str, str],
        timeout_sec: float,
    ) -> tuple[Any, int, dict[str, str]]:
        req = urllib_request.Request(url, data=data_bytes, headers=req_headers, method=method)
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=timeout_sec) as resp:
                hdrs = {k: v for k, v in resp.headers.items()}
                content_type = header_get(hdrs, "Content-Type") or ""
                payload = parse_wire_payload(resp.read(), content_type)
                return payload, resp.status, hdrs
        except urllib_error.HTTPError as exc:
            try:
                hdrs = {k: v for k, v in exc.headers.items()} if exc.headers else {}
                content_type = header_get(hdrs, "Content-Type") or ""
                payload = parse_wire_payload(exc.read(), content_type)
                code = exc.code
            finally:
                exc.close()
            return payload, code, hdrs

    async def _request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        headers: dict[str, str] | None = None,
        capture_session: bool = False,
        timeout_sec: float | None = None,
        allow_503_retry: bool = False,
    ) -> tuple[Any, int, Any]:
        url = f"{self._config.base_url}{path}"
        eff_timeout = timeout_sec if timeout_sec is not None else self._config.timeout_sec
        data_bytes = json.dumps(body).encode("utf-8") if body is not None else None

        attempt = 0
        dpop_nonce_retried = False
        while True:
            bearer_token = await self._resolve_bearer_token()
            has_explicit_dpop = bool(
                headers and any(k.lower() == "dpop" for k in headers)
            ) or any(k.lower() == "dpop" for k in self._config.default_headers)
            dpop_proof = (
                None
                if has_explicit_dpop
                else await self._resolve_dpop_proof(method, url, bearer_token)
            )
            req_headers = self._build_headers_with_token(
                bearer_token,
                headers,
                dpop_proof=dpop_proof,
            )
            if body is not None:
                req_headers.setdefault("Content-Type", "application/json")
            req_headers.setdefault("Accept", "application/json")

            httpx_client = self._get_httpx_client()
            if httpx_client is not None:
                resp = await httpx_client.request(
                    method,
                    url,
                    content=data_bytes,
                    headers=req_headers,
                    timeout=eff_timeout,
                )
                status = resp.status_code
                resp_headers = resp.headers
                content_type = header_get(resp_headers, "Content-Type") or ""
                payload = parse_wire_payload(resp.content, content_type)
            else:
                payload, status, resp_headers = await asyncio.to_thread(
                    self._sync_urllib_once,
                    method,
                    url,
                    data_bytes,
                    req_headers,
                    eff_timeout,
                )

            self._capture_dpop_nonce(resp_headers)

            if status >= 400 or status in (300, 301, 302, 303, 307, 308):
                if (
                    not dpop_nonce_retried
                    and not has_explicit_dpop
                    and self._config.dpop_proof_provider is not None
                    and _is_dpop_nonce_challenge(status, resp_headers, payload) is not None
                ):
                    dpop_nonce_retried = True
                    continue
                should_retry = attempt < self._config.max_retries and (
                    status == 429
                    or (
                        status == 503
                        and can_retry_503(
                            method,
                            req_headers,
                            allow_503_retry=allow_503_retry,
                        )
                    )
                )
                if should_retry:
                    delay = self._compute_retry_delay_sec(status, resp_headers, payload, attempt)
                    attempt += 1
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                raise build_smartmcp_error(
                    status,
                    resp_headers,
                    payload,
                    f"SmartMCP {method} {path} failed",
                )

            if capture_session:
                session_hdr = header_get(resp_headers, "Mcp-Session-Id")
                if session_hdr and session_hdr.strip():
                    self._session_id = session_hdr.strip()
            return payload, status, resp_headers

    async def _rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        tool_name: str | None = None,
        servers: Sequence[str] | None = None,
        tools: Sequence[str] | None = None,
        hide_sensitive: bool | None = None,
        capture_session: bool = False,
        timeout_sec: float | None = None,
        allow_503_retry: bool = False,
        raise_on_approval_required: bool | None = None,
    ) -> dict[str, Any]:
        path, headers, envelope = self._prepare_rpc_request(
            method,
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            tool_name=tool_name,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
        payload, status, resp_headers = await self._request(
            "POST",
            path,
            body=envelope,
            headers=headers,
            capture_session=True,
            timeout_sec=timeout_sec,
            allow_503_retry=allow_503_retry,
        )
        return self._finalize_rpc_response(
            method,
            payload,
            status,
            resp_headers,
            capture_session=capture_session,
            raise_on_approval_required=raise_on_approval_required,
        )

    async def aclose(self) -> None:
        """Close the active MCP session (`DELETE` with `Mcp-Session-Id`) and owned HTTP pool."""
        prep = self._prepare_delete_session()
        try:
            if prep is not None:
                path, headers = prep
                try:
                    await self._request("DELETE", path, headers=headers)
                except SmartMcpError as exc:
                    if exc.status not in (404, 405, 410):
                        raise
                finally:
                    self._session_id = None
        finally:
            if not self._external_http_client and self._httpx_client is not None:
                await self._httpx_client.aclose()
                self._httpx_client = None

    async def initialize(
        self,
        *,
        capabilities: dict[str, Any] | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Run the MCP 2026-07-28 initialize handshake and store Mcp-Session-Id."""
        return await self._rpc(
            "initialize",
            {
                "protocolVersion": self._config.protocol_version,
                "capabilities": capabilities or {},
                "clientInfo": {
                    "name": self._config.client_name,
                    "version": self._config.client_version,
                },
            },
            profile_slug=profile_slug,
            profile_id=profile_id,
            capture_session=True,
            timeout_sec=timeout_sec,
        )

    async def list_tools(
        self,
        *,
        cursor: str | None = None,
        servers: Sequence[str] | None = None,
        tools: Sequence[str] | None = None,
        hide_sensitive: bool | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """List available MCP tools via JSON-RPC tools/list."""
        params = {"cursor": cursor} if cursor else None
        result = await self._rpc(
            "tools/list",
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
            timeout_sec=timeout_sec,
        )
        return {
            "tools": result.get("tools", []) if isinstance(result.get("tools"), list) else [],
            **({"nextCursor": result["nextCursor"]} if result.get("nextCursor") else {}),
        }

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout_sec: float | None = None,
        max_response_tokens: int | None = None,
        idempotency_key: str | None = None,
        servers: Sequence[str] | None = None,
        tools: Sequence[str] | None = None,
        hide_sensitive: bool | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        request_state: str | None = None,
        input_responses: dict[str, Any] | None = None,
        raise_on_approval_required: bool | None = None,
    ) -> dict[str, Any]:
        """Invoke an MCP tool via JSON-RPC tools/call."""
        params = self._prepare_call_tool_params(
            name,
            arguments,
            max_response_tokens=max_response_tokens,
            idempotency_key=idempotency_key,
            request_state=request_state,
            input_responses=input_responses,
        )
        return await self._rpc(
            "tools/call",
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            tool_name=name,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
            timeout_sec=timeout_sec,
            allow_503_retry=bool(idempotency_key and idempotency_key.strip()),
            raise_on_approval_required=raise_on_approval_required,
        )

    async def discover_server(
        self,
        *,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Query MCP 2026-07-28 `server/discover` capabilities, extensions, and instructions."""
        return await self._rpc(
            "server/discover",
            {},
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    async def get_task(
        self,
        task_id: str,
        *,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Poll an MCP 2026-07-28 `io.modelcontextprotocol/tasks` task via `tasks/get`."""
        clean_id = validate_no_control_chars(task_id.strip(), "task_id")
        if not clean_id:
            raise ValueError("task_id must be non-empty.")
        return await self._rpc(
            "tasks/get",
            {"taskId": clean_id},
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    async def update_task(
        self,
        task_id: str,
        *,
        action: str | None = None,
        input_responses: dict[str, Any] | None = None,
        reason: str | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Resolve an input-required MRTR approval task via `tasks/update` (requires admin scope)."""
        clean_id = validate_no_control_chars(task_id.strip(), "task_id")
        if not clean_id:
            raise ValueError("task_id must be non-empty.")
        params: dict[str, Any] = {"taskId": clean_id}
        if action is not None:
            params["action"] = action
        if input_responses is not None:
            params["inputResponses"] = input_responses
        if reason is not None:
            params["reason"] = reason
        return await self._rpc(
            "tasks/update",
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    async def cancel_task(
        self,
        task_id: str,
        *,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Cooperatively cancel an active task via `tasks/cancel`."""
        clean_id = validate_no_control_chars(task_id.strip(), "task_id")
        if not clean_id:
            raise ValueError("task_id must be non-empty.")
        return await self._rpc(
            "tasks/cancel",
            {"taskId": clean_id},
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    async def list_resources(
        self,
        *,
        cursor: str | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """List accessible MCP resources via `resources/list`."""
        params = {"cursor": cursor} if cursor else None
        result = await self._rpc(
            "resources/list",
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )
        return {
            "resources": result.get("resources", []) if isinstance(result.get("resources"), list) else [],
            **({"nextCursor": result["nextCursor"]} if result.get("nextCursor") else {}),
            **({"_meta": result["_meta"]} if isinstance(result.get("_meta"), dict) else {}),
        }

    async def read_resource(
        self,
        uri: str,
        *,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Read an MCP resource URI (`smartmcp://...`, `skill://...`, `ui://...`) via `resources/read`."""
        clean_uri = validate_no_control_chars(uri.strip(), "uri")
        if not clean_uri:
            raise ValueError("uri must be non-empty.")
        result = await self._rpc(
            "resources/read",
            {"uri": clean_uri},
            profile_slug=profile_slug,
            profile_id=profile_id,
            tool_name=clean_uri,
            timeout_sec=timeout_sec,
        )
        return {
            "contents": result.get("contents", []) if isinstance(result.get("contents"), list) else [],
            **({"_meta": result["_meta"]} if isinstance(result.get("_meta"), dict) else {}),
        }

    async def list_skills(
        self,
        *,
        cursor: str | None = None,
        category: str | None = None,
        limit: int | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """List SEP-2640 skills available on the profile via `skills/list`."""
        params: dict[str, Any] = {}
        if cursor:
            params["cursor"] = cursor
        if category:
            params["category"] = category
        if limit is not None:
            params["limit"] = limit
        result = await self._rpc(
            "skills/list",
            params or None,
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )
        return {
            **result,
            "skills": result.get("skills", []) if isinstance(result.get("skills"), list) else [],
        }

    async def get_skill(
        self,
        *,
        slug: str | None = None,
        uri: str | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Fetch a SEP-2640 skill manifest and `SKILL.md` content via `skills/get`."""
        clean_slug = validate_no_control_chars(slug.strip(), "slug") if slug else None
        clean_uri = validate_no_control_chars(uri.strip(), "uri") if uri else None
        if not clean_slug and not clean_uri:
            raise ValueError("Provide either 'slug' or 'uri' for get_skill().")
        params: dict[str, Any] = {}
        if clean_slug:
            params["slug"] = clean_slug
        if clean_uri:
            params["uri"] = clean_uri
        return await self._rpc(
            "skills/get",
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    async def get_tools(
        self,
        fmt: str | None = None,
        *,
        format: str | None = None,  # noqa: A002
        profile_slug: str | None = None,
        profile_id: str | None = None,
        defer_tools: bool = False,
        tools: Sequence[str] | None = None,
        servers: Sequence[str] | None = None,
        hide_sensitive: bool | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Fetch profile tools via GET /mcp/{profile_slug}/tools or /v1/p/{profile_id}/tools."""
        path, chosen, slug, pid = self._prepare_get_tools(
            fmt,
            format=format,
            profile_slug=profile_slug,
            profile_id=profile_id,
            defer_tools=defer_tools,
            tools=tools,
            servers=servers,
            hide_sensitive=hide_sensitive,
        )
        payload, _, _ = await self._request("GET", path, timeout_sec=timeout_sec)
        raw = payload if isinstance(payload, dict) else {}
        return {
            "format": chosen,
            "profileSlug": slug,
            "profileId": pid,
            "tools": raw.get("tools", []) if isinstance(raw.get("tools"), list) else [],
            "raw": raw,
        }

    async def execute_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        max_response_tokens: int | None = None,
        idempotency_key: str | None = None,
        servers: Sequence[str] | None = None,
        tools: Sequence[str] | None = None,
        hide_sensitive: bool | None = None,
        timeout_sec: float | None = None,
        raise_on_approval_required: bool | None = None,
    ) -> dict[str, Any]:
        """Execute a tool via REST POST /mcp/{profile_slug}/tools/{tool_name}/call."""
        path, body, extra_headers = self._prepare_execute_tool(
            tool_name,
            arguments,
            profile_slug=profile_slug,
            profile_id=profile_id,
            max_response_tokens=max_response_tokens,
            idempotency_key=idempotency_key,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
        payload, _, _ = await self._request(
            "POST",
            path,
            body=body,
            headers=extra_headers,
            timeout_sec=timeout_sec,
        )
        out = payload if isinstance(payload, dict) else {"ok": True, "result": payload}
        should_raise = (
            self._config.raise_on_approval_required
            if raise_on_approval_required is None
            else raise_on_approval_required
        )
        inner = out.get("result")
        if should_raise and isinstance(inner, dict) and inner.get("approvalRequired") is True:
            raise SmartMcpApprovalRequiredError.from_result(inner)
        return out

    async def list_profiles(self, *, profile_id: str | None = None) -> list[dict[str, Any]]:
        """List accessible profiles via GET /api/v1/profiles."""
        path = (
            f"/api/v1/profiles?{urllib_parse.urlencode({'profileId': profile_id})}"
            if profile_id
            else "/api/v1/profiles"
        )
        payload, _, _ = await self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("profiles"), list):
            return [p for p in payload["profiles"] if isinstance(p, dict)]
        return []

    async def create_profile(
        self,
        name: str,
        slug: str | None = None,
        *,
        default_exposure_mode: str = "native_progressive",
        default_policy_effect: str = "allow",
        builtin_memory_enabled: bool = False,
        code_mode_enabled: bool = False,
        max_response_tokens: int = 4000,
        tool_prefix: str | None = None,
        tool_aliases: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Create a profile via POST /api/v1/profiles."""
        body = self._prepare_create_profile_body(
            name,
            slug,
            default_exposure_mode=default_exposure_mode,
            default_policy_effect=default_policy_effect,
            builtin_memory_enabled=builtin_memory_enabled,
            code_mode_enabled=code_mode_enabled,
            max_response_tokens=max_response_tokens,
            tool_prefix=tool_prefix,
            tool_aliases=tool_aliases,
        )
        payload, _, _ = await self._request("POST", "/api/v1/profiles", body=body)
        if isinstance(payload, dict) and isinstance(payload.get("profile"), dict):
            return payload["profile"]
        return payload if isinstance(payload, dict) else {}

    async def list_approvals(
        self,
        profile_id: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        """List MRTR approval requests via GET /api/v1/approvals/mrtr."""
        query: dict[str, str] = {}
        if profile_id:
            query["profileId"] = profile_id
        if status:
            query["status"] = status
        path = (
            f"/api/v1/approvals/mrtr?{urllib_parse.urlencode(query)}"
            if query
            else "/api/v1/approvals/mrtr"
        )
        payload, _, _ = await self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("approvals"), list):
            return payload["approvals"]
        return []

    async def decide_approval(
        self,
        approval_id: str,
        decision: str,
        *,
        note: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Approve or deny a pending MRTR request via POST /api/v1/approvals/mrtr."""
        body = self._prepare_decide_approval_body(
            approval_id,
            decision,
            note=note,
            reason=reason,
        )
        payload, _, _ = await self._request("POST", "/api/v1/approvals/mrtr", body=body)
        return self._normalize_decide_approval_payload(payload)

    async def wait_for_approval(
        self,
        approval_id: str,
        *,
        interval_sec: float = 1.5,
        timeout_sec: float = 300.0,
        profile_id: str | None = None,
    ) -> dict[str, Any]:
        """Poll GET /api/v1/approvals/mrtr until the given approval reaches a terminal status."""
        if interval_sec <= 0:
            raise ValueError("interval_sec must be > 0.")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be > 0.")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_sec
        while True:
            try:
                approvals = await self.list_approvals(profile_id=profile_id)
                for item in approvals:
                    if item.get("id") == approval_id and item.get("status") != "pending":
                        return item
            except SmartMcpRateLimitError as exc:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise SmartMcpTimeoutError(
                        f"Timed out waiting for MRTR approval {approval_id}.",
                        details={"approvalId": approval_id},
                    ) from exc
                wait_for = min(
                    remaining,
                    float(exc.retry_after_sec) if exc.retry_after_sec is not None else interval_sec,
                )
                if wait_for > 0:
                    await asyncio.sleep(wait_for)
                continue

            remaining = deadline - loop.time()
            if remaining <= 0:
                raise SmartMcpTimeoutError(
                    f"Timed out waiting for MRTR approval {approval_id}.",
                    details={"approvalId": approval_id},
                )
            await asyncio.sleep(min(interval_sec, remaining))

    async def list_access_requests(
        self,
        *,
        status: str | None = None,
        profile_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List connector access requests via GET /api/v1/access-requests."""
        query: dict[str, str] = {}
        if status:
            query["status"] = status
        if profile_id:
            query["profileId"] = profile_id
        path = (
            f"/api/v1/access-requests?{urllib_parse.urlencode(query)}"
            if query
            else "/api/v1/access-requests"
        )
        payload, _, _ = await self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("requests"), list):
            return payload["requests"]
        return []

    async def create_access_request(
        self,
        *,
        justification: str,
        profile_id: str | None = None,
        server_id: str | None = None,
        catalog_slug: str | None = None,
        requested_scope: str | None = None,
    ) -> dict[str, Any]:
        """Submit a connector/scope access request via POST /api/v1/access-requests."""
        body: dict[str, Any] = {"justification": justification}
        if profile_id:
            body["profileId"] = profile_id
        if server_id:
            body["serverId"] = server_id
        if catalog_slug:
            body["catalogSlug"] = catalog_slug
        if requested_scope:
            body["requestedScope"] = requested_scope
        payload, _, _ = await self._request("POST", "/api/v1/access-requests", body=body)
        if isinstance(payload, dict) and isinstance(payload.get("request"), dict):
            return payload["request"]
        return payload if isinstance(payload, dict) else {}

    async def decide_access_request(
        self,
        request_id: str,
        decision: str,
        *,
        decision_note: str | None = None,
    ) -> dict[str, Any]:
        """Approve or deny an access request via PATCH /api/v1/access-requests."""
        clean_decision = decision.strip().lower()
        if clean_decision not in ("approved", "denied"):
            raise ValueError("decision must be 'approved' or 'denied'.")
        body: dict[str, Any] = {"id": request_id, "decision": clean_decision}
        if decision_note is not None:
            body["decisionNote"] = decision_note
        payload, _, _ = await self._request("PATCH", "/api/v1/access-requests", body=body)
        if isinstance(payload, dict) and isinstance(payload.get("request"), dict):
            return payload["request"]
        return payload if isinstance(payload, dict) else {}

    async def list_delegation_runs(
        self,
        *,
        profile_id: str | None = None,
        status: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """List multi-agent delegation runs via GET /api/v1/a2a/runs."""
        query: dict[str, str] = {}
        if profile_id:
            query["profileId"] = profile_id
        if status:
            query["status"] = status
        if limit is not None:
            query["limit"] = str(limit)
        path = (
            f"/api/v1/a2a/runs?{urllib_parse.urlencode(query)}"
            if query
            else "/api/v1/a2a/runs"
        )
        payload, _, _ = await self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("runs"), list):
            return payload["runs"]
        return []

    async def scan_skill(
        self,
        *,
        content: str | None = None,
        files: Sequence[Mapping[str, str]] | None = None,
        target: str = "skill-bundle",
        format: str | None = None,  # noqa: A002
        fmt: str | None = None,
    ) -> dict[str, Any]:
        """Scan a skill bundle or tool manifest via POST /api/v1/skills/scan."""
        body, chosen_fmt = self._prepare_scan_skill_body(
            content=content,
            files=files,
            target=target,
            format=format,
            fmt=fmt,
        )
        payload, _, _ = await self._request("POST", "/api/v1/skills/scan", body=body)
        if not isinstance(payload, dict):
            return {}
        if chosen_fmt == "json" and isinstance(payload.get("report"), dict):
            return payload["report"]
        return payload

    async def list_triggers(self, profile_id: str | None = None) -> list[dict[str, Any]]:
        """List inbound SaaS triggers via GET /api/v1/triggers."""
        path = (
            f"/api/v1/triggers?{urllib_parse.urlencode({'profileId': profile_id})}"
            if profile_id
            else "/api/v1/triggers"
        )
        payload, _, _ = await self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("triggers"), list):
            return [t for t in payload["triggers"] if isinstance(t, dict)]
        return []

    async def create_trigger(
        self,
        *,
        profile_id: str,
        provider_slug: str,
        event_type: str,
        server_id: str | None = None,
        cel_filter: str = "true",
        target_mode: str = "sep3415_stream",
        webhook_url: str | None = None,
    ) -> dict[str, Any]:
        """Create an inbound SaaS trigger via POST /api/v1/triggers."""
        body: dict[str, Any] = {
            "profileId": profile_id,
            "providerSlug": provider_slug,
            "eventType": event_type,
            "celFilter": cel_filter,
            "targetMode": target_mode,
        }
        if server_id is not None:
            body["serverId"] = server_id
        if webhook_url is not None:
            body["webhookUrl"] = webhook_url
        payload, _, _ = await self._request("POST", "/api/v1/triggers", body=body)
        return payload if isinstance(payload, dict) else {}

    async def delete_trigger(self, trigger_id: str) -> dict[str, Any]:
        """Delete an inbound SaaS trigger via DELETE /api/v1/triggers?id=..."""
        path = f"/api/v1/triggers?{urllib_parse.urlencode({'id': trigger_id})}"
        payload, _, _ = await self._request("DELETE", path)
        return payload if isinstance(payload, dict) else {}

    async def get_net_roi(
        self,
        *,
        days: int = 30,
        profile_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch gateway Net Token ROI analytics via GET /api/v1/analytics/net-roi."""
        query: dict[str, str] = {"days": str(days)}
        if profile_id:
            query["profileId"] = profile_id
        path = f"/api/v1/analytics/net-roi?{urllib_parse.urlencode(query)}"
        payload, _, _ = await self._request("GET", path)
        return payload if isinstance(payload, dict) else {}

    async def get_topology(self, *, profile_id: str | None = None) -> dict[str, Any]:
        """Fetch profile/client/server topology configuration via GET /api/v1/topology."""
        path = (
            f"/api/v1/topology?{urllib_parse.urlencode({'profileId': profile_id})}"
            if profile_id
            else "/api/v1/topology"
        )
        payload, _, _ = await self._request("GET", path)
        return payload if isinstance(payload, dict) else {}

    async def create_connect_link(
        self,
        profile_id: str,
        server_id: str,
        *,
        auth_scope: str = "user_delegated",
        scopes: Sequence[str] | None = None,
        external_user_id: str | None = None,
        return_to: str | None = None,
        expires_in_sec: int = 900,
    ) -> dict[str, Any]:
        """Create a hosted Connect Link via POST /api/v1/connect-links."""
        body = self._prepare_connect_link_body(
            profile_id,
            server_id,
            auth_scope=auth_scope,
            scopes=scopes,
            external_user_id=external_user_id,
            return_to=return_to,
            expires_in_sec=expires_in_sec,
        )
        payload, _, _ = await self._request("POST", "/api/v1/connect-links", body=body)
        return self._normalize_connect_link_payload(payload)

    async def list_connect_links(
        self,
        *,
        profile_id: str | None = None,
        status: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """List Connect Links via GET /api/v1/connect-links."""
        query: dict[str, str] = {}
        if profile_id:
            query["profileId"] = profile_id
        if status:
            query["status"] = status
        if limit is not None:
            query["limit"] = str(limit)
        path = (
            f"/api/v1/connect-links?{urllib_parse.urlencode(query)}"
            if query
            else "/api/v1/connect-links"
        )
        payload, _, _ = await self._request("GET", path)
        return self._normalize_connect_links_list(payload)

    async def get_connect_link(self, link_id: str) -> dict[str, Any]:
        """Fetch a single Connect Link via GET /api/v1/connect-links/{link_id}."""
        path = f"/api/v1/connect-links/{urllib_parse.quote(link_id, safe='')}"
        payload, _, _ = await self._request("GET", path)
        return self._normalize_connect_link_payload(payload)

    async def wait_for_connect_link(
        self,
        link_id: str,
        *,
        interval_sec: float = 2.0,
        timeout_sec: float = 300.0,
    ) -> dict[str, Any]:
        """Poll GET /api/v1/connect-links/{link_id} until completed, failed, or expired."""
        if interval_sec <= 0:
            raise ValueError("interval_sec must be > 0.")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be > 0.")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_sec
        while True:
            try:
                link = await self.get_connect_link(link_id)
                if link.get("status") in ("completed", "failed", "expired"):
                    return link
            except SmartMcpRateLimitError as exc:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise SmartMcpTimeoutError(
                        f"Timed out waiting for Connect Link {link_id}.",
                        details={"connectLinkId": link_id},
                    ) from exc
                wait_for = min(
                    remaining,
                    float(exc.retry_after_sec) if exc.retry_after_sec is not None else interval_sec,
                )
                if wait_for > 0:
                    await asyncio.sleep(wait_for)
                continue

            remaining = deadline - loop.time()
            if remaining <= 0:
                raise SmartMcpTimeoutError(
                    f"Timed out waiting for Connect Link {link_id}.",
                    details={"connectLinkId": link_id},
                )
            await asyncio.sleep(min(interval_sec, remaining))

    async def start_server_oauth(
        self,
        server_id: str,
        *,
        auto_discover: bool = True,
        auth_scope: str | None = None,
        manual_client_id: str | None = None,
        manual_client_secret: str | None = None,
        reset_client: bool | None = None,
        scopes: Sequence[str] | None = None,
        return_to: str | None = None,
        authorization_endpoint: str | None = None,
        token_endpoint: str | None = None,
        expected_issuer: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        redirect_uri: str | None = None,
        provider_resource: str | None = None,
    ) -> dict[str, Any]:
        """Initiate upstream OAuth connect flow via POST /api/v1/servers/{server_id}/oauth/connect."""
        body = self._prepare_start_server_oauth_body(
            auto_discover=auto_discover,
            auth_scope=auth_scope,
            manual_client_id=manual_client_id,
            manual_client_secret=manual_client_secret,
            reset_client=reset_client,
            scopes=scopes,
            return_to=return_to,
            authorization_endpoint=authorization_endpoint,
            token_endpoint=token_endpoint,
            expected_issuer=expected_issuer,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            provider_resource=provider_resource,
        )
        path = f"/api/v1/servers/{urllib_parse.quote(server_id, safe='')}/oauth/connect"
        payload, _, _ = await self._request("POST", path, body=body)
        return payload if isinstance(payload, dict) else {}

    async def get_server_oauth_status(self, server_id: str) -> dict[str, Any]:
        """Inspect upstream OAuth grant status via GET /api/v1/servers/{server_id}/oauth/status."""
        path = f"/api/v1/servers/{urllib_parse.quote(server_id, safe='')}/oauth/status"
        payload, _, _ = await self._request("GET", path)
        return payload if isinstance(payload, dict) else {}

    async def disconnect_server_oauth(
        self,
        server_id: str,
        *,
        user_id: str | None = None,
        reason: str | None = None,
        reset_client: bool = False,
    ) -> dict[str, Any]:
        """Revoke upstream OAuth grant via DELETE /api/v1/servers/{server_id}/oauth/disconnect."""
        query: dict[str, str] = {}
        if user_id:
            query["userId"] = user_id
        if reason:
            query["reason"] = reason
        if reset_client:
            query["resetClient"] = "true"
        base_path = f"/api/v1/servers/{urllib_parse.quote(server_id, safe='')}/oauth/disconnect"
        path = f"{base_path}?{urllib_parse.urlencode(query)}" if query else base_path
        payload, _, _ = await self._request("DELETE", path)
        return payload if isinstance(payload, dict) else {}
