"""Standard-library-only synchronous SmartMCP Cloud client (MCP 2026-07-28 & Control Plane)."""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
import copy
import inspect
import json
import re
import time
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from .errors import (
    SmartMcpApprovalRequiredError,
    SmartMcpError,
    SmartMcpRateLimitError,
    SmartMcpTimeoutError,
    build_smartmcp_error,
    header_get,
    parse_retry_after,
    parse_wire_payload,
)
from .models import (
    DEFAULT_BASE_URL,
    PROTOCOL_VERSION,
    SUPPORTED_TOOL_FORMATS,
    DpopProofProvider,
    SmartMcpConfig,
    Surface,
    TokenProvider,
    ValidationMode,
    normalize_string_list,
    validate_no_control_chars,
)

SAFE_503_RETRY_RPC_METHODS: frozenset[str] = frozenset(
    {
        "initialize",
        "ping",
        "server/discover",
        "tools/list",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "prompts/list",
        "prompts/get",
        "skills/list",
        "skills/get",
        "tasks/list",
        "tasks/get",
    }
)


_AUTH_SCHEME_RE = re.compile(r"^(Bearer|DPoP)\s+(.+)$", re.IGNORECASE)
_WWW_AUTH_DPOP_RE = re.compile(r"\bDPoP\b", re.IGNORECASE)
_WWW_AUTH_USE_NONCE_RE = re.compile(r'\berror\s*=\s*"?use_dpop_nonce"?', re.IGNORECASE)


def encode_sep2243_mcp_name(value: str) -> str:
    """Encode non-ASCII, leading/trailing-whitespace, or header-unsafe Mcp-Name per SEP-2243."""
    needs_encoding = (
        value.startswith("=?base64?")
        or value != value.strip()
        or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value)
    )
    if not needs_encoding:
        return value
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"=?base64?{encoded}?="


def _split_auth_scheme(raw_token: str | None) -> tuple[str | None, str | None]:
    if not raw_token:
        return None, None
    match = _AUTH_SCHEME_RE.match(raw_token.strip())
    if match:
        scheme = "DPoP" if match.group(1).lower() == "dpop" else "Bearer"
        tok = match.group(2).strip()
        return scheme, (tok or None)
    cleaned = raw_token.strip()
    return None, (cleaned or None)


def _invoke_dpop_provider(
    provider: DpopProofProvider,
    method: str,
    url: str,
    access_token: str | None,
    nonce: str | None,
) -> Any:
    """Call a user-supplied dpop_proof_provider, forwarding `nonce` if accepted."""
    if nonce is not None:
        try:
            sig = inspect.signature(provider)
            params = list(sig.parameters.values())
            accepts_nonce_kw = "nonce" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params
            )
            if accepts_nonce_kw:
                return provider(method, url, access_token, nonce=nonce)
            positional = [
                p
                for p in params
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
            if has_varargs or len(positional) >= 4:
                return provider(method, url, access_token, nonce)
        except (TypeError, ValueError):
            pass
    return provider(method, url, access_token)


def _is_dpop_nonce_challenge(status: int, headers: Any, payload: Any) -> str | None:
    """Return server `DPoP-Nonce` if response is an RFC 9449 §9 `use_dpop_nonce` 401 challenge."""
    if status != 401:
        return None
    nonce_hdr = header_get(headers, "DPoP-Nonce")
    nonce = nonce_hdr.strip() if nonce_hdr else ""
    if not nonce:
        return None
    www_auth = header_get(headers, "WWW-Authenticate") or ""
    if _WWW_AUTH_DPOP_RE.search(www_auth) and _WWW_AUTH_USE_NONCE_RE.search(www_auth):
        return nonce
    if isinstance(payload, dict) and (
        payload.get("error") == "use_dpop_nonce" or payload.get("code") == "use_dpop_nonce"
    ):
        return nonce
    return None


def can_retry_503(
    method: str,
    headers: Mapping[str, str] | None = None,
    *,
    allow_503_retry: bool = False,
) -> bool:
    """Return True only when retrying an HTTP 503 cannot cause duplicate side effects."""
    if allow_503_retry:
        return True
    upper_method = method.upper()
    if upper_method in ("GET", "HEAD"):
        return True
    idem_key = header_get(headers, "Idempotency-Key")
    if idem_key and idem_key.strip():
        return True
    rpc_method = header_get(headers, "Mcp-Method")
    if rpc_method and rpc_method.strip() in SAFE_503_RETRY_RPC_METHODS:
        return True
    return False


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Fail-closed redirect handler preventing bearer token leakage on unexpected 3xx."""

    def redirect_request(
        self,
        req: urllib_request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib_request.Request | None:
        raise urllib_error.HTTPError(
            req.full_url,
            code,
            f"Unexpected redirect ({code}) rejected for security",
            headers,
            fp,
        )


_NO_REDIRECT_OPENER = urllib_request.build_opener(_NoRedirectHandler())


def _copy_config(config: SmartMcpConfig) -> SmartMcpConfig:
    return SmartMcpConfig(
        base_url=config.base_url,
        api_key=config.api_key,
        access_token=config.access_token,
        token_provider=config.token_provider,
        dpop_proof_provider=config.dpop_proof_provider,
        profile_slug=config.profile_slug,
        profile_id=config.profile_id,
        surface=config.surface,
        acting_user=config.acting_user,
        validation_mode=config.validation_mode,
        default_servers=config.default_servers,
        default_tools=config.default_tools,
        hide_sensitive=config.hide_sensitive,
        protocol_version=config.protocol_version,
        timeout_sec=config.timeout_sec,
        max_retries=config.max_retries,
        client_name=config.client_name,
        client_version=config.client_version,
        default_headers=copy.deepcopy(config.default_headers),
        raise_on_approval_required=config.raise_on_approval_required,
    )


class _SmartMcpBase:
    """Shared request/response builders and configuration helpers for sync and async clients."""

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
    ) -> None:
        if config is not None:
            self._config = _copy_config(config)
        else:
            self._config = SmartMcpConfig(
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
                default_headers=dict(default_headers or {}),
                raise_on_approval_required=raise_on_approval_required,
            )
        self._session_id: str | None = None
        self._dpop_nonce: str | None = None
        self._next_rpc_id = 1

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(config={self._config!r}, "
            f"session_id={self._session_id!r})"
        )

    @property
    def config(self) -> SmartMcpConfig:
        """Return the active client configuration."""
        return self._config

    @property
    def session_id(self) -> str | None:
        """Return the active Mcp-Session-Id negotiated with the gateway."""
        return self._session_id

    @property
    def dpop_nonce(self) -> str | None:
        """Return the latest RFC 9449 DPoP-Nonce received from the gateway, if any."""
        return self._dpop_nonce

    def _capture_dpop_nonce(self, resp_headers: Any) -> str | None:
        nonce_hdr = header_get(resp_headers, "DPoP-Nonce")
        if nonce_hdr and nonce_hdr.strip():
            self._dpop_nonce = nonce_hdr.strip()
            return self._dpop_nonce
        return None

    @property
    def mcp_url(self) -> str:
        """Return the full Streamable HTTP MCP URL including configured narrowing filters."""
        base_path = self._resolve_mcp_path()
        query = self._build_narrowing_query()
        qs = urllib_parse.urlencode(query) if query else ""
        return f"{self._config.base_url}{base_path}?{qs}" if qs else f"{self._config.base_url}{base_path}"

    def _resolve_mcp_path(
        self,
        profile_slug: str | None = None,
        profile_id: str | None = None,
    ) -> str:
        call_slug = (profile_slug or "").strip() or None
        call_pid = (profile_id or "").strip() or None
        if call_slug:
            return f"/mcp/{urllib_parse.quote(call_slug, safe='')}"
        if call_pid:
            return f"/v1/p/{urllib_parse.quote(call_pid, safe='')}"
        if self._config.profile_slug:
            return f"/mcp/{urllib_parse.quote(self._config.profile_slug, safe='')}"
        if self._config.profile_id:
            return f"/v1/p/{urllib_parse.quote(self._config.profile_id, safe='')}"
        return "/mcp"

    def _resolve_rest_tools_base(
        self,
        profile_slug: str | None = None,
        profile_id: str | None = None,
    ) -> tuple[str, str | None, str | None]:
        call_slug = (profile_slug or "").strip() or None
        call_pid = (profile_id or "").strip() or None
        if call_slug:
            return f"/mcp/{urllib_parse.quote(call_slug, safe='')}", call_slug, call_pid
        if call_pid:
            return f"/v1/p/{urllib_parse.quote(call_pid, safe='')}", None, call_pid
        if self._config.profile_slug:
            return (
                f"/mcp/{urllib_parse.quote(self._config.profile_slug, safe='')}",
                self._config.profile_slug,
                self._config.profile_id,
            )
        if self._config.profile_id:
            return (
                f"/v1/p/{urllib_parse.quote(self._config.profile_id, safe='')}",
                None,
                self._config.profile_id,
            )
        raise ValueError(
            "profile_slug or profile_id is required for REST tool routes "
            "(/mcp/{profile_slug}/tools or /v1/p/{profile_id}/tools)."
        )

    def _build_narrowing_query(
        self,
        *,
        servers: Sequence[str] | None = None,
        tools: Sequence[str] | None = None,
        hide_sensitive: bool | None = None,
    ) -> dict[str, str]:
        query: dict[str, str] = {}
        eff_servers = normalize_string_list(servers) if servers is not None else self._config.default_servers
        eff_tools = normalize_string_list(tools) if tools is not None else self._config.default_tools
        eff_hide = self._config.hide_sensitive if hide_sensitive is None else bool(hide_sensitive)
        if eff_servers:
            query["servers"] = ",".join(eff_servers)
        if eff_tools:
            query["tools"] = ",".join(eff_tools)
        if eff_hide:
            query["hide_sensitive"] = "true"
        return query

    def _build_headers_with_token(
        self,
        bearer_token: str | None,
        extra: dict[str, str] | None = None,
        *,
        dpop_proof: str | None = None,
    ) -> dict[str, str]:
        headers = dict(self._config.default_headers)
        if self._config.surface and not any(k.lower() == "x-smartmcp-surface" for k in headers):
            headers["X-SmartMCP-Surface"] = self._config.surface
        if self._config.acting_user and not any(
            k.lower() == "x-smartmcp-acting-user" for k in headers
        ):
            headers["X-SmartMCP-Acting-User"] = self._config.acting_user
        if self._config.validation_mode and not any(
            k.lower() == "x-smartmcp-validation-mode" for k in headers
        ):
            headers["X-SmartMCP-Validation-Mode"] = self._config.validation_mode
        if extra:
            headers.update(extra)
        has_dpop = any(k.lower() == "dpop" for k in headers)
        if dpop_proof and not has_dpop:
            headers["DPoP"] = dpop_proof
            has_dpop = True
        if bearer_token and not any(k.lower() == "authorization" for k in headers):
            explicit_scheme, raw_token = _split_auth_scheme(bearer_token)
            if raw_token:
                # RFC 9449 §7.1: sender-constrained OAuth access tokens with a DPoP proof MUST use
                # `Authorization: DPoP <token>`; SmartMCP `smcp_` API keys remain `Bearer`.
                is_api_key = raw_token.startswith("smcp_")
                scheme = explicit_scheme or ("DPoP" if (has_dpop and not is_api_key) else "Bearer")
                headers["Authorization"] = f"{scheme} {raw_token}"
        return headers

    def _resolve_auth_headers_with_token(
        self,
        bearer_token: str | None,
        *,
        dpop_proof: str | None = None,
    ) -> dict[str, str]:
        headers = self._build_headers_with_token(
            bearer_token,
            extra={"MCP-Protocol-Version": self._config.protocol_version},
            dpop_proof=dpop_proof,
        )
        return headers

    def _prepare_rpc_request(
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
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        base_path = self._resolve_mcp_path(profile_slug, profile_id)
        query = self._build_narrowing_query(
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
        path = f"{base_path}?{urllib_parse.urlencode(query)}" if query else base_path

        headers: dict[str, str] = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": self._config.protocol_version,
            "Mcp-Method": method,
        }
        if tool_name:
            headers["Mcp-Name"] = encode_sep2243_mcp_name(tool_name)
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id

        rpc_id = self._next_rpc_id
        self._next_rpc_id += 1
        envelope: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": method,
        }
        if params is not None:
            envelope["params"] = params
        return path, headers, envelope

    def _finalize_rpc_response(
        self,
        method: str,
        payload: Any,
        status: int,
        resp_headers: Any,
        *,
        capture_session: bool = False,
        raise_on_approval_required: bool | None = None,
    ) -> dict[str, Any]:
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            raise build_smartmcp_error(
                status,
                resp_headers,
                payload,
                f"MCP {method} returned JSON-RPC error",
            )
        result = (
            payload.get("result")
            if isinstance(payload, dict) and "result" in payload
            else payload
        )
        if not isinstance(result, dict):
            result = {"value": result}
        should_raise = (
            self._config.raise_on_approval_required
            if raise_on_approval_required is None
            else raise_on_approval_required
        )
        if should_raise and result.get("approvalRequired") is True:
            raise SmartMcpApprovalRequiredError.from_result(result)
        if capture_session:
            result = {**result, "sessionId": self._session_id}
        return result

    def _prepare_call_tool_params(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        max_response_tokens: int | None = None,
        idempotency_key: str | None = None,
        request_state: str | None = None,
        input_responses: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "name": name,
            "arguments": arguments or {},
        }
        if max_response_tokens is not None:
            params["maxResponseTokens"] = max_response_tokens
        if idempotency_key:
            params["_meta"] = {"io.smartmcp/idempotencyKey": idempotency_key}
        if request_state:
            params["requestState"] = request_state
        if input_responses is not None:
            params["inputResponses"] = input_responses
        return params

    def _prepare_get_tools(
        self,
        fmt: str | None = None,
        *,
        format: str | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        defer_tools: bool = False,
        tools: Sequence[str] | None = None,
        servers: Sequence[str] | None = None,
        hide_sensitive: bool | None = None,
    ) -> tuple[str, str, str | None, str | None]:
        if fmt is not None and format is not None and fmt.strip().lower() != format.strip().lower():
            raise ValueError("Pass either 'fmt' or 'format', not conflicting values.")
        chosen = (fmt if fmt is not None else (format if format is not None else "mcp")).strip().lower()
        if chosen not in SUPPORTED_TOOL_FORMATS:
            raise ValueError(
                f"Unsupported tool format {chosen!r}; expected one of {SUPPORTED_TOOL_FORMATS}."
            )
        rest_base, slug, pid = self._resolve_rest_tools_base(profile_slug, profile_id)
        query: dict[str, str] = {"format": chosen}
        if defer_tools:
            query["defer_tools"] = "true"
        query.update(
            self._build_narrowing_query(
                servers=servers,
                tools=tools,
                hide_sensitive=hide_sensitive,
            )
        )
        path = f"{rest_base}/tools?{urllib_parse.urlencode(query)}"
        return path, chosen, slug, pid

    def _prepare_execute_tool(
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
    ) -> tuple[str, dict[str, Any], dict[str, str] | None]:
        rest_base, _, _ = self._resolve_rest_tools_base(profile_slug, profile_id)
        clean_tool = validate_no_control_chars(tool_name.strip(), "tool_name")
        if not clean_tool:
            raise ValueError("tool_name must be non-empty.")
        base_path = f"{rest_base}/tools/{urllib_parse.quote(clean_tool, safe='')}/call"
        query = self._build_narrowing_query(
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
        path = f"{base_path}?{urllib_parse.urlencode(query)}" if query else base_path
        body: dict[str, Any] = {"arguments": arguments or {}}
        if max_response_tokens is not None:
            body["max_response_tokens"] = max_response_tokens
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        extra_headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        return path, body, extra_headers

    def _prepare_delete_session(self) -> tuple[str, dict[str, str]] | None:
        if not self._session_id:
            return None
        path = self._resolve_mcp_path()
        headers = {
            "MCP-Protocol-Version": self._config.protocol_version,
            "Mcp-Session-Id": self._session_id,
        }
        return path, headers

    def _compute_retry_delay_sec(
        self,
        status: int,
        headers: Any,
        payload: Any,
        attempt: int,
    ) -> float:
        if status not in (429, 503):
            return 0.0
        header_delay = parse_retry_after(header_get(headers, "Retry-After"))
        if header_delay is not None:
            return float(max(0, header_delay))
        if isinstance(payload, dict):
            data = payload.get("data")
            if isinstance(data, dict) and isinstance(data.get("retryAfterSec"), (int, float)):
                return max(0.0, float(data["retryAfterSec"]))
            rpc_err = payload.get("error")
            if isinstance(rpc_err, dict) and isinstance(rpc_err.get("data"), dict):
                raw_sec = rpc_err["data"].get("retryAfterSec")
                if isinstance(raw_sec, (int, float)):
                    return max(0.0, float(raw_sec))
        return min(30.0, 0.5 * (2**attempt))

    def _prepare_create_profile_body(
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
        body: dict[str, Any] = {
            "name": name,
            "defaultExposureMode": default_exposure_mode,
            "defaultPolicyEffect": default_policy_effect,
            "builtinMemoryEnabled": builtin_memory_enabled,
            "codeModeEnabled": code_mode_enabled,
            "maxResponseTokens": max_response_tokens,
        }
        if slug is not None:
            body["slug"] = slug
        if tool_prefix is not None:
            body["toolPrefix"] = tool_prefix
        if tool_aliases is not None:
            body["toolAliases"] = tool_aliases
        return body

    def _prepare_decide_approval_body(
        self,
        approval_id: str,
        decision: str,
        *,
        note: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        clean_decision = decision.strip().lower()
        if clean_decision not in ("approved", "denied"):
            raise ValueError("decision must be 'approved' or 'denied'.")
        if note is not None and reason is not None and note != reason:
            raise ValueError("Pass either 'note' or 'reason', not conflicting values.")
        effective_reason = note if note is not None else reason
        body: dict[str, Any] = {"approvalId": approval_id, "decision": clean_decision}
        if effective_reason is not None:
            body["reason"] = effective_reason
        return body

    def _normalize_decide_approval_payload(self, payload: Any) -> dict[str, Any]:
        if isinstance(payload, dict):
            if isinstance(payload.get("approval"), dict):
                return payload
            if "id" in payload:
                return {"approval": payload}
            return payload
        return {"approval": {}}

    def _prepare_scan_skill_body(
        self,
        *,
        content: str | None = None,
        files: Sequence[Mapping[str, str]] | None = None,
        target: str = "skill-bundle",
        format: str | None = None,
        fmt: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        if fmt is not None and format is not None and fmt.strip().lower() != format.strip().lower():
            raise ValueError("Pass either 'fmt' or 'format', not conflicting values.")
        chosen_fmt = (fmt if fmt is not None else (format if format is not None else "json")).strip().lower()
        if chosen_fmt not in ("json", "sarif"):
            raise ValueError("scan_skill format must be 'json' or 'sarif'.")
        has_content = isinstance(content, str) and len(content) > 0
        has_files = files is not None and len(files) > 0
        if not has_content and not has_files:
            raise ValueError("Provide either non-empty 'content' or non-empty 'files'.")
        body: dict[str, Any] = {"target": target, "format": chosen_fmt}
        if has_content:
            body["content"] = content
        if has_files and files is not None:
            body["files"] = [
                {"path": str(item["path"]), "content": str(item["content"])} for item in files
            ]
        return body, chosen_fmt

    def _prepare_connect_link_body(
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
        if auth_scope not in ("user_delegated", "shared_credential"):
            raise ValueError("auth_scope must be 'user_delegated' or 'shared_credential'.")
        body: dict[str, Any] = {
            "profileId": profile_id,
            "serverId": server_id,
            "authScope": auth_scope,
            "expiresInSec": expires_in_sec,
        }
        if scopes is not None:
            body["scopes"] = [str(s) for s in scopes]
        if external_user_id is not None:
            body["externalUserId"] = external_user_id
        if return_to is not None:
            body["returnTo"] = return_to
        return body

    def _normalize_connect_link_payload(self, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return {}
        for key in ("connectLink", "link"):
            inner = payload.get(key)
            if isinstance(inner, dict):
                merged = dict(inner)
                for extra_key in ("connectUrl", "url", "status"):
                    if extra_key in payload and extra_key not in merged:
                        merged[extra_key] = payload[extra_key]
                return merged
        return payload

    def _normalize_connect_links_list(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            return []
        for key in ("connectLinks", "links", "items"):
            val = payload.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
        return []

    def _prepare_start_server_oauth_body(
        self,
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
        if auto_discover and authorization_endpoint is None:
            body: dict[str, Any] = {"autoDiscover": True}
            if auth_scope is not None:
                body["authScope"] = auth_scope
            if manual_client_id is not None:
                body["manualClientId"] = manual_client_id
            if manual_client_secret is not None:
                body["manualClientSecret"] = manual_client_secret
            if reset_client is not None:
                body["resetClient"] = reset_client
            if scopes is not None:
                body["scopes"] = [str(s) for s in scopes]
            if return_to is not None:
                body["returnTo"] = return_to
            return body

        if not authorization_endpoint or not token_endpoint or not expected_issuer or not client_id:
            raise ValueError(
                "Manual server OAuth requires authorization_endpoint, token_endpoint, "
                "expected_issuer, and client_id."
            )
        body = {
            "authorizationEndpoint": authorization_endpoint,
            "tokenEndpoint": token_endpoint,
            "expectedIssuer": expected_issuer,
            "clientId": client_id,
            "scopes": [str(s) for s in scopes] if scopes is not None else ["read"],
        }
        if client_secret is not None:
            body["clientSecret"] = client_secret
        if redirect_uri is not None:
            body["redirectUri"] = redirect_uri
        if provider_resource is not None:
            body["providerResource"] = provider_resource
        if return_to is not None:
            body["returnTo"] = return_to
        return body


class SmartMcpClient(_SmartMcpBase):
    """Official zero-dependency synchronous Python client for SmartMCP Cloud.

    Security guarantee: only transmits your SmartMCP API key or OAuth 2.1 access token
    to the configured SmartMCP gateway; upstream provider secrets stay sealed inside
    SmartMCP Vault.
    """

    def __enter__(self) -> SmartMcpClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _resolve_bearer_token(self) -> str | None:
        if self._config.token_provider is not None:
            tok = self._config.token_provider()
            if inspect.isawaitable(tok):
                if inspect.iscoroutine(tok):
                    tok.close()
                raise TypeError(
                    "token_provider returned an awaitable in synchronous SmartMcpClient; "
                    "use AsyncSmartMcpClient instead."
                )
            if not isinstance(tok, str):
                raise TypeError("token_provider must return a string.")
            cleaned = tok.strip()
            return validate_no_control_chars(cleaned, "token_provider") if cleaned else None
        return self._config.api_key or self._config.access_token

    def _resolve_dpop_proof(
        self,
        method: str,
        url: str,
        access_token: str | None,
    ) -> str | None:
        provider = self._config.dpop_proof_provider
        if provider is None:
            return None
        _, raw_token = _split_auth_scheme(access_token)
        proof = _invoke_dpop_provider(provider, method.upper(), url, raw_token, self._dpop_nonce)
        if inspect.isawaitable(proof):
            if inspect.iscoroutine(proof):
                proof.close()
            raise TypeError(
                "dpop_proof_provider returned an awaitable in synchronous SmartMcpClient; "
                "use AsyncSmartMcpClient instead."
            )
        if not isinstance(proof, str):
            raise TypeError("dpop_proof_provider must return a string.")
        cleaned = proof.strip()
        return validate_no_control_chars(cleaned, "dpop_proof_provider") if cleaned else None

    def auth_headers(
        self,
        *,
        method: str = "POST",
        url: str | None = None,
    ) -> dict[str, str]:
        """Return ready-to-use HTTP auth + MCP headers (for OpenAI Agents SDK / Google ADK)."""
        bearer_token = self._resolve_bearer_token()
        target_url = url or self.mcp_url
        dpop_proof = self._resolve_dpop_proof(method, target_url, bearer_token)
        return self._resolve_auth_headers_with_token(bearer_token, dpop_proof=dpop_proof)

    def _request(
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
            bearer_token = self._resolve_bearer_token()
            has_explicit_dpop = bool(
                headers and any(k.lower() == "dpop" for k in headers)
            ) or any(k.lower() == "dpop" for k in self._config.default_headers)
            dpop_proof = (
                None
                if has_explicit_dpop
                else self._resolve_dpop_proof(method, url, bearer_token)
            )
            req_headers = self._build_headers_with_token(
                bearer_token,
                headers,
                dpop_proof=dpop_proof,
            )
            if body is not None:
                req_headers.setdefault("Content-Type", "application/json")
            req_headers.setdefault("Accept", "application/json")

            req = urllib_request.Request(url, data=data_bytes, headers=req_headers, method=method)
            try:
                with _NO_REDIRECT_OPENER.open(req, timeout=eff_timeout) as resp:
                    self._capture_dpop_nonce(resp.headers)
                    if capture_session:
                        session_hdr = header_get(resp.headers, "Mcp-Session-Id")
                        if session_hdr and session_hdr.strip():
                            self._session_id = session_hdr.strip()
                    content_type = header_get(resp.headers, "Content-Type") or ""
                    payload = parse_wire_payload(resp.read(), content_type)
                    return payload, resp.status, resp.headers
            except urllib_error.HTTPError as exc:
                try:
                    raw_err = exc.read()
                    content_type = header_get(exc.headers, "Content-Type") or ""
                    payload = parse_wire_payload(raw_err, content_type)
                    err_headers = exc.headers
                    err_code = exc.code
                finally:
                    exc.close()
                self._capture_dpop_nonce(err_headers)
                if (
                    not dpop_nonce_retried
                    and not has_explicit_dpop
                    and self._config.dpop_proof_provider is not None
                    and _is_dpop_nonce_challenge(err_code, err_headers, payload) is not None
                ):
                    dpop_nonce_retried = True
                    continue
                should_retry = attempt < self._config.max_retries and (
                    err_code == 429
                    or (
                        err_code == 503
                        and can_retry_503(
                            method,
                            req_headers,
                            allow_503_retry=allow_503_retry,
                        )
                    )
                )
                if should_retry:
                    delay = self._compute_retry_delay_sec(err_code, err_headers, payload, attempt)
                    attempt += 1
                    if delay > 0:
                        time.sleep(delay)
                    continue
                raise build_smartmcp_error(
                    err_code,
                    err_headers,
                    payload,
                    f"SmartMCP {method} {path} failed",
                ) from exc

    def _rpc(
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
        payload, status, resp_headers = self._request(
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

    def close(self) -> None:
        """Close the active MCP session (`DELETE` with `Mcp-Session-Id`) if one is open."""
        prep = self._prepare_delete_session()
        if prep is None:
            return
        path, headers = prep
        try:
            self._request("DELETE", path, headers=headers)
        except SmartMcpError as exc:
            if exc.status not in (404, 405, 410):
                raise
        finally:
            self._session_id = None

    def initialize(
        self,
        *,
        capabilities: dict[str, Any] | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Run the MCP 2026-07-28 initialize handshake and store Mcp-Session-Id."""
        return self._rpc(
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

    def list_tools(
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
        result = self._rpc(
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

    def call_tool(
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
        return self._rpc(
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

    def discover_server(
        self,
        *,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Query MCP 2026-07-28 `server/discover` capabilities, extensions, and instructions."""
        return self._rpc(
            "server/discover",
            {},
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    def get_task(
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
        return self._rpc(
            "tasks/get",
            {"taskId": clean_id},
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    def update_task(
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
        return self._rpc(
            "tasks/update",
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    def cancel_task(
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
        return self._rpc(
            "tasks/cancel",
            {"taskId": clean_id},
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    def list_resources(
        self,
        *,
        cursor: str | None = None,
        profile_slug: str | None = None,
        profile_id: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """List accessible MCP resources via `resources/list`."""
        params = {"cursor": cursor} if cursor else None
        result = self._rpc(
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

    def read_resource(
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
        result = self._rpc(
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

    def list_skills(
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
        result = self._rpc(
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

    def get_skill(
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
        return self._rpc(
            "skills/get",
            params,
            profile_slug=profile_slug,
            profile_id=profile_id,
            timeout_sec=timeout_sec,
        )

    def get_tools(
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
        payload, _, _ = self._request("GET", path, timeout_sec=timeout_sec)
        raw = payload if isinstance(payload, dict) else {}
        return {
            "format": chosen,
            "profileSlug": slug,
            "profileId": pid,
            "tools": raw.get("tools", []) if isinstance(raw.get("tools"), list) else [],
            "raw": raw,
        }

    def execute_tool(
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
        payload, _, _ = self._request(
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

    def list_profiles(self, *, profile_id: str | None = None) -> list[dict[str, Any]]:
        """List accessible profiles via GET /api/v1/profiles."""
        path = (
            f"/api/v1/profiles?{urllib_parse.urlencode({'profileId': profile_id})}"
            if profile_id
            else "/api/v1/profiles"
        )
        payload, _, _ = self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("profiles"), list):
            return [p for p in payload["profiles"] if isinstance(p, dict)]
        return []

    def create_profile(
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
        payload, _, _ = self._request("POST", "/api/v1/profiles", body=body)
        if isinstance(payload, dict) and isinstance(payload.get("profile"), dict):
            return payload["profile"]
        return payload if isinstance(payload, dict) else {}

    def list_approvals(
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
        payload, _, _ = self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("approvals"), list):
            return payload["approvals"]
        return []

    def decide_approval(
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
        payload, _, _ = self._request("POST", "/api/v1/approvals/mrtr", body=body)
        return self._normalize_decide_approval_payload(payload)

    def wait_for_approval(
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
        deadline = time.monotonic() + timeout_sec
        while True:
            try:
                approvals = self.list_approvals(profile_id=profile_id)
                for item in approvals:
                    if item.get("id") == approval_id and item.get("status") != "pending":
                        return item
            except SmartMcpRateLimitError as exc:
                remaining = deadline - time.monotonic()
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
                    time.sleep(wait_for)
                continue

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SmartMcpTimeoutError(
                    f"Timed out waiting for MRTR approval {approval_id}.",
                    details={"approvalId": approval_id},
                )
            time.sleep(min(interval_sec, remaining))

    def list_access_requests(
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
        payload, _, _ = self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("requests"), list):
            return payload["requests"]
        return []

    def create_access_request(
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
        payload, _, _ = self._request("POST", "/api/v1/access-requests", body=body)
        if isinstance(payload, dict) and isinstance(payload.get("request"), dict):
            return payload["request"]
        return payload if isinstance(payload, dict) else {}

    def decide_access_request(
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
        payload, _, _ = self._request("PATCH", "/api/v1/access-requests", body=body)
        if isinstance(payload, dict) and isinstance(payload.get("request"), dict):
            return payload["request"]
        return payload if isinstance(payload, dict) else {}

    def list_delegation_runs(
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
        payload, _, _ = self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("runs"), list):
            return payload["runs"]
        return []

    def scan_skill(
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
        payload, _, _ = self._request("POST", "/api/v1/skills/scan", body=body)
        if not isinstance(payload, dict):
            return {}
        if chosen_fmt == "json" and isinstance(payload.get("report"), dict):
            return payload["report"]
        return payload

    def list_triggers(self, profile_id: str | None = None) -> list[dict[str, Any]]:
        """List inbound SaaS triggers via GET /api/v1/triggers."""
        path = (
            f"/api/v1/triggers?{urllib_parse.urlencode({'profileId': profile_id})}"
            if profile_id
            else "/api/v1/triggers"
        )
        payload, _, _ = self._request("GET", path)
        if isinstance(payload, dict) and isinstance(payload.get("triggers"), list):
            return [t for t in payload["triggers"] if isinstance(t, dict)]
        return []

    def create_trigger(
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
        payload, _, _ = self._request("POST", "/api/v1/triggers", body=body)
        return payload if isinstance(payload, dict) else {}

    def delete_trigger(self, trigger_id: str) -> dict[str, Any]:
        """Delete an inbound SaaS trigger via DELETE /api/v1/triggers?id=..."""
        path = f"/api/v1/triggers?{urllib_parse.urlencode({'id': trigger_id})}"
        payload, _, _ = self._request("DELETE", path)
        return payload if isinstance(payload, dict) else {}

    def get_net_roi(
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
        payload, _, _ = self._request("GET", path)
        return payload if isinstance(payload, dict) else {}

    def get_topology(self, *, profile_id: str | None = None) -> dict[str, Any]:
        """Fetch profile/client/server topology configuration via GET /api/v1/topology."""
        path = (
            f"/api/v1/topology?{urllib_parse.urlencode({'profileId': profile_id})}"
            if profile_id
            else "/api/v1/topology"
        )
        payload, _, _ = self._request("GET", path)
        return payload if isinstance(payload, dict) else {}

    def create_connect_link(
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
        payload, _, _ = self._request("POST", "/api/v1/connect-links", body=body)
        return self._normalize_connect_link_payload(payload)

    def list_connect_links(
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
        payload, _, _ = self._request("GET", path)
        return self._normalize_connect_links_list(payload)

    def get_connect_link(self, link_id: str) -> dict[str, Any]:
        """Fetch a single Connect Link via GET /api/v1/connect-links/{link_id}."""
        path = f"/api/v1/connect-links/{urllib_parse.quote(link_id, safe='')}"
        payload, _, _ = self._request("GET", path)
        return self._normalize_connect_link_payload(payload)

    def wait_for_connect_link(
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
        deadline = time.monotonic() + timeout_sec
        while True:
            try:
                link = self.get_connect_link(link_id)
                if link.get("status") in ("completed", "failed", "expired"):
                    return link
            except SmartMcpRateLimitError as exc:
                remaining = deadline - time.monotonic()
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
                    time.sleep(wait_for)
                continue

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SmartMcpTimeoutError(
                    f"Timed out waiting for Connect Link {link_id}.",
                    details={"connectLinkId": link_id},
                )
            time.sleep(min(interval_sec, remaining))

    def start_server_oauth(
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
        payload, _, _ = self._request("POST", path, body=body)
        return payload if isinstance(payload, dict) else {}

    def get_server_oauth_status(self, server_id: str) -> dict[str, Any]:
        """Inspect upstream OAuth grant status via GET /api/v1/servers/{server_id}/oauth/status."""
        path = f"/api/v1/servers/{urllib_parse.quote(server_id, safe='')}/oauth/status"
        payload, _, _ = self._request("GET", path)
        return payload if isinstance(payload, dict) else {}

    def disconnect_server_oauth(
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
        payload, _, _ = self._request("DELETE", path)
        return payload if isinstance(payload, dict) else {}
