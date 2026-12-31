"""Typed security, governance, and protocol exceptions for the SmartMCP Python SDK."""

from __future__ import annotations

from email.utils import parsedate_to_datetime
import json
import time
from typing import Any


class SmartMcpError(Exception):
    """Base error raised for HTTP or JSON-RPC failures from SmartMCP Cloud."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 0,
        code: int | str | None = None,
        retryable: bool = False,
        details: Any = None,
        code_key: str | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.retryable = retryable
        self.details = details
        self.request_id = request_id
        if code_key is not None:
            self.code_key: str | None = code_key
        elif isinstance(details, dict):
            raw_key = details.get("codeKey") or details.get("error")
            self.code_key = str(raw_key) if isinstance(raw_key, str) and raw_key else None
        else:
            self.code_key = None

    def to_tool_error_dict(self) -> dict[str, Any]:
        """Serialize this error into a non-secret structured payload for LLM tool loops."""
        payload: dict[str, Any] = {
            "ok": False,
            "error": str(self),
            "status": self.status,
            "retryable": self.retryable,
        }
        if self.code is not None:
            payload["code"] = self.code
        if self.code_key is not None:
            payload["codeKey"] = self.code_key
        if self.request_id is not None:
            payload["requestId"] = self.request_id
        return payload


class SmartMcpTimeoutError(SmartMcpError, TimeoutError):
    """Raised when polling an approval or connect link exceeds timeout_sec."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 408,
        code: int | str | None = "timeout",
        details: Any = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            status=status,
            code=code,
            retryable=True,
            details=details,
            code_key="TIMEOUT",
            request_id=request_id,
        )


class SmartMcpRateLimitError(SmartMcpError):
    """Raised when SmartMCP returns HTTP 429, JSON-RPC -32048, or -32043 rate limits."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 429,
        code: int | str | None = -32048,
        retry_after_sec: int | None = None,
        limit: int | None = None,
        remaining: int | None = None,
        reset: str | None = None,
        details: Any = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            status=status,
            code=code,
            retryable=True,
            details=details,
            code_key="RATE_LIMIT_EXCEEDED",
            request_id=request_id,
        )
        self.retry_after_sec = retry_after_sec
        self.limit = limit
        self.remaining = remaining
        self.reset = reset

    def to_tool_error_dict(self) -> dict[str, Any]:
        payload = super().to_tool_error_dict()
        if self.retry_after_sec is not None:
            payload["retryAfterSec"] = self.retry_after_sec
        return payload


class SmartMcpApprovalRequiredError(SmartMcpError):
    """Raised when a tool call requires human MRTR approval before execution."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 202,
        code: int | str | None = -32041,
        approval_id: str | None = None,
        approval_url: str | None = None,
        elicitation: dict[str, Any] | None = None,
        request_state: str | None = None,
        args_sha256: str | None = None,
        tool_name: str | None = None,
        tier: str | None = None,
        details: Any = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            status=status,
            code=code,
            retryable=False,
            details=details,
            code_key="APPROVAL_REQUIRED",
            request_id=request_id,
        )
        self.approval_id = approval_id
        self.approval_url = approval_url
        self.elicitation = elicitation
        self.request_state = request_state
        self.args_sha256 = args_sha256
        self.tool_name = tool_name
        self.tier = tier

    @classmethod
    def from_result(cls, result: dict[str, Any]) -> SmartMcpApprovalRequiredError:
        """Construct an error from an MRTR pause `CallToolResult` dictionary."""
        approval_id = result.get("approvalId") or result.get("taskId")
        approval_url = result.get("approvalUrl")
        elicitation = result.get("elicitation")
        if not isinstance(elicitation, dict):
            meta = result.get("_meta")
            if isinstance(meta, dict):
                meta_elic = meta.get("io.modelcontextprotocol/elicitation")
                elicitation = meta_elic if isinstance(meta_elic, dict) else None
            else:
                elicitation = None
        tool_name = result.get("tool")
        msg = (
            f"Approval required before executing `{tool_name}`."
            if isinstance(tool_name, str) and tool_name
            else "Human MRTR approval required before executing this tool."
        )
        return cls(
            msg,
            status=202,
            code=-32041,
            approval_id=str(approval_id) if approval_id is not None else None,
            approval_url=str(approval_url) if approval_url is not None else None,
            elicitation=elicitation,
            request_state=(
                str(result["requestState"])
                if isinstance(result.get("requestState"), str)
                else None
            ),
            args_sha256=(
                str(result["argsSha256"]) if isinstance(result.get("argsSha256"), str) else None
            ),
            tool_name=str(tool_name) if isinstance(tool_name, str) else None,
            tier=str(result["tier"]) if isinstance(result.get("tier"), str) else None,
            details=result,
        )

    def to_tool_error_dict(self) -> dict[str, Any]:
        payload = super().to_tool_error_dict()
        payload["approvalRequired"] = True
        if self.approval_id is not None:
            payload["approvalId"] = self.approval_id
        if self.approval_url is not None:
            payload["approvalUrl"] = self.approval_url
        if self.elicitation is not None:
            payload["elicitation"] = self.elicitation
        if self.request_state is not None:
            payload["requestState"] = self.request_state
        return payload


class SmartMcpAuthRequiredError(SmartMcpError):
    """Raised on HTTP 401, JSON-RPC -32001, or upstream OAuth re-authentication challenges."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 401,
        code: int | str | None = -32001,
        authorization_url: str | None = None,
        connect_url: str | None = None,
        elicitation: dict[str, Any] | None = None,
        server_id: str | None = None,
        www_authenticate: str | None = None,
        dpop_nonce: str | None = None,
        details: Any = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            status=status,
            code=code,
            retryable=False,
            details=details,
            code_key="UPSTREAM_AUTH_REQUIRED",
            request_id=request_id,
        )
        self.authorization_url = authorization_url
        self.connect_url = connect_url
        self.elicitation = elicitation
        self.server_id = server_id
        self.www_authenticate = www_authenticate
        self.dpop_nonce = dpop_nonce

    def to_tool_error_dict(self) -> dict[str, Any]:
        payload = super().to_tool_error_dict()
        if self.authorization_url is not None:
            payload["authorizationUrl"] = self.authorization_url
        if self.connect_url is not None:
            payload["connectUrl"] = self.connect_url
        if self.elicitation is not None:
            payload["elicitation"] = self.elicitation
        if self.server_id is not None:
            payload["serverId"] = self.server_id
        return payload


class SmartMcpPolicyDeniedError(SmartMcpError):
    """Raised when RBAC, CEL policy, SSRF, DLP, or Active Immune blocks a call."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 403,
        code: int | str | None = -32041,
        details: Any = None,
        code_key: str | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            status=status,
            code=code,
            retryable=False,
            details=details,
            code_key=code_key or "POLICY_DENIED_CEL",
            request_id=request_id,
        )


class SmartMcpToolQuarantinedError(SmartMcpError):
    """Raised on JSON-RPC -32040 / HTTP 409 when a tool manifest drifted or was blocked."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 409,
        code: int | str | None = -32040,
        tool_name: str | None = None,
        trust_status: str | None = None,
        details: Any = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(
            message,
            status=status,
            code=code,
            retryable=False,
            details=details,
            code_key="TOOL_QUARANTINED",
            request_id=request_id,
        )
        self.tool_name = tool_name
        self.trust_status = trust_status


def header_get(headers: Any, name: str) -> str | None:
    """Case-insensitively fetch a header value from stdlib HTTP headers or a mapping."""
    if headers is None:
        return None
    val = headers.get(name)
    if val is not None:
        return str(val)
    target = name.lower()
    if hasattr(headers, "items"):
        for k, v in headers.items():
            if str(k).lower() == target and v is not None:
                return str(v)
    return None


def parse_retry_after(raw: str | None) -> int | None:
    """Parse an HTTP Retry-After header (integer seconds or HTTP-date)."""
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.isdigit():
        return max(0, int(cleaned))
    try:
        dt = parsedate_to_datetime(cleaned)
        return max(0, int(dt.timestamp() - time.time()))
    except (TypeError, ValueError):
        return None


def parse_optional_int(raw: str | None) -> int | None:
    """Parse an integer HTTP header value cleanly."""
    if not raw:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def parse_wire_payload(raw_bytes: bytes, content_type: str) -> Any:
    """Decode an application/json or text/event-stream HTTP body from SmartMCP."""
    if not raw_bytes:
        return None
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if "text/event-stream" in content_type.lower():
        data_lines = [
            line[5:].strip()
            for line in text.splitlines()
            if line.startswith("data:")
        ]
        for candidate in reversed(data_lines):
            if not candidate or candidate == "[DONE]":
                continue
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                continue
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"message": text}


def _first_str(mapping: Any, *keys: str) -> str | None:
    if not isinstance(mapping, dict):
        return None
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def build_smartmcp_error(
    status: int,
    headers: Any,
    payload: Any,
    fallback_message: str,
) -> SmartMcpError:
    """Map an HTTP or JSON-RPC failure response to the strongest typed SmartMcpError."""
    payload_dict = payload if isinstance(payload, dict) else None
    rpc_err = (
        payload_dict.get("error")
        if payload_dict and isinstance(payload_dict.get("error"), dict)
        else None
    )
    message = (
        (rpc_err.get("message") if rpc_err else None)
        or (payload_dict.get("message") if payload_dict else None)
        or (payload_dict.get("detail") if payload_dict else None)
        or (payload_dict.get("error_description") if payload_dict else None)
        or (
            payload_dict.get("error")
            if payload_dict and isinstance(payload_dict.get("error"), str)
            else None
        )
        or f"{fallback_message} (HTTP {status})"
    )
    code = (
        rpc_err.get("code")
        if rpc_err and "code" in rpc_err
        else (payload_dict.get("code") if payload_dict else None)
    )
    details = (
        rpc_err.get("data")
        if rpc_err and "data" in rpc_err
        else (payload_dict.get("data") if payload_dict and "data" in payload_dict else payload)
    )
    details_dict = details if isinstance(details, dict) else None
    code_key = _first_str(details_dict, "codeKey", "error") or _first_str(
        payload_dict, "codeKey", "error"
    )
    request_id = header_get(headers, "X-Request-Id") or header_get(
        headers, "X-SmartMCP-Request-Id"
    )

    if (
        status == 429
        or code in (-32048, -32043)
        or code_key
        in (
            "RATE_LIMIT_EXCEEDED",
            "SANDBOX_QUOTA_EXCEEDED",
            "PLAN_QUOTA_EXCEEDED",
            "UPSTREAM_RATE_LIMITED",
        )
    ):
        retry_after = parse_retry_after(header_get(headers, "Retry-After"))
        if retry_after is None and details_dict is not None:
            raw_sec = details_dict.get("retryAfterSec")
            if isinstance(raw_sec, int):
                retry_after = raw_sec
        return SmartMcpRateLimitError(
            str(message),
            status=status or 429,
            code=code if code is not None else -32048,
            retry_after_sec=retry_after,
            limit=parse_optional_int(header_get(headers, "X-RateLimit-Limit")),
            remaining=parse_optional_int(header_get(headers, "X-RateLimit-Remaining")),
            reset=header_get(headers, "X-RateLimit-Reset"),
            details=details,
            request_id=request_id,
        )

    if (
        code == -32040
        or code_key in ("TOOL_QUARANTINED", "TOOL_BLOCKED")
        or (
            status == 409
            and details_dict is not None
            and details_dict.get("trustStatus") in ("quarantined", "blocked")
        )
    ):
        return SmartMcpToolQuarantinedError(
            str(message),
            status=status or 409,
            code=code if code is not None else -32040,
            tool_name=_first_str(details_dict, "tool", "toolName"),
            trust_status=_first_str(details_dict, "trustStatus"),
            details=details,
            request_id=request_id,
        )

    if (
        code_key == "APPROVAL_REQUIRED"
        or (
            details_dict is not None
            and (
                details_dict.get("approvalRequired") is True
                or (
                    details_dict.get("approvalId") is not None
                    and details_dict.get("status") == "pending"
                )
            )
        )
        or (payload_dict is not None and payload_dict.get("approvalRequired") is True)
    ):
        raw_elic = (
            details_dict.get("elicitation")
            if details_dict and isinstance(details_dict.get("elicitation"), dict)
            else (
                payload_dict.get("elicitation")
                if payload_dict and isinstance(payload_dict.get("elicitation"), dict)
                else None
            )
        )
        return SmartMcpApprovalRequiredError(
            str(message),
            status=status or 202,
            code=code if code is not None else -32041,
            approval_id=_first_str(details_dict, "approvalId", "taskId")
            or _first_str(payload_dict, "approvalId", "taskId"),
            approval_url=_first_str(details_dict, "approvalUrl")
            or _first_str(payload_dict, "approvalUrl"),
            elicitation=raw_elic,
            request_state=_first_str(details_dict, "requestState")
            or _first_str(payload_dict, "requestState"),
            args_sha256=_first_str(details_dict, "argsSha256")
            or _first_str(payload_dict, "argsSha256"),
            tool_name=_first_str(details_dict, "tool", "toolName")
            or _first_str(payload_dict, "tool", "toolName"),
            tier=_first_str(details_dict, "tier") or _first_str(payload_dict, "tier"),
            details=details,
            request_id=request_id,
        )

    if (
        status == 401
        or code == -32001
        or code_key
        in (
            "UPSTREAM_AUTH_REQUIRED",
            "AUTH_REQUIRED",
            "RECONNECT_REQUIRED",
            "USER_GRANT_FORBIDDEN",
            "invalid_token",
            "token_revoked",
            "unauthorized",
        )
    ):
        raw_elic = (
            details_dict.get("elicitation")
            if details_dict and isinstance(details_dict.get("elicitation"), dict)
            else (
                payload_dict.get("elicitation")
                if payload_dict and isinstance(payload_dict.get("elicitation"), dict)
                else None
            )
        )
        return SmartMcpAuthRequiredError(
            str(message),
            status=status or 401,
            code=code if code is not None else -32001,
            authorization_url=_first_str(details_dict, "authorizationUrl")
            or _first_str(payload_dict, "authorizationUrl"),
            connect_url=_first_str(details_dict, "connectUrl")
            or _first_str(payload_dict, "connectUrl"),
            elicitation=raw_elic,
            server_id=_first_str(details_dict, "serverId")
            or _first_str(payload_dict, "serverId"),
            www_authenticate=header_get(headers, "WWW-Authenticate")
            or _first_str(details_dict, "wwwAuthenticate"),
            dpop_nonce=header_get(headers, "DPoP-Nonce"),
            details=details,
            request_id=request_id,
        )

    if (
        status == 403
        or code in (-32041, -32042, -32045, -32046, -32047)
        or code_key
        in (
            "POLICY_DENIED_CEL",
            "INSUFFICIENT_SCOPE",
            "EGRESS_BLOCKED_SSRF",
            "PROMPT_INJECTION_BLOCKED",
            "MEMORY_CLEARANCE_DENIED",
            "MEMORY_DISABLED",
            "ERR_SCOPE_FORBIDDEN",
            "ERR_UNTRUSTED_ORIGIN",
            "insufficient_scope",
            "forbidden",
        )
    ):
        resolved_code_key = code_key
        if resolved_code_key is None:
            resolved_code_key = {
                -32042: "EGRESS_BLOCKED_SSRF",
                -32045: "MEMORY_CLEARANCE_DENIED",
                -32046: "MEMORY_DISABLED",
                -32047: "PROMPT_INJECTION_BLOCKED",
            }.get(code, "POLICY_DENIED_CEL")
        return SmartMcpPolicyDeniedError(
            str(message),
            status=status or 403,
            code=code if code is not None else -32041,
            details=details,
            code_key=resolved_code_key,
            request_id=request_id,
        )

    return SmartMcpError(
        str(message),
        status=status,
        code=code,
        retryable=status >= 500 or status == 408,
        details=details,
        code_key=code_key,
        request_id=request_id,
    )
