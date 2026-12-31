"""Typed configuration, wire models, and pure shared helpers for SmartMCP SDK."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import inspect
import json
import keyword
import re
from typing import Any, Literal, TypedDict
from urllib import parse as urllib_parse

from .errors import SmartMcpError

PROTOCOL_VERSION = "2026-07-28"
DEFAULT_BASE_URL = "https://smartmcp.app"

Surface = Literal["local", "cloud", "shared_channel", "api"]
ValidationMode = Literal["jsonrpc", "tool_result"]
ToolFormat = Literal["mcp", "openai", "anthropic", "gemini"]
ApprovalDecision = Literal["approved", "denied"]
AccessRequestDecision = Literal["approved", "denied"]
AuthScope = Literal["user_delegated", "shared_credential"]
TokenProvider = Callable[[], str | Awaitable[str]]
DpopProofProvider = Callable[..., str | Awaitable[str]]

SUPPORTED_SURFACES: tuple[str, ...] = ("local", "cloud", "shared_channel", "api")
SUPPORTED_VALIDATION_MODES: tuple[str, ...] = ("jsonrpc", "tool_result")
SUPPORTED_TOOL_FORMATS: tuple[str, ...] = ("mcp", "openai", "anthropic", "gemini")

_CONTROL_CHAR_RE = re.compile(r"[\r\n\x00]")


def normalize_base_url(raw_url: str) -> str:
    """Validate and canonicalize a SmartMCP gateway base URL without embedded credentials."""
    parsed = urllib_parse.urlsplit(raw_url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(
            "SmartMCP base_url must use https:// (or http:// for local development)."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("SmartMCP base_url must not contain embedded credentials.")
    if _CONTROL_CHAR_RE.search(raw_url):
        raise ValueError("SmartMCP base_url must not contain control characters.")
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def validate_no_control_chars(value: str, field_name: str) -> str:
    """Reject CR, LF, or NUL bytes in header-bound strings."""
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"{field_name} must not contain control characters.")
    return value


def sanitize_token(raw: str | None, field_name: str = "token") -> str | None:
    """Trim an optional credential string and validate it contains no control chars."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    return validate_no_control_chars(cleaned, field_name)


def normalize_string_list(values: Sequence[str] | None) -> tuple[str, ...] | None:
    """Normalize an optional list/tuple of strings into a deduplicated tuple."""
    if values is None:
        return None
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        cleaned = validate_no_control_chars(str(item).strip(), "narrowing_filter")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return tuple(out) if out else None


@dataclass(slots=True)
class SmartMcpConfig:
    """Configuration for connecting to SmartMCP Managed Cloud."""

    base_url: str = DEFAULT_BASE_URL
    api_key: str | None = None
    access_token: str | None = None
    token_provider: TokenProvider | None = None
    dpop_proof_provider: DpopProofProvider | None = None
    profile_slug: str | None = None
    profile_id: str | None = None
    surface: Surface | None = None
    acting_user: str | None = None
    validation_mode: ValidationMode | None = None
    default_servers: tuple[str, ...] | Sequence[str] | None = None
    default_tools: tuple[str, ...] | Sequence[str] | None = None
    hide_sensitive: bool = False
    protocol_version: str = PROTOCOL_VERSION
    timeout_sec: float = 60.0
    max_retries: int = 0
    client_name: str = "smartmcp-sdk-py"
    client_version: str = "1.0.0"
    default_headers: dict[str, str] = field(default_factory=dict)
    raise_on_approval_required: bool = False

    def __post_init__(self) -> None:
        self.base_url = normalize_base_url(self.base_url)
        self.api_key = sanitize_token(self.api_key, "api_key")
        self.access_token = sanitize_token(self.access_token, "access_token")
        if self.token_provider is not None and not callable(self.token_provider):
            raise TypeError("token_provider must be callable.")
        if self.dpop_proof_provider is not None and not callable(self.dpop_proof_provider):
            raise TypeError("dpop_proof_provider must be callable.")
        self.profile_slug = sanitize_token(self.profile_slug, "profile_slug")
        self.profile_id = sanitize_token(self.profile_id, "profile_id")
        if self.surface is not None:
            surface_clean = validate_no_control_chars(self.surface.strip(), "surface")
            if surface_clean not in SUPPORTED_SURFACES:
                raise ValueError(
                    f"Unsupported surface {surface_clean!r}; expected one of {SUPPORTED_SURFACES}."
                )
            self.surface = surface_clean  # type: ignore[assignment]
        self.acting_user = sanitize_token(self.acting_user, "acting_user")
        if self.validation_mode is not None:
            mode_clean = validate_no_control_chars(
                self.validation_mode.strip(), "validation_mode"
            )
            if mode_clean not in SUPPORTED_VALIDATION_MODES:
                raise ValueError(
                    f"Unsupported validation_mode {mode_clean!r}; expected one of {SUPPORTED_VALIDATION_MODES}."
                )
            self.validation_mode = mode_clean  # type: ignore[assignment]
        self.default_servers = normalize_string_list(self.default_servers)
        self.default_tools = normalize_string_list(self.default_tools)
        self.hide_sensitive = bool(self.hide_sensitive)
        proto = validate_no_control_chars(self.protocol_version.strip(), "protocol_version")
        self.protocol_version = proto or PROTOCOL_VERSION
        if self.timeout_sec <= 0:
            raise ValueError("timeout_sec must be greater than 0.")
        if self.max_retries < 0:
            raise ValueError("max_retries must be >= 0.")
        self.client_name = validate_no_control_chars(self.client_name.strip(), "client_name")
        self.client_version = validate_no_control_chars(
            self.client_version.strip(), "client_version"
        )
        sanitized_headers: dict[str, str] = {}
        for k, v in self.default_headers.items():
            key = validate_no_control_chars(str(k).strip(), "header_name")
            val = validate_no_control_chars(str(v), f"header[{key}]")
            if key:
                sanitized_headers[key] = val
        self.default_headers = sanitized_headers

    def __repr__(self) -> str:
        api_key_repr = "'***'" if self.api_key else "None"
        access_token_repr = "'***'" if self.access_token else "None"
        provider_repr = "<callable>" if self.token_provider is not None else "None"
        dpop_repr = "<callable>" if self.dpop_proof_provider is not None else "None"
        return (
            f"SmartMcpConfig(base_url={self.base_url!r}, "
            f"api_key={api_key_repr}, "
            f"access_token={access_token_repr}, "
            f"token_provider={provider_repr}, "
            f"dpop_proof_provider={dpop_repr}, "
            f"profile_slug={self.profile_slug!r}, "
            f"profile_id={self.profile_id!r}, "
            f"surface={self.surface!r}, "
            f"validation_mode={self.validation_mode!r}, "
            f"protocol_version={self.protocol_version!r}, "
            f"timeout_sec={self.timeout_sec!r}, "
            f"max_retries={self.max_retries!r})"
        )


@dataclass(frozen=True, slots=True)
class PkcePair:
    """RFC 7636 S256 PKCE verifier and challenge pair."""

    code_verifier: str
    code_challenge: str
    code_challenge_method: Literal["S256"] = "S256"

    def __repr__(self) -> str:
        return (
            "PkcePair(code_verifier='***', "
            f"code_challenge={self.code_challenge!r}, "
            f"code_challenge_method={self.code_challenge_method!r})"
        )


@dataclass(slots=True)
class OAuthMetadata:
    """Discovered OAuth 2.1 Authorization Server + RFC 9728 Protected Resource metadata."""

    resource: str
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str | None = None
    revocation_endpoint: str | None = None
    scopes_supported: list[str] = field(default_factory=list)
    code_challenge_methods_supported: list[str] = field(default_factory=list)
    token_endpoint_auth_methods_supported: list[str] = field(default_factory=list)
    dpop_signing_alg_values_supported: list[str] = field(default_factory=list)
    client_id_metadata_document_supported: bool = False
    authorization_response_iss_parameter_supported: bool = False
    raw_protected_resource: dict[str, Any] = field(default_factory=dict)
    raw_authorization_server: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    """Prepared OAuth 2.1 + PKCE S256 authorization URL and CSRF/PKCE state."""

    authorization_url: str
    state: str
    code_verifier: str
    code_challenge: str
    redirect_uri: str
    client_id: str
    resource: str | None = None
    expected_issuer: str | None = None

    def __repr__(self) -> str:
        return (
            f"AuthorizationRequest(authorization_url={self.authorization_url!r}, "
            "state='***', code_verifier='***', "
            f"code_challenge={self.code_challenge!r}, "
            f"redirect_uri={self.redirect_uri!r}, "
            f"client_id={self.client_id!r}, "
            f"resource={self.resource!r})"
        )


class McpToolAnnotations(TypedDict, total=False):
    title: str
    readOnlyHint: bool
    destructiveHint: bool
    idempotentHint: bool
    openWorldHint: bool


class McpToolDescriptor(TypedDict, total=False):
    name: str
    description: str
    inputSchema: dict[str, Any]
    annotations: McpToolAnnotations


class McpInitializeResult(TypedDict, total=False):
    protocolVersion: str
    capabilities: dict[str, Any]
    serverInfo: dict[str, Any]
    instructions: str
    sessionId: str | None


class McpListToolsResult(TypedDict, total=False):
    tools: list[McpToolDescriptor]
    nextCursor: str


class McpCallToolResult(TypedDict, total=False):
    content: list[dict[str, Any]]
    structuredContent: Any
    isError: bool
    resultType: str
    approvalRequired: bool
    approvalId: str
    approvalUrl: str
    requestState: str


class McpServerDiscoverResult(TypedDict, total=False):
    protocolVersion: str
    supportedVersions: list[str]
    serverInfo: dict[str, Any]
    capabilities: dict[str, Any]
    instructions: str
    _meta: dict[str, Any]


class McpTaskResult(TypedDict, total=False):
    taskId: str
    status: str
    resultType: str
    statusMessage: str
    cancelRequested: bool
    taskKind: str
    toolName: str
    tier: str
    approvalStatus: str
    approvalTier: str
    sideEffectClass: str
    allowAlwaysPermitted: bool
    pollIntervalMs: int
    createdAt: str
    lastUpdatedAt: str
    ttlMs: int
    reason: str
    resolvedBy: str
    delegationRunId: str
    tainted: bool
    taintSourceTool: str
    responsibleSub: str
    inputRequests: dict[str, Any]
    elicitation: dict[str, Any]
    result: Any
    errorCode: int
    error: dict[str, Any]
    protocolVersion: str


class McpResourceDescriptor(TypedDict, total=False):
    uri: str
    name: str
    description: str
    mimeType: str


class McpListResourcesResult(TypedDict, total=False):
    resources: list[McpResourceDescriptor]
    nextCursor: str


class McpResourceContent(TypedDict, total=False):
    uri: str
    mimeType: str
    text: str
    blob: str
    sha256: str
    ttlMs: int
    cacheScope: str


class McpReadResourceResult(TypedDict, total=False):
    contents: list[McpResourceContent]
    _meta: dict[str, Any]


class McpSkillSummary(TypedDict, total=False):
    uri: str
    slug: str
    name: str
    description: str
    category: str
    version: str
    rootUri: str
    entryUri: str
    manifestSha256: str
    ttlMs: int
    cacheScope: str
    source: str
    trustStatus: str
    estimatedTokens: int
    frontmatter: dict[str, Any]
    resources: list[dict[str, Any]]


class McpListSkillsResult(TypedDict, total=False):
    skills: list[McpSkillSummary]
    nextCursor: str
    ttlMs: int
    cacheScope: str


class McpGetSkillResult(TypedDict, total=False):
    skill: dict[str, Any]
    content: str
    ttlMs: int
    cacheScope: str


class RestToolsResponse(TypedDict, total=False):
    format: str
    profileSlug: str | None
    profileId: str | None
    tools: list[dict[str, Any]]
    raw: dict[str, Any]


class ExecuteToolResponse(TypedDict, total=False):
    ok: bool
    tool: str
    result: McpCallToolResult
    code: int | str
    message: str
    data: Any


class MrtrApproval(TypedDict, total=False):
    id: str
    profileId: str
    toolName: str
    argsPreview: Any
    argsSha256: str
    status: str
    riskTier: str
    requestedBySub: str | None
    decidedByUserId: str | None
    decidedAt: str | None
    decisionReason: str | None
    taintContext: Any
    juryReport: Any
    expiresAt: str
    createdAt: str


class AccessRequest(TypedDict, total=False):
    id: str
    profileId: str | None
    requesterUserId: str
    requesterEmail: str | None
    serverId: str | None
    catalogSlug: str | None
    requestedScope: str | None
    justification: str
    status: str
    decidedByUserId: str | None
    decidedAt: str | None
    decisionNote: str | None
    createdAt: str


class DelegationRun(TypedDict, total=False):
    id: str
    profileId: str
    mode: str
    status: str
    rootSub: str
    actChain: list[str]
    hopDepth: int
    briefTopicKey: str | None
    members: list[dict[str, Any]]
    consensusSummary: dict[str, Any] | None
    createdAt: str
    updatedAt: str
    expiresAt: str


class ConnectLink(TypedDict, total=False):
    id: str
    profileId: str
    serverId: str
    authScope: str
    status: str
    connectUrl: str
    url: str
    externalUserId: str | None
    scopes: list[str]
    expiresAt: str
    completedAt: str | None
    error: str | None
    createdAt: str


def strip_json_schema_dialect(schema: Any) -> Any:
    """Recursively strip `$schema` keys from a JSON Schema structure (required by Gemini)."""
    if isinstance(schema, list):
        return [strip_json_schema_dialect(item) for item in schema]
    if isinstance(schema, dict):
        return {
            key: strip_json_schema_dialect(val)
            for key, val in schema.items()
            if key != "$schema"
        }
    return schema


def format_mcp_tool_descriptor(
    tool: Mapping[str, Any],
    fmt: str,
    defer_tools: bool = False,
) -> dict[str, Any]:
    """Project an MCP tool descriptor into `mcp`, `openai`, `anthropic`, or `gemini` shape."""
    name = str(tool.get("name") or "")
    description = str(tool.get("description") or "")
    raw_schema = tool.get("inputSchema")
    input_schema: dict[str, Any] = (
        dict(raw_schema)
        if isinstance(raw_schema, Mapping)
        else {"type": "object", "properties": {}}
    )
    annotations = dict(tool["annotations"]) if isinstance(tool.get("annotations"), Mapping) else {}

    if fmt == "openai":
        obj: dict[str, Any] = {
            "type": "function",
            "function": {
                "name": name,
                "description": description,
                "parameters": input_schema,
                "strict": False,
            },
        }
        if defer_tools:
            obj["defer_loading"] = True
        return obj
    if fmt == "anthropic":
        obj = {
            "name": name,
            "description": description,
            "input_schema": input_schema,
        }
        if defer_tools:
            obj["defer_loading"] = True
        return obj
    if fmt == "gemini":
        return {
            "name": name,
            "description": description,
            "parameters": strip_json_schema_dialect(input_schema),
        }
    return {
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": annotations,
        "deferLoading": defer_tools,
    }


def extract_tool_result_text(result: Any) -> str:
    """Convert an MCP `CallToolResult` or REST tool execution result into clean text/JSON."""
    if isinstance(result, str):
        return result
    if not isinstance(result, Mapping):
        return json.dumps(result)

    # REST execute_tool wraps result inside {"ok": ..., "tool": ..., "result": {...}}
    inner = result.get("result")
    target: Mapping[str, Any] = inner if isinstance(inner, Mapping) and "content" in inner else result

    content = target.get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, Mapping):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
                else:
                    parts.append(json.dumps(dict(item)))
            elif isinstance(item, str):
                parts.append(item)
        if parts:
            return "\n".join(parts)

    structured = target.get("structuredContent")
    if structured is not None:
        return json.dumps(structured)
    return json.dumps(dict(result))


def extract_tool_result_dict(result: Any) -> dict[str, Any]:
    """Convert an MCP `CallToolResult` or error payload into a JSON object for Gemini responses."""
    if isinstance(result, Mapping):
        inner = result.get("result")
        target: Mapping[str, Any] = (
            inner if isinstance(inner, Mapping) and ("content" in inner or "structuredContent" in inner) else result
        )
        structured = target.get("structuredContent")
        if isinstance(structured, Mapping):
            return dict(structured)
        text = extract_tool_result_text(result)
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
            return {"result": parsed}
        except json.JSONDecodeError:
            return {"output": text, "isError": bool(target.get("isError", False))}
    return {"output": extract_tool_result_text(result)}


def parse_tool_arguments(raw_args: Any) -> dict[str, Any]:
    """Parse JSON-encoded string or mapping tool arguments into a dictionary."""
    if raw_args is None:
        return {}
    if isinstance(raw_args, Mapping):
        return dict(raw_args)
    if isinstance(raw_args, str):
        cleaned = raw_args.strip()
        if not cleaned:
            return {}
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError("Tool arguments JSON must decode to an object.")
        return parsed
    raise ValueError(f"Unsupported tool arguments type: {type(raw_args).__name__}")


def extract_error_dict(exc: SmartMcpError) -> dict[str, Any]:
    """Return a non-secret structured dictionary representing a SmartMCP exception."""
    return exc.to_tool_error_dict()


def sanitize_identifier(name: str, fallback: str = "smartmcp_tool") -> str:
    """Convert a SmartMCP tool name into a valid Python identifier for function signatures."""
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name.strip())
    if not cleaned:
        return fallback
    if cleaned[0].isdigit():
        cleaned = f"t_{cleaned}"
    return cleaned


def json_schema_to_python_type(schema: Any) -> Any:
    """Map a JSON Schema 2020-12 field schema to a basic Python type annotation."""
    if not isinstance(schema, Mapping):
        return Any
    raw_type = schema.get("type")
    if isinstance(raw_type, list):
        non_null = [t for t in raw_type if t != "null"]
        if len(non_null) == 1:
            base = _primitive_schema_type(non_null[0])
            return base | None
        return Any
    if isinstance(raw_type, str):
        return _primitive_schema_type(raw_type)
    return Any


def _primitive_schema_type(type_name: str) -> Any:
    mapping: dict[str, Any] = {
        "string": str,
        "integer": int,
        "number": float,
        "boolean": bool,
        "array": list[Any],
        "object": dict[str, Any],
    }
    return mapping.get(type_name, Any)


def flatten_tools_input_list(items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Copy mapping descriptors into plain mutable dicts."""
    return [dict(item) for item in items]


def get_attr_or_key(obj: Any, key: str, default: Any = None) -> Any:
    """Read a field uniformly from either a mapping or an SDK model object."""
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def fetch_formatted_tools(
    client: Any,
    fmt: str,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    defer_tools: bool = False,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Fetch formatted tool definitions using REST `/tools` when profile-bound, else `tools/list`."""
    has_profile = bool(
        (profile_slug and profile_slug.strip())
        or (profile_id and profile_id.strip())
        or getattr(client.config, "profile_slug", None)
        or getattr(client.config, "profile_id", None)
    )
    if has_profile:
        resp = client.get_tools(
            fmt,
            profile_slug=profile_slug,
            profile_id=profile_id,
            defer_tools=defer_tools,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
        raw_list = resp.get("tools", []) if isinstance(resp, Mapping) else []
        return [dict(t) for t in raw_list if isinstance(t, Mapping)]

    listed = client.list_tools(
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
        profile_slug=profile_slug,
        profile_id=profile_id,
    )
    raw_tools = listed.get("tools", []) if isinstance(listed, Mapping) else []
    return [
        format_mcp_tool_descriptor(t, fmt, defer_tools=defer_tools)
        for t in raw_tools
        if isinstance(t, Mapping)
    ]


async def async_fetch_formatted_tools(
    client: Any,
    fmt: str,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    defer_tools: bool = False,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Async counterpart to `fetch_formatted_tools` for `AsyncSmartMcpClient`."""
    has_profile = bool(
        (profile_slug and profile_slug.strip())
        or (profile_id and profile_id.strip())
        or getattr(client.config, "profile_slug", None)
        or getattr(client.config, "profile_id", None)
    )
    if has_profile:
        resp = await client.get_tools(
            fmt,
            profile_slug=profile_slug,
            profile_id=profile_id,
            defer_tools=defer_tools,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
        raw_list = resp.get("tools", []) if isinstance(resp, Mapping) else []
        return [dict(t) for t in raw_list if isinstance(t, Mapping)]

    listed = await client.list_tools(
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
        profile_slug=profile_slug,
        profile_id=profile_id,
    )
    raw_tools = listed.get("tools", []) if isinstance(listed, Mapping) else []
    return [
        format_mcp_tool_descriptor(t, fmt, defer_tools=defer_tools)
        for t in raw_tools
        if isinstance(t, Mapping)
    ]


def _result_is_error(result: Any) -> bool:
    if not isinstance(result, Mapping):
        return False
    if result.get("ok") is False:
        return True
    if result.get("isError") is True:
        return True
    inner = result.get("result")
    if isinstance(inner, Mapping) and inner.get("isError") is True:
        return True
    return False


def invoke_tool_safely(
    client: Any,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> tuple[Any, bool]:
    """Execute a SmartMCP tool for an adapter loop, returning `(payload, is_error)`."""
    try:
        if use_rest:
            res = client.execute_tool(
                tool_name,
                arguments,
                profile_slug=profile_slug,
                profile_id=profile_id,
                max_response_tokens=max_response_tokens,
            )
        else:
            res = client.call_tool(
                tool_name,
                arguments,
                profile_slug=profile_slug,
                profile_id=profile_id,
                max_response_tokens=max_response_tokens,
            )
        return res, _result_is_error(res)
    except SmartMcpError as exc:
        return extract_error_dict(exc), True


async def async_invoke_tool_safely(
    client: Any,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> tuple[Any, bool]:
    """Async counterpart to `invoke_tool_safely`."""
    try:
        if use_rest:
            res = await client.execute_tool(
                tool_name,
                arguments,
                profile_slug=profile_slug,
                profile_id=profile_id,
                max_response_tokens=max_response_tokens,
            )
        else:
            res = await client.call_tool(
                tool_name,
                arguments,
                profile_slug=profile_slug,
                profile_id=profile_id,
                max_response_tokens=max_response_tokens,
            )
        return res, _result_is_error(res)
    except SmartMcpError as exc:
        return extract_error_dict(exc), True


def _safe_param_name(raw_name: str, used: set[str]) -> str:
    candidate = sanitize_identifier(raw_name, fallback="arg")
    if keyword.iskeyword(candidate):
        candidate = f"{candidate}_"
    base = candidate
    idx = 2
    while candidate in used:
        candidate = f"{base}_{idx}"
        idx += 1
    used.add(candidate)
    return candidate


def _extract_schema_fields(
    input_schema: Mapping[str, Any],
) -> list[tuple[str, str, Any, bool, str]]:
    """Return `(py_name, json_name, py_type, is_required, description)` tuples."""
    props_raw = input_schema.get("properties")
    props = props_raw if isinstance(props_raw, Mapping) else {}
    req_raw = input_schema.get("required")
    required_set = {str(r) for r in req_raw} if isinstance(req_raw, list) else set()

    fields: list[tuple[str, str, Any, bool, str]] = []
    used: set[str] = set()
    # Required parameters must precede optional parameters in Python inspect.Signature.
    ordered_keys = [k for k in props if str(k) in required_set] + [
        k for k in props if str(k) not in required_set
    ]
    for raw_key in ordered_keys:
        json_name = str(raw_key)
        prop_schema = props[raw_key]
        py_name = _safe_param_name(json_name, used)
        py_type = json_schema_to_python_type(prop_schema)
        is_req = json_name in required_set
        prop_desc = (
            str(prop_schema.get("description") or "")
            if isinstance(prop_schema, Mapping)
            else ""
        )
        fields.append((py_name, json_name, py_type, is_req, prop_desc))
    return fields


def build_tool_callable(
    client: Any,
    tool_desc: Mapping[str, Any],
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
    is_async: bool = False,
) -> Callable[..., Any]:
    """Generate a cleanly named, docstring-annotated, signature-typed Python callable for an MCP tool."""
    raw_name = str(tool_desc.get("name") or "smartmcp_tool")
    description = str(tool_desc.get("description") or f"Invoke SmartMCP tool {raw_name}.")
    raw_schema = tool_desc.get("inputSchema")
    input_schema: dict[str, Any] = (
        dict(raw_schema)
        if isinstance(raw_schema, Mapping)
        else {"type": "object", "properties": {}}
    )
    fields = _extract_schema_fields(input_schema)
    py_to_json = {py_name: json_name for py_name, json_name, _, _, _ in fields}

    parameters: list[inspect.Parameter] = []
    annotations: dict[str, Any] = {"return": str}
    arg_docs: list[str] = []
    for py_name, json_name, py_type, is_req, prop_desc in fields:
        ann = py_type if is_req else (py_type | None)
        annotations[py_name] = ann
        default = inspect.Parameter.empty if is_req else None
        parameters.append(
            inspect.Parameter(
                py_name,
                kind=inspect.Parameter.POSITIONAL_OR_KEYWORD,
                default=default,
                annotation=ann,
            )
        )
        if prop_desc:
            arg_docs.append(f"    {py_name}: {prop_desc}")
        else:
            arg_docs.append(f"    {py_name}: Parameter `{json_name}`.")

    param_names = [py_name for py_name, _, _, _, _ in fields]

    def _map_call_args(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> dict[str, Any]:
        combined: dict[str, Any] = {}
        if len(args) > len(param_names):
            raise TypeError(
                f"{raw_name}() takes at most {len(param_names)} positional arguments "
                f"but {len(args)} were given"
            )
        for idx, val in enumerate(args):
            combined[param_names[idx]] = val
        for key, val in kwargs.items():
            if key in combined:
                raise TypeError(f"{raw_name}() got multiple values for argument {key!r}")
            combined[key] = val

        payload: dict[str, Any] = {}
        for key, val in combined.items():
            if val is None and key in py_to_json:
                is_req_field = any(
                    py_n == key and req_flag for py_n, _, _, req_flag, _ in fields
                )
                if not is_req_field:
                    continue
            target_key = py_to_json.get(key, key)
            payload[target_key] = val
        return payload

    if is_async:
        async def _fn(*args: Any, **kwargs: Any) -> str:
            mapped_args = _map_call_args(args, kwargs)
            res, is_err = await async_invoke_tool_safely(
                client,
                raw_name,
                mapped_args,
                profile_slug=profile_slug,
                profile_id=profile_id,
                max_response_tokens=max_response_tokens,
                use_rest=use_rest,
            )
            return json.dumps(res) if is_err and isinstance(res, Mapping) else extract_tool_result_text(res)
    else:
        def _fn(*args: Any, **kwargs: Any) -> str:
            mapped_args = _map_call_args(args, kwargs)
            res, is_err = invoke_tool_safely(
                client,
                raw_name,
                mapped_args,
                profile_slug=profile_slug,
                profile_id=profile_id,
                max_response_tokens=max_response_tokens,
                use_rest=use_rest,
            )
            return json.dumps(res) if is_err and isinstance(res, Mapping) else extract_tool_result_text(res)

    doc_sections = [description]
    if arg_docs:
        doc_sections.append("Args:\n" + "\n".join(arg_docs))
    _fn.__name__ = sanitize_identifier(raw_name)
    _fn.__qualname__ = _fn.__name__
    _fn.__doc__ = "\n\n".join(doc_sections)
    _fn.__annotations__ = annotations
    _fn.__signature__ = inspect.Signature(parameters=parameters, return_annotation=str)  # type: ignore[attr-defined]
    _fn.smartmcp_tool_name = raw_name  # type: ignore[attr-defined]
    _fn.input_schema = input_schema  # type: ignore[attr-defined]
    return _fn


def build_pydantic_args_model(
    tool_name: str,
    input_schema: Mapping[str, Any],
) -> Any | None:
    """Build a Pydantic v2 BaseModel dynamically when pydantic is installed, else None."""
    try:
        from pydantic import Field, create_model  # type: ignore[import-not-found]
    except ImportError:
        return None

    fields = _extract_schema_fields(input_schema)
    model_fields: dict[str, Any] = {}
    for _py_name, json_name, py_type, is_req, prop_desc in fields:
        # Pydantic field names match json_name when safe, else alias cleanly.
        safe_field = json_name if json_name.isidentifier() and not keyword.iskeyword(json_name) else _py_name
        alias_kw = {"alias": json_name} if safe_field != json_name else {}
        if is_req:
            model_fields[safe_field] = (
                py_type,
                Field(description=prop_desc or None, **alias_kw),
            )
        else:
            model_fields[safe_field] = (
                py_type | None,
                Field(default=None, description=prop_desc or None, **alias_kw),
            )

    model_name = f"{sanitize_identifier(tool_name)}Args"
    return create_model(model_name, **model_fields)

