"""Zero-dependency OAuth 2.1 + PKCE (S256), RFC 9728 PRM, and RFC 9207 helpers for SmartMCP."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import inspect
import json
import secrets
from typing import Any, Literal
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from .client import _NO_REDIRECT_OPENER
from .errors import SmartMcpError, build_smartmcp_error, header_get, parse_wire_payload
from .models import (
    DEFAULT_BASE_URL,
    AuthorizationRequest,
    OAuthMetadata,
    PkcePair,
    normalize_base_url,
    validate_no_control_chars,
)


def generate_pkce_pair(length: int = 64) -> PkcePair:
    """Generate a cryptographically random RFC 7636 S256 PKCE verifier and challenge."""
    if length < 43 or length > 128:
        raise ValueError("PKCE code_verifier length must be between 43 and 128 characters.")
    verifier = secrets.token_urlsafe(96)[:length]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return PkcePair(code_verifier=verifier, code_challenge=challenge)


def _fetch_json_get(url: str, *, timeout_sec: float) -> tuple[dict[str, Any], int]:
    req = urllib_request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "smartmcp-sdk-py/1.0.0",
        },
        method="GET",
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout_sec) as resp:
            content_type = header_get(resp.headers, "Content-Type") or ""
            payload = parse_wire_payload(resp.read(), content_type)
            if not isinstance(payload, dict):
                raise SmartMcpError(
                    f"Expected JSON object from {url}",
                    status=resp.status,
                    details=payload,
                )
            return payload, resp.status
    except urllib_error.HTTPError as exc:
        try:
            content_type = header_get(exc.headers, "Content-Type") or ""
            payload = parse_wire_payload(exc.read(), content_type)
            err_headers = exc.headers
            err_code = exc.code
        finally:
            exc.close()
        raise build_smartmcp_error(
            err_code,
            err_headers,
            payload,
            f"SmartMCP OAuth GET {url} failed",
        ) from exc


def _validate_redirect_uri(redirect_uri: str) -> str:
    cleaned = validate_no_control_chars(redirect_uri.strip(), "redirect_uri")
    if not cleaned or "#" in cleaned:
        raise ValueError("redirect_uri must be non-empty and must not contain a fragment.")
    parsed = urllib_parse.urlsplit(cleaned)
    if not parsed.scheme:
        raise ValueError("redirect_uri must include a URI scheme.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("redirect_uri must not contain embedded credentials.")
    return cleaned


def _validate_endpoint_url(raw_url: str, field_name: str) -> str:
    cleaned = validate_no_control_chars(raw_url.strip(), field_name)
    parsed = urllib_parse.urlsplit(cleaned)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"{field_name} must use https:// (or http:// for local dev).")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field_name} must not contain embedded credentials.")
    return cleaned


def discover_auth_metadata(
    base_url: str = DEFAULT_BASE_URL,
    profile_slug: str | None = None,
    *,
    profile_id: str | None = None,
    timeout_sec: float = 15.0,
) -> OAuthMetadata:
    """Discover RFC 9728 Protected Resource & RFC 8414 Authorization Server metadata."""
    origin = normalize_base_url(base_url)
    if profile_slug and profile_slug.strip():
        prm_candidates = [
            f"{origin}/.well-known/oauth-protected-resource/mcp/{urllib_parse.quote(profile_slug.strip(), safe='')}",
            f"{origin}/.well-known/oauth-protected-resource",
        ]
    elif profile_id and profile_id.strip():
        prm_candidates = [
            f"{origin}/.well-known/oauth-protected-resource/v1/p/{urllib_parse.quote(profile_id.strip(), safe='')}",
            f"{origin}/.well-known/oauth-protected-resource",
        ]
    else:
        prm_candidates = [
            f"{origin}/.well-known/oauth-protected-resource/mcp",
            f"{origin}/.well-known/oauth-protected-resource",
        ]

    prm: dict[str, Any] = {}
    for candidate in prm_candidates:
        try:
            prm, _ = _fetch_json_get(candidate, timeout_sec=timeout_sec)
            break
        except SmartMcpError as exc:
            if exc.status == 404:
                continue
            raise

    auth_servers = prm.get("authorization_servers")
    auth_origin = origin
    if isinstance(auth_servers, list) and auth_servers:
        first = auth_servers[0]
        if isinstance(first, str) and first.strip():
            auth_origin = normalize_base_url(first)

    auth_parts = urllib_parse.urlsplit(auth_origin)
    auth_host_origin = f"{auth_parts.scheme}://{auth_parts.netloc}"
    auth_path = auth_parts.path.rstrip("/")
    # RFC 8414 §3.1 inserts `/.well-known/oauth-authorization-server` before any issuer path
    # component; OpenID Connect Discovery 1.0 appends `/.well-known/openid-configuration`.
    if auth_path:
        as_candidates = [
            f"{auth_host_origin}/.well-known/oauth-authorization-server{auth_path}",
            f"{auth_host_origin}/.well-known/openid-configuration{auth_path}",
            f"{auth_origin}/.well-known/openid-configuration",
        ]
    else:
        as_candidates = [
            f"{auth_host_origin}/.well-known/oauth-authorization-server",
            f"{auth_host_origin}/.well-known/openid-configuration",
        ]
    as_meta: dict[str, Any] | None = None
    last_err: SmartMcpError | None = None
    for candidate in as_candidates:
        try:
            as_meta, _ = _fetch_json_get(candidate, timeout_sec=timeout_sec)
            break
        except SmartMcpError as exc:
            last_err = exc
            if exc.status == 404:
                continue
            raise

    if as_meta is None:
        if last_err is not None:
            raise last_err
        raise SmartMcpError("Failed to discover OAuth authorization server metadata.", status=404)

    auth_endpoint = str(as_meta.get("authorization_endpoint") or "").strip()
    token_endpoint = str(as_meta.get("token_endpoint") or "").strip()
    if not auth_endpoint or not token_endpoint:
        raise SmartMcpError(
            "OAuth authorization server metadata missing authorization_endpoint or token_endpoint.",
            status=502,
            details=as_meta,
        )

    resource = str(prm.get("resource") or "").strip()
    if not resource:
        if profile_slug and profile_slug.strip():
            resource = f"{origin}/mcp/{urllib_parse.quote(profile_slug.strip(), safe='')}"
        elif profile_id and profile_id.strip():
            resource = f"{origin}/v1/p/{urllib_parse.quote(profile_id.strip(), safe='')}"
        else:
            resource = f"{origin}/mcp"

    def _str_list(source: Mapping[str, Any], key: str) -> list[str]:
        val = source.get(key)
        return [str(x) for x in val if isinstance(x, str)] if isinstance(val, list) else []

    scopes_supported = _str_list(as_meta, "scopes_supported") or _str_list(prm, "scopes_supported")
    dpop_algs = _str_list(as_meta, "dpop_signing_alg_values_supported") or _str_list(
        prm, "dpop_signing_alg_values_supported"
    )

    return OAuthMetadata(
        resource=resource,
        issuer=str(as_meta.get("issuer") or auth_origin),
        authorization_endpoint=_validate_endpoint_url(auth_endpoint, "authorization_endpoint"),
        token_endpoint=_validate_endpoint_url(token_endpoint, "token_endpoint"),
        registration_endpoint=(
            str(as_meta["registration_endpoint"])
            if isinstance(as_meta.get("registration_endpoint"), str)
            else None
        ),
        revocation_endpoint=(
            str(as_meta["revocation_endpoint"])
            if isinstance(as_meta.get("revocation_endpoint"), str)
            else None
        ),
        scopes_supported=scopes_supported,
        code_challenge_methods_supported=_str_list(as_meta, "code_challenge_methods_supported"),
        token_endpoint_auth_methods_supported=_str_list(
            as_meta, "token_endpoint_auth_methods_supported"
        ),
        dpop_signing_alg_values_supported=dpop_algs,
        client_id_metadata_document_supported=bool(
            as_meta.get("client_id_metadata_document_supported", False)
        ),
        authorization_response_iss_parameter_supported=bool(
            as_meta.get("authorization_response_iss_parameter_supported", False)
        ),
        raw_protected_resource=prm,
        raw_authorization_server=as_meta,
    )


async def async_discover_auth_metadata(
    base_url: str = DEFAULT_BASE_URL,
    profile_slug: str | None = None,
    *,
    profile_id: str | None = None,
    timeout_sec: float = 15.0,
) -> OAuthMetadata:
    """Async wrapper for `discover_auth_metadata` using `asyncio.to_thread`."""
    return await asyncio.to_thread(
        discover_auth_metadata,
        base_url,
        profile_slug,
        profile_id=profile_id,
        timeout_sec=timeout_sec,
    )


def _extract_meta_field(metadata: OAuthMetadata | Mapping[str, Any], key: str) -> Any:
    if isinstance(metadata, OAuthMetadata):
        return getattr(metadata, key, None)
    return metadata.get(key)


def create_authorization_request(
    metadata: OAuthMetadata | Mapping[str, Any],
    *,
    client_id: str,
    redirect_uri: str,
    scopes: Sequence[str] = ("mcp:tools:read", "mcp:tools:call"),
    state: str | None = None,
    pkce: PkcePair | None = None,
    resource: str | None = None,
    extra_params: Mapping[str, str] | None = None,
) -> AuthorizationRequest:
    """Build an OAuth 2.1 + PKCE S256 authorization URL with RFC 8707 resource binding."""
    auth_endpoint = _extract_meta_field(metadata, "authorization_endpoint")
    if not isinstance(auth_endpoint, str) or not auth_endpoint.strip():
        raise ValueError("metadata must include a valid authorization_endpoint.")
    validated_auth = _validate_endpoint_url(auth_endpoint, "authorization_endpoint")

    cleaned_client_id = validate_no_control_chars(client_id.strip(), "client_id")
    if not cleaned_client_id:
        raise ValueError("client_id must be non-empty.")

    cleaned_redirect = _validate_redirect_uri(redirect_uri)
    active_pkce = pkce or generate_pkce_pair()
    active_state = validate_no_control_chars(
        (state or secrets.token_urlsafe(32)).strip(),
        "state",
    )
    if not active_state:
        raise ValueError("state must be non-empty.")

    target_resource_raw = resource if resource is not None else _extract_meta_field(metadata, "resource")
    target_resource = (
        validate_no_control_chars(str(target_resource_raw).strip(), "resource")
        if isinstance(target_resource_raw, str) and target_resource_raw.strip()
        else None
    )

    parts = urllib_parse.urlsplit(validated_auth)
    query_pairs = urllib_parse.parse_qsl(parts.query, keep_blank_values=True)
    params: dict[str, str] = dict(query_pairs)
    params["response_type"] = "code"
    params["client_id"] = cleaned_client_id
    params["redirect_uri"] = cleaned_redirect
    clean_scopes = [s.strip() for s in scopes if s and s.strip()]
    if clean_scopes:
        params["scope"] = " ".join(clean_scopes)
    params["state"] = active_state
    params["code_challenge"] = active_pkce.code_challenge
    params["code_challenge_method"] = active_pkce.code_challenge_method
    if target_resource:
        params["resource"] = target_resource
    if extra_params:
        for k, v in extra_params.items():
            params[validate_no_control_chars(str(k), "extra_param_key")] = (
                validate_no_control_chars(str(v), "extra_param_val")
            )

    encoded_query = urllib_parse.urlencode(params)
    authorization_url = urllib_parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, encoded_query, "")
    )
    issuer_val = _extract_meta_field(metadata, "issuer")
    return AuthorizationRequest(
        authorization_url=authorization_url,
        state=active_state,
        code_verifier=active_pkce.code_verifier,
        code_challenge=active_pkce.code_challenge,
        redirect_uri=cleaned_redirect,
        client_id=cleaned_client_id,
        resource=target_resource,
        expected_issuer=str(issuer_val) if isinstance(issuer_val, str) and issuer_val else None,
    )


def validate_authorization_callback(
    auth_request: AuthorizationRequest,
    *,
    returned_state: str | None,
    returned_iss: str | None = None,
    require_iss: bool = False,
) -> None:
    """Verify OAuth callback state CSRF token and exact RFC 9207 §2.4 `iss` comparison."""
    if not returned_state or not hmac.compare_digest(returned_state.strip(), auth_request.state):
        raise ValueError("OAuth callback state mismatch (CSRF validation failed).")
    expected_issuer = auth_request.expected_issuer
    if isinstance(expected_issuer, str) and len(expected_issuer) > 0:
        if isinstance(returned_iss, str) and len(returned_iss) > 0:
            if returned_iss != expected_issuer:
                raise ValueError("OAuth callback iss parameter does not match expected issuer.")
        elif require_iss:
            raise ValueError("OAuth callback missing required RFC 9207 iss parameter.")


def _resolve_token_endpoint(token_endpoint_or_metadata: str | OAuthMetadata | Mapping[str, Any]) -> str:
    if isinstance(token_endpoint_or_metadata, str):
        return _validate_endpoint_url(token_endpoint_or_metadata, "token_endpoint")
    endpoint = _extract_meta_field(token_endpoint_or_metadata, "token_endpoint")
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ValueError("metadata must include a valid token_endpoint.")
    return _validate_endpoint_url(endpoint, "token_endpoint")


def _invoke_token_dpop_provider(
    provider: Callable[..., str],
    method: str,
    url: str,
    nonce: str | None,
) -> str:
    try:
        sig = inspect.signature(provider)
        params = list(sig.parameters.values())
        accepts_nonce_kw = "nonce" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params
        )
        if accepts_nonce_kw:
            raw = provider(method, url, nonce=nonce)
        else:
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
            if has_varargs or len(positional) >= 3:
                raw = provider(method, url, nonce)
            else:
                raw = provider(method, url)
    except (TypeError, ValueError):
        raw = provider(method, url, nonce)
    if inspect.isawaitable(raw):
        if inspect.iscoroutine(raw):
            raw.close()
        raise TypeError("dpop_proof_provider in synchronous OAuth helper must not be async.")
    if not isinstance(raw, str):
        raise TypeError("dpop_proof_provider must return a string.")
    return validate_no_control_chars(raw.strip(), "dpop_proof_provider")


def _post_token_form(
    token_endpoint: str,
    form_fields: dict[str, str],
    *,
    client_id: str,
    client_secret: str | None = None,
    auth_method: Literal["none", "client_secret_post", "client_secret_basic"] | None = None,
    dpop_proof: str | None = None,
    dpop_proof_provider: Callable[..., str] | None = None,
    dpop_nonce: str | None = None,
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    base_headers: dict[str, str] = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "User-Agent": "smartmcp-sdk-py/1.0.0",
    }
    effective_method = auth_method or ("client_secret_post" if client_secret else "none")
    body_params = dict(form_fields)
    if effective_method == "client_secret_basic" and client_secret is not None:
        creds = f"{client_id}:{client_secret}".encode("utf-8")
        base_headers["Authorization"] = f"Basic {base64.b64encode(creds).decode('ascii')}"
    else:
        body_params["client_id"] = client_id
        if client_secret is not None:
            body_params["client_secret"] = client_secret

    encoded = urllib_parse.urlencode(body_params).encode("utf-8")
    current_nonce = validate_no_control_chars(dpop_nonce.strip(), "dpop_nonce") if dpop_nonce and dpop_nonce.strip() else None
    nonce_retried = False

    while True:
        headers = dict(base_headers)
        if dpop_proof_provider is not None:
            proof = _invoke_token_dpop_provider(
                dpop_proof_provider,
                "POST",
                token_endpoint,
                current_nonce,
            )
            if proof:
                headers["DPoP"] = proof
        elif dpop_proof and dpop_proof.strip():
            headers["DPoP"] = validate_no_control_chars(dpop_proof.strip(), "dpop_proof")

        req = urllib_request.Request(token_endpoint, data=encoded, headers=headers, method="POST")
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=timeout_sec) as resp:
                content_type = header_get(resp.headers, "Content-Type") or ""
                payload = parse_wire_payload(resp.read(), content_type)
                if not isinstance(payload, dict):
                    raise SmartMcpError(
                        "OAuth token endpoint returned non-object JSON.",
                        status=resp.status,
                        details=payload,
                    )
                return payload
        except urllib_error.HTTPError as exc:
            try:
                content_type = header_get(exc.headers, "Content-Type") or ""
                payload = parse_wire_payload(exc.read(), content_type)
                err_headers = exc.headers
                err_code = exc.code
            finally:
                exc.close()

            # RFC 9449 §8: Authorization Server DPoP-Nonce challenge (HTTP 400 + error: "use_dpop_nonce")
            resp_nonce_raw = header_get(err_headers, "DPoP-Nonce")
            resp_nonce = resp_nonce_raw.strip() if resp_nonce_raw else ""
            if (
                err_code == 400
                and resp_nonce
                and isinstance(payload, dict)
                and payload.get("error") == "use_dpop_nonce"
                and not nonce_retried
                and dpop_proof_provider is not None
            ):
                current_nonce = resp_nonce
                nonce_retried = True
                continue

            raise build_smartmcp_error(
                err_code,
                err_headers,
                payload,
                f"OAuth token POST {token_endpoint} failed",
            ) from exc


def exchange_authorization_code(
    token_endpoint_or_metadata: str | OAuthMetadata | Mapping[str, Any],
    *,
    code: str,
    redirect_uri: str,
    client_id: str,
    code_verifier: str,
    client_secret: str | None = None,
    resource: str | None = None,
    auth_method: Literal["none", "client_secret_post", "client_secret_basic"] | None = None,
    dpop_proof: str | None = None,
    dpop_proof_provider: Callable[..., str] | None = None,
    dpop_nonce: str | None = None,
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    """Exchange an OAuth 2.1 authorization code + PKCE verifier for access/refresh tokens."""
    token_endpoint = _resolve_token_endpoint(token_endpoint_or_metadata)
    form_fields: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": validate_no_control_chars(code.strip(), "code"),
        "redirect_uri": _validate_redirect_uri(redirect_uri),
        "code_verifier": validate_no_control_chars(code_verifier.strip(), "code_verifier"),
    }
    if resource and resource.strip():
        form_fields["resource"] = validate_no_control_chars(resource.strip(), "resource")
    elif not isinstance(token_endpoint_or_metadata, str):
        meta_res = _extract_meta_field(token_endpoint_or_metadata, "resource")
        if isinstance(meta_res, str) and meta_res.strip():
            form_fields["resource"] = meta_res.strip()

    return _post_token_form(
        token_endpoint,
        form_fields,
        client_id=validate_no_control_chars(client_id.strip(), "client_id"),
        client_secret=client_secret,
        auth_method=auth_method,
        dpop_proof=dpop_proof,
        dpop_proof_provider=dpop_proof_provider,
        dpop_nonce=dpop_nonce,
        timeout_sec=timeout_sec,
    )


async def async_exchange_authorization_code(
    token_endpoint_or_metadata: str | OAuthMetadata | Mapping[str, Any],
    *,
    code: str,
    redirect_uri: str,
    client_id: str,
    code_verifier: str,
    client_secret: str | None = None,
    resource: str | None = None,
    auth_method: Literal["none", "client_secret_post", "client_secret_basic"] | None = None,
    dpop_proof: str | None = None,
    dpop_proof_provider: Callable[..., str] | None = None,
    dpop_nonce: str | None = None,
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    """Async wrapper for `exchange_authorization_code`."""
    return await asyncio.to_thread(
        exchange_authorization_code,
        token_endpoint_or_metadata,
        code=code,
        redirect_uri=redirect_uri,
        client_id=client_id,
        code_verifier=code_verifier,
        client_secret=client_secret,
        resource=resource,
        auth_method=auth_method,
        dpop_proof=dpop_proof,
        dpop_proof_provider=dpop_proof_provider,
        dpop_nonce=dpop_nonce,
        timeout_sec=timeout_sec,
    )


def refresh_access_token(
    token_endpoint_or_metadata: str | OAuthMetadata | Mapping[str, Any],
    *,
    refresh_token: str,
    client_id: str,
    client_secret: str | None = None,
    scopes: Sequence[str] | None = None,
    resource: str | None = None,
    auth_method: Literal["none", "client_secret_post", "client_secret_basic"] | None = None,
    dpop_proof: str | None = None,
    dpop_proof_provider: Callable[..., str] | None = None,
    dpop_nonce: str | None = None,
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    """Refresh an OAuth 2.1 access token (honoring optional down-scoped `scopes`)."""
    token_endpoint = _resolve_token_endpoint(token_endpoint_or_metadata)
    form_fields: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": validate_no_control_chars(refresh_token.strip(), "refresh_token"),
    }
    if scopes:
        clean_scopes = [s.strip() for s in scopes if s and s.strip()]
        if clean_scopes:
            form_fields["scope"] = " ".join(clean_scopes)
    if resource and resource.strip():
        form_fields["resource"] = validate_no_control_chars(resource.strip(), "resource")
    elif not isinstance(token_endpoint_or_metadata, str):
        meta_res = _extract_meta_field(token_endpoint_or_metadata, "resource")
        if isinstance(meta_res, str) and meta_res.strip():
            form_fields["resource"] = meta_res.strip()

    return _post_token_form(
        token_endpoint,
        form_fields,
        client_id=validate_no_control_chars(client_id.strip(), "client_id"),
        client_secret=client_secret,
        auth_method=auth_method,
        dpop_proof=dpop_proof,
        dpop_proof_provider=dpop_proof_provider,
        dpop_nonce=dpop_nonce,
        timeout_sec=timeout_sec,
    )


async def async_refresh_access_token(
    token_endpoint_or_metadata: str | OAuthMetadata | Mapping[str, Any],
    *,
    refresh_token: str,
    client_id: str,
    client_secret: str | None = None,
    scopes: Sequence[str] | None = None,
    resource: str | None = None,
    auth_method: Literal["none", "client_secret_post", "client_secret_basic"] | None = None,
    dpop_proof: str | None = None,
    dpop_proof_provider: Callable[..., str] | None = None,
    dpop_nonce: str | None = None,
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    """Async wrapper for `refresh_access_token`."""
    return await asyncio.to_thread(
        refresh_access_token,
        token_endpoint_or_metadata,
        refresh_token=refresh_token,
        client_id=client_id,
        client_secret=client_secret,
        scopes=scopes,
        resource=resource,
        auth_method=auth_method,
        dpop_proof=dpop_proof,
        dpop_proof_provider=dpop_proof_provider,
        dpop_nonce=dpop_nonce,
        timeout_sec=timeout_sec,
    )


@dataclass(slots=True)
class SmartMcpOAuth:
    """High-level OAuth 2.1 + PKCE helper bound to a SmartMCP profile and client."""

    client_id: str
    redirect_uri: str
    base_url: str = DEFAULT_BASE_URL
    profile_slug: str | None = None
    profile_id: str | None = None
    client_secret: str | None = None
    timeout_sec: float = 15.0

    def __repr__(self) -> str:
        secret_repr = "'***'" if self.client_secret else "None"
        return (
            f"SmartMcpOAuth(client_id={self.client_id!r}, "
            f"redirect_uri={self.redirect_uri!r}, "
            f"base_url={self.base_url!r}, "
            f"profile_slug={self.profile_slug!r}, "
            f"client_secret={secret_repr})"
        )

    def discover(self) -> OAuthMetadata:
        return discover_auth_metadata(
            self.base_url,
            self.profile_slug,
            profile_id=self.profile_id,
            timeout_sec=self.timeout_sec,
        )

    def start_authorization(
        self,
        *,
        scopes: Sequence[str] = ("mcp:tools:read", "mcp:tools:call"),
        state: str | None = None,
        metadata: OAuthMetadata | None = None,
    ) -> AuthorizationRequest:
        resolved = metadata or self.discover()
        return create_authorization_request(
            resolved,
            client_id=self.client_id,
            redirect_uri=self.redirect_uri,
            scopes=scopes,
            state=state,
        )

    def exchange_code(
        self,
        *,
        code: str,
        code_verifier: str,
        metadata: OAuthMetadata | None = None,
        auth_method: Literal["none", "client_secret_post", "client_secret_basic"] | None = None,
        dpop_proof: str | None = None,
        dpop_proof_provider: Callable[..., str] | None = None,
        dpop_nonce: str | None = None,
    ) -> dict[str, Any]:
        resolved = metadata or self.discover()
        return exchange_authorization_code(
            resolved,
            code=code,
            redirect_uri=self.redirect_uri,
            client_id=self.client_id,
            code_verifier=code_verifier,
            client_secret=self.client_secret,
            auth_method=auth_method,
            dpop_proof=dpop_proof,
            dpop_proof_provider=dpop_proof_provider,
            dpop_nonce=dpop_nonce,
            timeout_sec=self.timeout_sec,
        )

    def refresh(
        self,
        *,
        refresh_token: str,
        scopes: Sequence[str] | None = None,
        metadata: OAuthMetadata | None = None,
        auth_method: Literal["none", "client_secret_post", "client_secret_basic"] | None = None,
        dpop_proof: str | None = None,
        dpop_proof_provider: Callable[..., str] | None = None,
        dpop_nonce: str | None = None,
    ) -> dict[str, Any]:
        resolved = metadata or self.discover()
        return refresh_access_token(
            resolved,
            refresh_token=refresh_token,
            client_id=self.client_id,
            client_secret=self.client_secret,
            scopes=scopes,
            auth_method=auth_method,
            dpop_proof=dpop_proof,
            dpop_proof_provider=dpop_proof_provider,
            dpop_nonce=dpop_nonce,
            timeout_sec=self.timeout_sec,
        )


def parse_oauth_json(raw: str | bytes) -> dict[str, Any]:
    """Decode an OAuth JSON response safely (helper for custom callbacks)."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else {}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    from datetime import timezone

    return datetime.now(timezone.utc).isoformat()
