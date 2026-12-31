"""Official zero-dependency Python SDK for SmartMCP Managed Cloud (MCP 2026-07-28)."""

from __future__ import annotations

from . import adapters
from .async_client import AsyncSmartMcpClient
from .client import SAFE_503_RETRY_RPC_METHODS, SmartMcpClient, can_retry_503
from .errors import (
    SmartMcpApprovalRequiredError,
    SmartMcpAuthRequiredError,
    SmartMcpError,
    SmartMcpPolicyDeniedError,
    SmartMcpRateLimitError,
    SmartMcpTimeoutError,
    SmartMcpToolQuarantinedError,
)
from .models import (
    DEFAULT_BASE_URL,
    PROTOCOL_VERSION,
    AuthorizationRequest,
    OAuthMetadata,
    PkcePair,
    SmartMcpConfig,
)
from .oauth import (
    SmartMcpOAuth,
    async_discover_auth_metadata,
    async_exchange_authorization_code,
    async_refresh_access_token,
    create_authorization_request,
    discover_auth_metadata,
    exchange_authorization_code,
    generate_pkce_pair,
    refresh_access_token,
    validate_authorization_callback,
)
from .webhook import (
    sign_smartmcp_webhook,
    verify_smartmcp_webhook,
    verify_smartmcp_webhook_headers,
)

__version__ = "1.0.0"

__all__ = [
    "DEFAULT_BASE_URL",
    "PROTOCOL_VERSION",
    "SAFE_503_RETRY_RPC_METHODS",
    "AsyncSmartMcpClient",
    "AuthorizationRequest",
    "OAuthMetadata",
    "PkcePair",
    "SmartMcpApprovalRequiredError",
    "SmartMcpAuthRequiredError",
    "SmartMcpClient",
    "SmartMcpConfig",
    "SmartMcpError",
    "SmartMcpOAuth",
    "SmartMcpPolicyDeniedError",
    "SmartMcpRateLimitError",
    "SmartMcpTimeoutError",
    "SmartMcpToolQuarantinedError",
    "__version__",
    "adapters",
    "async_discover_auth_metadata",
    "async_exchange_authorization_code",
    "async_refresh_access_token",
    "can_retry_503",
    "create_authorization_request",
    "discover_auth_metadata",
    "exchange_authorization_code",
    "generate_pkce_pair",
    "refresh_access_token",
    "sign_smartmcp_webhook",
    "validate_authorization_callback",
    "verify_smartmcp_webhook",
    "verify_smartmcp_webhook_headers",
]
