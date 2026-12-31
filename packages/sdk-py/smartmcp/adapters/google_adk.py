"""Google Agent Development Kit (`google-adk`) adapters for SmartMCP."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from ..async_client import AsyncSmartMcpClient
from ..client import SmartMcpClient
from ..models import (
    async_fetch_formatted_tools,
    build_tool_callable,
    fetch_formatted_tools,
)


def google_adk_connection_params(client: SmartMcpClient) -> dict[str, Any]:
    """Return `{"url": ..., "headers": ...}` ready for `StreamableHTTPConnectionParams(**...)`."""
    return {
        "url": client.mcp_url,
        "headers": client.auth_headers(),
    }


async def async_google_adk_connection_params(client: AsyncSmartMcpClient) -> dict[str, Any]:
    """Async counterpart to `google_adk_connection_params` for `AsyncSmartMcpClient`."""
    return {
        "url": client.mcp_url,
        "headers": await client.auth_headers(),
    }


def to_google_adk_functions(
    client: SmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> list[Callable[..., Any]]:
    """Generate cleanly named, docstring- & signature-annotated callables for `FunctionTool`."""
    descriptors = fetch_formatted_tools(
        client,
        "mcp",
        profile_slug=profile_slug,
        profile_id=profile_id,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )
    return [
        build_tool_callable(
            client,
            desc,
            profile_slug=profile_slug,
            profile_id=profile_id,
            max_response_tokens=max_response_tokens,
            use_rest=use_rest,
            is_async=False,
        )
        for desc in descriptors
        if desc.get("name")
    ]


async def async_to_google_adk_functions(
    client: AsyncSmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> list[Callable[..., Any]]:
    """Async counterpart to `to_google_adk_functions` producing `async def` callables."""
    descriptors = await async_fetch_formatted_tools(
        client,
        "mcp",
        profile_slug=profile_slug,
        profile_id=profile_id,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )
    return [
        build_tool_callable(
            client,
            desc,
            profile_slug=profile_slug,
            profile_id=profile_id,
            max_response_tokens=max_response_tokens,
            use_rest=use_rest,
            is_async=True,
        )
        for desc in descriptors
        if desc.get("name")
    ]
