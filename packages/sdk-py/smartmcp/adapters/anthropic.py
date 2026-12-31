"""Anthropic Claude Messages API adapters for SmartMCP."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from typing import Any

from ..async_client import AsyncSmartMcpClient
from ..client import SmartMcpClient
from ..models import (
    async_fetch_formatted_tools,
    async_invoke_tool_safely,
    extract_tool_result_text,
    fetch_formatted_tools,
    get_attr_or_key,
    invoke_tool_safely,
    parse_tool_arguments,
)


def to_anthropic_tools(
    client: SmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    defer_tools: bool = False,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Return SmartMCP tools formatted for Anthropic's `tools=[...]` parameter."""
    return fetch_formatted_tools(
        client,
        "anthropic",
        profile_slug=profile_slug,
        profile_id=profile_id,
        defer_tools=defer_tools,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )


async def async_to_anthropic_tools(
    client: AsyncSmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    defer_tools: bool = False,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Async counterpart to `to_anthropic_tools`."""
    return await async_fetch_formatted_tools(
        client,
        "anthropic",
        profile_slug=profile_slug,
        profile_id=profile_id,
        defer_tools=defer_tools,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )


def _extract_tool_use_parts(block: Any) -> tuple[str, str, Any]:
    tool_use_id = str(get_attr_or_key(block, "id", "") or "")
    name = str(get_attr_or_key(block, "name", "") or "")
    raw_input = get_attr_or_key(block, "input")
    return tool_use_id, name, raw_input


def handle_anthropic_tool_use(
    client: SmartMcpClient,
    block: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Execute a single Anthropic `tool_use` block and return a `tool_result` block."""
    tool_use_id, name, raw_input = _extract_tool_use_parts(block)
    try:
        arguments = parse_tool_arguments(raw_input)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "type": "tool_result",
            "tool_use_id": tool_use_id,
            "content": json.dumps({"ok": False, "error": f"Invalid tool input: {exc}"}),
            "is_error": True,
        }
    res, is_err = invoke_tool_safely(
        client,
        name,
        arguments,
        profile_slug=profile_slug,
        profile_id=profile_id,
        max_response_tokens=max_response_tokens,
        use_rest=use_rest,
    )
    content = (
        json.dumps(res)
        if is_err and isinstance(res, Mapping)
        else extract_tool_result_text(res)
    )
    return {
        "type": "tool_result",
        "tool_use_id": tool_use_id,
        "content": content,
        "is_error": bool(is_err),
    }


async def async_handle_anthropic_tool_use(
    client: AsyncSmartMcpClient,
    block: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Async counterpart to `handle_anthropic_tool_use`."""
    tool_use_id, name, raw_input = _extract_tool_use_parts(block)
    try:
        arguments = parse_tool_arguments(raw_input)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "type": "tool_result",
            "tool_use_id": tool_use_id,
            "content": json.dumps({"ok": False, "error": f"Invalid tool input: {exc}"}),
            "is_error": True,
        }
    res, is_err = await async_invoke_tool_safely(
        client,
        name,
        arguments,
        profile_slug=profile_slug,
        profile_id=profile_id,
        max_response_tokens=max_response_tokens,
        use_rest=use_rest,
    )
    content = (
        json.dumps(res)
        if is_err and isinstance(res, Mapping)
        else extract_tool_result_text(res)
    )
    return {
        "type": "tool_result",
        "tool_use_id": tool_use_id,
        "content": content,
        "is_error": bool(is_err),
    }


def handle_anthropic_message(
    client: SmartMcpClient,
    message: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> list[dict[str, Any]]:
    """Execute all `tool_use` blocks in an Anthropic Message and return `tool_result` blocks."""
    blocks = get_attr_or_key(message, "content") or []
    results: list[dict[str, Any]] = []
    for block in blocks:
        if get_attr_or_key(block, "type") == "tool_use":
            results.append(
                handle_anthropic_tool_use(
                    client,
                    block,
                    profile_slug=profile_slug,
                    profile_id=profile_id,
                    max_response_tokens=max_response_tokens,
                    use_rest=use_rest,
                )
            )
    return results


async def async_handle_anthropic_message(
    client: AsyncSmartMcpClient,
    message: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> list[dict[str, Any]]:
    """Async counterpart to `handle_anthropic_message`."""
    blocks = get_attr_or_key(message, "content") or []
    results: list[dict[str, Any]] = []
    for block in blocks:
        if get_attr_or_key(block, "type") == "tool_use":
            results.append(
                await async_handle_anthropic_tool_use(
                    client,
                    block,
                    profile_slug=profile_slug,
                    profile_id=profile_id,
                    max_response_tokens=max_response_tokens,
                    use_rest=use_rest,
                )
            )
    return results
