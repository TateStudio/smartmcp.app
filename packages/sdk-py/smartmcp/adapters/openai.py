"""OpenAI Chat Completions, Responses API, and Agents SDK adapters for SmartMCP."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from typing import Any

from ..client import SmartMcpClient
from ..async_client import AsyncSmartMcpClient
from ..models import (
    async_fetch_formatted_tools,
    async_invoke_tool_safely,
    extract_tool_result_text,
    fetch_formatted_tools,
    get_attr_or_key,
    invoke_tool_safely,
    parse_tool_arguments,
)


def _extract_chat_tool_call_parts(tool_call: Any) -> tuple[str, str, Any]:
    call_id = str(get_attr_or_key(tool_call, "id", "") or "")
    func = get_attr_or_key(tool_call, "function")
    if func is not None:
        name = str(get_attr_or_key(func, "name", "") or "")
        raw_args = get_attr_or_key(func, "arguments")
    else:
        name = str(get_attr_or_key(tool_call, "name", "") or "")
        raw_args = get_attr_or_key(tool_call, "arguments")
    return call_id, name, raw_args


def _extract_response_tool_call_parts(call: Any) -> tuple[str, str, Any]:
    call_id = str(
        get_attr_or_key(call, "call_id") or get_attr_or_key(call, "id", "") or ""
    )
    name = str(get_attr_or_key(call, "name", "") or "")
    raw_args = get_attr_or_key(call, "arguments")
    return call_id, name, raw_args


def _flatten_openai_responses_tools(nested: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    flattened: list[dict[str, Any]] = []
    for item in nested:
        fn = item.get("function")
        if not isinstance(fn, Mapping):
            continue
        name = str(fn.get("name") or "").strip()
        if not name:
            continue
        flattened.append(
            {
                "type": "function",
                "name": name,
                "description": str(fn.get("description") or ""),
                "parameters": dict(fn.get("parameters") or {"type": "object", "properties": {}}),
                "strict": bool(fn.get("strict", False)),
            }
        )
    return flattened


def to_openai_tools(
    client: SmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    defer_tools: bool = False,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Return SmartMCP tools formatted for OpenAI Chat Completions API (nested `function` object).

    For OpenAI's Responses API (`/v1/responses`), use `to_openai_responses_tools`.
    """
    return fetch_formatted_tools(
        client,
        "openai",
        profile_slug=profile_slug,
        profile_id=profile_id,
        defer_tools=defer_tools,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )


async def async_to_openai_tools(
    client: AsyncSmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    defer_tools: bool = False,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Async counterpart to `to_openai_tools` (Chat Completions nested schema)."""
    return await async_fetch_formatted_tools(
        client,
        "openai",
        profile_slug=profile_slug,
        profile_id=profile_id,
        defer_tools=defer_tools,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )


def to_openai_responses_tools(
    client: SmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Return flat tool definitions (`{type, name, description, parameters, strict}`) for OpenAI Responses API."""
    nested = to_openai_tools(
        client,
        profile_slug=profile_slug,
        profile_id=profile_id,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )
    return _flatten_openai_responses_tools(nested)


async def async_to_openai_responses_tools(
    client: AsyncSmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
) -> list[dict[str, Any]]:
    """Async counterpart to `to_openai_responses_tools` (OpenAI Responses API flat schema)."""
    nested = await async_to_openai_tools(
        client,
        profile_slug=profile_slug,
        profile_id=profile_id,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )
    return _flatten_openai_responses_tools(nested)


def handle_openai_tool_call(
    client: SmartMcpClient,
    tool_call: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Execute an OpenAI Chat Completions `tool_call` (dict or SDK object) via SmartMCP."""
    call_id, name, raw_args = _extract_chat_tool_call_parts(tool_call)
    try:
        arguments = parse_tool_arguments(raw_args)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "role": "tool",
            "tool_call_id": call_id,
            "content": json.dumps({"ok": False, "error": f"Invalid tool arguments: {exc}"}),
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
        "role": "tool",
        "tool_call_id": call_id,
        "content": content,
    }


async def async_handle_openai_tool_call(
    client: AsyncSmartMcpClient,
    tool_call: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Async counterpart to `handle_openai_tool_call`."""
    call_id, name, raw_args = _extract_chat_tool_call_parts(tool_call)
    try:
        arguments = parse_tool_arguments(raw_args)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "role": "tool",
            "tool_call_id": call_id,
            "content": json.dumps({"ok": False, "error": f"Invalid tool arguments: {exc}"}),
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
        "role": "tool",
        "tool_call_id": call_id,
        "content": content,
    }


def handle_openai_response_tool_call(
    client: SmartMcpClient,
    call: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Execute an OpenAI Responses API `function_call` item via SmartMCP."""
    call_id, name, raw_args = _extract_response_tool_call_parts(call)
    try:
        arguments = parse_tool_arguments(raw_args)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "type": "function_call_output",
            "call_id": call_id,
            "output": json.dumps({"ok": False, "error": f"Invalid tool arguments: {exc}"}),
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
    output = (
        json.dumps(res)
        if is_err and isinstance(res, Mapping)
        else extract_tool_result_text(res)
    )
    return {
        "type": "function_call_output",
        "call_id": call_id,
        "output": output,
    }


async def async_handle_openai_response_tool_call(
    client: AsyncSmartMcpClient,
    call: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Async counterpart to `handle_openai_response_tool_call`."""
    call_id, name, raw_args = _extract_response_tool_call_parts(call)
    try:
        arguments = parse_tool_arguments(raw_args)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "type": "function_call_output",
            "call_id": call_id,
            "output": json.dumps({"ok": False, "error": f"Invalid tool arguments: {exc}"}),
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
    output = (
        json.dumps(res)
        if is_err and isinstance(res, Mapping)
        else extract_tool_result_text(res)
    )
    return {
        "type": "function_call_output",
        "call_id": call_id,
        "output": output,
    }


def openai_agents_mcp_params(client: SmartMcpClient) -> dict[str, Any]:
    """Return `{"url": ..., "headers": ...}` ready for `MCPServerStreamableHttp(params=...)`."""
    return {
        "url": client.mcp_url,
        "headers": client.auth_headers(),
    }


async def async_openai_agents_mcp_params(client: AsyncSmartMcpClient) -> dict[str, Any]:
    """Async counterpart to `openai_agents_mcp_params` for `AsyncSmartMcpClient`."""
    return {
        "url": client.mcp_url,
        "headers": await client.auth_headers(),
    }
