"""Google Gemini `google-genai` function calling adapters for SmartMCP."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from typing import Any

from ..async_client import AsyncSmartMcpClient
from ..client import SmartMcpClient
from ..models import (
    async_fetch_formatted_tools,
    async_invoke_tool_safely,
    extract_tool_result_dict,
    fetch_formatted_tools,
    get_attr_or_key,
    invoke_tool_safely,
    parse_tool_arguments,
    strip_json_schema_dialect,
)


def _strip_gemini_tool_schemas(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for tool in tools:
        entry = dict(tool)
        if "parameters" in entry:
            entry["parameters"] = strip_json_schema_dialect(entry["parameters"])
        cleaned.append(entry)
    return cleaned


def _extract_gemini_call_parts(call: Any) -> tuple[str, Any]:
    nested = get_attr_or_key(call, "function_call")
    target = nested if nested is not None else call
    name = str(get_attr_or_key(target, "name", "") or "")
    raw_args = get_attr_or_key(target, "args")
    if raw_args is None:
        raw_args = get_attr_or_key(target, "arguments")
    return name, raw_args


def to_gemini_tools(
    client: SmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
    wrap_declarations: bool = False,
) -> list[dict[str, Any]]:
    """Return `$schema`-stripped Gemini FunctionDeclarations via `?format=gemini`."""
    declarations = _strip_gemini_tool_schemas(
        fetch_formatted_tools(
            client,
            "gemini",
            profile_slug=profile_slug,
            profile_id=profile_id,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
    )
    if wrap_declarations:
        return [{"function_declarations": declarations}]
    return declarations


async def async_to_gemini_tools(
    client: AsyncSmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
    wrap_declarations: bool = False,
) -> list[dict[str, Any]]:
    """Async counterpart to `to_gemini_tools`."""
    declarations = _strip_gemini_tool_schemas(
        await async_fetch_formatted_tools(
            client,
            "gemini",
            profile_slug=profile_slug,
            profile_id=profile_id,
            servers=servers,
            tools=tools,
            hide_sensitive=hide_sensitive,
        )
    )
    if wrap_declarations:
        return [{"function_declarations": declarations}]
    return declarations


def handle_gemini_function_call(
    client: SmartMcpClient,
    call: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Execute a Gemini `FunctionCall` (dict or SDK object) and return a `function_response` part."""
    name, raw_args = _extract_gemini_call_parts(call)
    try:
        arguments = parse_tool_arguments(raw_args)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "function_response": {
                "name": name,
                "response": {"ok": False, "error": f"Invalid function arguments: {exc}"},
            }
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
    response_obj = (
        dict(res)
        if is_err and isinstance(res, Mapping)
        else extract_tool_result_dict(res)
    )
    return {
        "function_response": {
            "name": name,
            "response": response_obj,
        }
    }


async def async_handle_gemini_function_call(
    client: AsyncSmartMcpClient,
    call: Any,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> dict[str, Any]:
    """Async counterpart to `handle_gemini_function_call`."""
    name, raw_args = _extract_gemini_call_parts(call)
    try:
        arguments = parse_tool_arguments(raw_args)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "function_response": {
                "name": name,
                "response": {"ok": False, "error": f"Invalid function arguments: {exc}"},
            }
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
    response_obj = (
        dict(res)
        if is_err and isinstance(res, Mapping)
        else extract_tool_result_dict(res)
    )
    return {
        "function_response": {
            "name": name,
            "response": response_obj,
        }
    }
