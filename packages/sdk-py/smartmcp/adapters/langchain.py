"""LangChain tool adapters for SmartMCP (`StructuredTool` when installed, else zero-dep spec)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
from typing import Any

from ..client import SmartMcpClient
from ..models import (
    build_pydantic_args_model,
    build_tool_callable,
    fetch_formatted_tools,
)


@dataclass(slots=True)
class LangChainToolSpec:
    """Zero-dependency LangChain-compatible tool spec exposing `.name`, `.description`, `.args_schema`, and `.invoke()`."""

    name: str
    description: str
    args_schema: dict[str, Any]
    _func: Callable[..., Any]

    def invoke(
        self,
        input: dict[str, Any] | str | None = None,  # noqa: A002
        config: Any = None,
        **kwargs: Any,
    ) -> Any:
        """Invoke the SmartMCP tool with a mapping, JSON string, or keyword arguments."""
        del config
        payload: dict[str, Any] = {}
        if isinstance(input, str) and input.strip():
            parsed = json.loads(input)
            if not isinstance(parsed, dict):
                raise ValueError("Tool input JSON must decode to an object.")
            payload.update(parsed)
        elif isinstance(input, Mapping):
            payload.update(input)
        payload.update(kwargs)
        return self._func(**payload)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if args and len(args) == 1 and isinstance(args[0], Mapping) and not kwargs:
            return self.invoke(dict(args[0]))
        return self._func(*args, **kwargs)


def to_langchain_tools(
    client: SmartMcpClient,
    *,
    profile_slug: str | None = None,
    profile_id: str | None = None,
    servers: Sequence[str] | None = None,
    tools: Sequence[str] | None = None,
    hide_sensitive: bool | None = None,
    max_response_tokens: int | None = None,
    use_rest: bool = False,
) -> list[Any]:
    """Return `langchain_core.tools.StructuredTool` instances if installed, else `LangChainToolSpec` objects."""
    descriptors = fetch_formatted_tools(
        client,
        "mcp",
        profile_slug=profile_slug,
        profile_id=profile_id,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )

    try:  # Optional LangChain runtime
        from langchain_core.tools import StructuredTool  # type: ignore[import-not-found]
    except ImportError:
        StructuredTool = None  # type: ignore[assignment]

    out: list[Any] = []
    for desc in descriptors:
        name = str(desc.get("name") or "").strip()
        if not name:
            continue
        description = str(desc.get("description") or f"Invoke SmartMCP tool {name}.")
        raw_schema = desc.get("inputSchema")
        args_schema: dict[str, Any] = (
            dict(raw_schema)
            if isinstance(raw_schema, Mapping)
            else {"type": "object", "properties": {}}
        )
        fn = build_tool_callable(
            client,
            desc,
            profile_slug=profile_slug,
            profile_id=profile_id,
            max_response_tokens=max_response_tokens,
            use_rest=use_rest,
            is_async=False,
        )
        if StructuredTool is not None:
            model_cls = build_pydantic_args_model(name, args_schema)
            out.append(
                StructuredTool.from_function(
                    func=fn,
                    name=name,
                    description=description,
                    args_schema=model_cls,
                )
            )
        else:
            out.append(
                LangChainToolSpec(
                    name=name,
                    description=description,
                    args_schema=args_schema,
                    _func=fn,
                )
            )
    return out
