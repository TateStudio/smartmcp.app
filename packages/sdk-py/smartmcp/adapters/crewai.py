"""CrewAI tool adapters for SmartMCP (`BaseTool` subclasses when installed, else zero-dep spec)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..client import SmartMcpClient
from ..models import (
    build_pydantic_args_model,
    build_tool_callable,
    fetch_formatted_tools,
    sanitize_identifier,
)


@dataclass(slots=True)
class CrewAiToolSpec:
    """Zero-dependency CrewAI-compatible tool spec exposing `.name`, `.description`, and `._run()`."""

    name: str
    description: str
    args_schema: dict[str, Any]
    _func: Callable[..., Any]

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        return self._func(*args, **kwargs)

    def run(self, *args: Any, **kwargs: Any) -> Any:
        return self._run(*args, **kwargs)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._run(*args, **kwargs)


def to_crewai_tools(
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
    """Return `crewai.tools.BaseTool` subclasses if installed, else `CrewAiToolSpec` objects."""
    descriptors = fetch_formatted_tools(
        client,
        "mcp",
        profile_slug=profile_slug,
        profile_id=profile_id,
        servers=servers,
        tools=tools,
        hide_sensitive=hide_sensitive,
    )

    try:  # Optional CrewAI runtime
        from crewai.tools import BaseTool as CrewBaseTool  # type: ignore[import-not-found]
    except ImportError:
        CrewBaseTool = None  # type: ignore[assignment]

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
        if CrewBaseTool is not None:
            model_cls = build_pydantic_args_model(name, args_schema)
            cls_name = f"SmartMcp_{sanitize_identifier(name)}_Tool"
            def _run_method(self: Any, *args: Any, **kwargs: Any) -> Any:
                del self
                return fn(*args, **kwargs)

            attrs: dict[str, Any] = {
                "name": name,
                "description": description,
                "_run": _run_method,
            }
            if model_cls is not None:
                attrs["args_schema"] = model_cls
            tool_cls = type(cls_name, (CrewBaseTool,), attrs)
            out.append(tool_cls())
        else:
            out.append(
                CrewAiToolSpec(
                    name=name,
                    description=description,
                    args_schema=args_schema,
                    _func=fn,
                )
            )
    return out
