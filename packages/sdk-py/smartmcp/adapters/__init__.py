"""Drop-in Python AI framework adapters for SmartMCP Cloud."""

from __future__ import annotations

from .anthropic import (
    async_handle_anthropic_message,
    async_handle_anthropic_tool_use,
    async_to_anthropic_tools,
    handle_anthropic_message,
    handle_anthropic_tool_use,
    to_anthropic_tools,
)
from .crewai import CrewAiToolSpec, to_crewai_tools
from .gemini import (
    async_handle_gemini_function_call,
    async_to_gemini_tools,
    handle_gemini_function_call,
    to_gemini_tools,
)
from .google_adk import (
    async_google_adk_connection_params,
    async_to_google_adk_functions,
    google_adk_connection_params,
    to_google_adk_functions,
)
from .langchain import LangChainToolSpec, to_langchain_tools
from .openai import (
    async_handle_openai_response_tool_call,
    async_handle_openai_tool_call,
    async_openai_agents_mcp_params,
    async_to_openai_responses_tools,
    async_to_openai_tools,
    handle_openai_response_tool_call,
    handle_openai_tool_call,
    openai_agents_mcp_params,
    to_openai_responses_tools,
    to_openai_tools,
)

__all__ = [
    "CrewAiToolSpec",
    "LangChainToolSpec",
    "async_google_adk_connection_params",
    "async_handle_anthropic_message",
    "async_handle_anthropic_tool_use",
    "async_handle_gemini_function_call",
    "async_handle_openai_response_tool_call",
    "async_handle_openai_tool_call",
    "async_openai_agents_mcp_params",
    "async_to_anthropic_tools",
    "async_to_gemini_tools",
    "async_to_google_adk_functions",
    "async_to_openai_responses_tools",
    "async_to_openai_tools",
    "google_adk_connection_params",
    "handle_anthropic_message",
    "handle_anthropic_tool_use",
    "handle_gemini_function_call",
    "handle_openai_response_tool_call",
    "handle_openai_tool_call",
    "openai_agents_mcp_params",
    "to_anthropic_tools",
    "to_crewai_tools",
    "to_gemini_tools",
    "to_google_adk_functions",
    "to_langchain_tools",
    "to_openai_responses_tools",
    "to_openai_tools",
]
