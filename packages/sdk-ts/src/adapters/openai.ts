import { SmartMcpError } from "../errors.js";
import { extractToolResultText, type SmartMcpClient } from "../index.js";
import type {
  ExecuteToolOptions,
  GetToolsOptions,
  NarrowingOptions,
  OpenAiAgentsMcpConfig,
  OpenAiChatToolCall,
  OpenAiResponsesToolDefinition,
  OpenAiResponseToolCall,
  OpenAiResponseToolOutput,
  OpenAiToolDefinition,
  OpenAiToolMessage,
} from "../types.js";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseToolArguments(
  raw: string | Record<string, unknown> | undefined,
): Record<string, unknown> {
  if (raw === undefined) return {};
  if (isRecord(raw)) return raw;
  if (typeof raw !== "string") {
    throw new SmartMcpError("OpenAI tool call arguments must be a JSON string or object.", {
      status: 400,
      code: "invalid_tool_arguments",
    });
  }
  const trimmed = raw.trim();
  if (!trimmed) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new SmartMcpError("OpenAI tool call arguments contained malformed JSON.", {
      status: 400,
      code: "invalid_tool_arguments",
    });
  }
  if (!isRecord(parsed)) {
    throw new SmartMcpError("OpenAI tool call arguments must parse to a JSON object.", {
      status: 400,
      code: "invalid_tool_arguments",
    });
  }
  return parsed;
}

/**
 * Fetches profile tools formatted for OpenAI Chat Completions API (`/v1/chat/completions`,
 * nested `{ type: "function", function: { name, description, parameters, strict } }`).
 * For OpenAI's newer Responses API (`/v1/responses`), use `toOpenAiResponsesTools`.
 */
export async function toOpenAiTools(
  client: SmartMcpClient,
  options: GetToolsOptions = {},
): Promise<OpenAiToolDefinition[]> {
  const response = await client.getTools("openai", options);
  return response.tools as unknown as OpenAiToolDefinition[];
}

/**
 * Fetches profile tools formatted natively for OpenAI's Responses API (`/v1/responses`),
 * which requires flat `{ type: "function", name, description, parameters, strict }` tool objects.
 */
export async function toOpenAiResponsesTools(
  client: SmartMcpClient,
  options: Omit<GetToolsOptions, "deferTools"> = {},
): Promise<OpenAiResponsesToolDefinition[]> {
  const nested = await toOpenAiTools(client, options);
  return nested
    .filter((entry) => entry && isRecord(entry.function) && typeof entry.function.name === "string")
    .map((entry) => ({
      type: "function" as const,
      name: entry.function.name,
      description: entry.function.description ?? "",
      parameters: entry.function.parameters ?? { type: "object", properties: {} },
      strict: entry.function.strict ?? false,
    }));
}

/**
 * Executes an OpenAI Chat Completions `tool_calls[]` item via SmartMCP and returns
 * a `{ role: "tool", tool_call_id, content }` message ready to append to `messages`.
 */
export async function handleOpenAiToolCall(
  client: SmartMcpClient,
  toolCall: OpenAiChatToolCall,
  options: ExecuteToolOptions = {},
): Promise<OpenAiToolMessage> {
  const name = (toolCall.function?.name ?? toolCall.name ?? "").trim();
  if (!name) {
    throw new SmartMcpError("OpenAI tool call is missing a tool name.", {
      status: 400,
      code: "invalid_tool_call",
    });
  }
  const args = parseToolArguments(toolCall.function?.arguments ?? toolCall.arguments);
  const execRes = await client.executeTool(name, args, options);
  return {
    role: "tool",
    tool_call_id: toolCall.id,
    content: extractToolResultText(execRes),
  };
}

/**
 * Executes an OpenAI Responses API `function_call` item via SmartMCP and returns
 * a `{ type: "function_call_output", call_id, output }` item.
 */
export async function handleOpenAiResponseToolCall(
  client: SmartMcpClient,
  toolCall: OpenAiResponseToolCall,
  options: ExecuteToolOptions = {},
): Promise<OpenAiResponseToolOutput> {
  const name = toolCall.name.trim();
  if (!name) {
    throw new SmartMcpError("OpenAI Responses tool call is missing a tool name.", {
      status: 400,
      code: "invalid_tool_call",
    });
  }
  const callId = (toolCall.call_id ?? toolCall.id ?? "").trim();
  if (!callId) {
    throw new SmartMcpError("OpenAI Responses tool call is missing call_id.", {
      status: 400,
      code: "invalid_tool_call",
    });
  }
  const args = parseToolArguments(toolCall.arguments);
  const execRes = await client.executeTool(name, args, options);
  return {
    type: "function_call_output",
    call_id: callId,
    output: extractToolResultText(execRes),
  };
}

/**
 * Builds Streamable HTTP MCP server configuration (`{ name, url, requestInit: { headers } }`)
 * compatible with `@openai/agents` `MCPServerStreamableHttp`.
 */
export async function toOpenAiAgentsMcpConfig(
  client: SmartMcpClient,
  options: NarrowingOptions & { profileSlug?: string; profileId?: string; name?: string } = {},
): Promise<OpenAiAgentsMcpConfig> {
  const url = client.getMcpUrl({
    profileSlug: options.profileSlug,
    profileId: options.profileId,
    servers: options.servers,
    tools: options.tools,
    hideSensitive: options.hideSensitive,
  });
  const headers = await client.getAuthHeaders({ method: "POST", url });
  return {
    name: options.name?.trim() || "smartmcp",
    url,
    requestInit: { headers },
  };
}
