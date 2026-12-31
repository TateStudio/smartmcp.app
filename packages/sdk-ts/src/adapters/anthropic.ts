import { SmartMcpError } from "../errors.js";
import { extractToolResultText, type SmartMcpClient } from "../index.js";
import type {
  AnthropicMessageLike,
  AnthropicToolDefinition,
  AnthropicToolResultBlock,
  AnthropicToolUseBlock,
  ExecuteToolOptions,
  GetToolsOptions,
} from "../types.js";

export interface HandleAnthropicToolOptions extends ExecuteToolOptions {
  /** When true, catches thrown errors and serializes them as `is_error: true` tool_result blocks. */
  catchErrors?: boolean;
}

/**
 * Fetches profile tools formatted natively for Anthropic Claude Messages API (`?format=anthropic`).
 */
export async function toAnthropicTools(
  client: SmartMcpClient,
  options: GetToolsOptions = {},
): Promise<AnthropicToolDefinition[]> {
  const response = await client.getTools("anthropic", options);
  return response.tools as unknown as AnthropicToolDefinition[];
}

/**
 * Executes a single Anthropic `tool_use` content block via SmartMCP and returns a `tool_result` block.
 */
export async function handleAnthropicToolUse(
  client: SmartMcpClient,
  block: AnthropicToolUseBlock,
  options: HandleAnthropicToolOptions = {},
): Promise<AnthropicToolResultBlock> {
  const name = block.name.trim();
  if (!name) {
    throw new SmartMcpError("Anthropic tool_use block is missing tool name.", {
      status: 400,
      code: "invalid_tool_use",
    });
  }
  try {
    const execRes = await client.executeTool(name, block.input ?? {}, options);
    const isError = !execRes.ok || execRes.result?.isError === true;
    return {
      type: "tool_result",
      tool_use_id: block.id,
      content: extractToolResultText(execRes),
      ...(isError ? { is_error: true } : {}),
    };
  } catch (err) {
    if (options.catchErrors) {
      return {
        type: "tool_result",
        tool_use_id: block.id,
        content: err instanceof Error ? err.message : String(err),
        is_error: true,
      };
    }
    throw err;
  }
}

/**
 * Extracts and executes all `tool_use` blocks in an Anthropic Message response,
 * returning an array of `tool_result` blocks in order.
 */
export async function handleAnthropicMessage(
  client: SmartMcpClient,
  message: AnthropicMessageLike | AnthropicToolUseBlock[],
  options: HandleAnthropicToolOptions = {},
): Promise<AnthropicToolResultBlock[]> {
  const blocks = Array.isArray(message) ? message : (message.content ?? []);
  const toolUseBlocks = blocks.filter(
    (b): b is AnthropicToolUseBlock =>
      typeof b === "object" &&
      b !== null &&
      (b.type === "tool_use" || (!b.type && typeof b.name === "string")) &&
      typeof b.id === "string" &&
      typeof b.name === "string",
  );
  return Promise.all(toolUseBlocks.map((block) => handleAnthropicToolUse(client, block, options)));
}
