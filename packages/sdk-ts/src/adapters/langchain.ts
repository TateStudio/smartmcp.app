import { extractToolResultText, type SmartMcpClient } from "../index.js";
import type { GetToolsOptions, LangChainToolDescriptor, LangChainToolFactory } from "../types.js";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export interface LangChainToolsOptions extends Omit<GetToolsOptions, "deferTools"> {
  maxResponseTokens?: number;
  idempotencyKey?: string;
}

/**
 * Fetches SmartMCP tools as LangChain-compatible `{ name, description, schema, func }` descriptors.
 */
export async function toLangChainTools(
  client: SmartMcpClient,
  options: LangChainToolsOptions = {},
): Promise<LangChainToolDescriptor[]> {
  const response = await client.getTools("mcp", {
    profileSlug: options.profileSlug,
    profileId: options.profileId,
    servers: options.servers,
    tools: options.tools,
    hideSensitive: options.hideSensitive,
    signal: options.signal,
  });

  const descriptors: LangChainToolDescriptor[] = [];
  for (const rawTool of response.tools) {
    const name = typeof rawTool.name === "string" ? rawTool.name.trim() : "";
    if (!name) continue;
    const description = typeof rawTool.description === "string" ? rawTool.description : "";
    const schema = isRecord(rawTool.inputSchema)
      ? rawTool.inputSchema
      : isRecord(rawTool.parameters)
        ? rawTool.parameters
        : { type: "object", properties: {} };

    descriptors.push({
      name,
      description,
      schema,
      func: async (args: Record<string, unknown>) => {
        const execRes = await client.executeTool(name, args ?? {}, {
          profileSlug: options.profileSlug,
          profileId: options.profileId,
          servers: options.servers,
          tools: options.tools,
          hideSensitive: options.hideSensitive,
          maxResponseTokens: options.maxResponseTokens,
          idempotencyKey: options.idempotencyKey,
          signal: options.signal,
        });
        return extractToolResultText(execRes);
      },
    });
  }

  return descriptors;
}

/**
 * Wraps SmartMCP tools directly with LangChain's `tool()` factory from `@langchain/core/tools` in 1 line:
 * `const tools = await wrapLangChainTools(client, tool);`
 */
export async function wrapLangChainTools<TTool = unknown>(
  client: SmartMcpClient,
  toolFactory: LangChainToolFactory<TTool>,
  options: LangChainToolsOptions = {},
): Promise<TTool[]> {
  const descriptors = await toLangChainTools(client, options);
  return descriptors.map((desc) =>
    toolFactory(desc.func, {
      name: desc.name,
      description: desc.description,
      schema: desc.schema,
    }),
  );
}
