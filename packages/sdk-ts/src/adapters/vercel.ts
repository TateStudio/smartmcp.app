import { SmartMcpApprovalRequiredError, SmartMcpAuthRequiredError } from "../errors.js";
import type { SmartMcpClient } from "../index.js";
import type {
  GetToolsOptions,
  McpToolCallResult,
  VercelAiJsonSchema,
  VercelAiTool,
} from "../types.js";

const VERCEL_AI_SCHEMA_SYMBOL = Symbol.for("vercel.ai.schema");

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Wraps a raw JSON Schema in the cross-realm `@ai-sdk/provider-utils` schema shape
 * (`Symbol.for("vercel.ai.schema")`) recognized natively by Vercel AI SDK v5/v6 `asSchema()`.
 */
export function createVercelAiJsonSchema(schema: Record<string, unknown>): VercelAiJsonSchema {
  return {
    [VERCEL_AI_SCHEMA_SYMBOL]: true,
    _type: undefined,
    jsonSchema: schema,
    validate: (value: unknown) => {
      if (value === undefined || value === null) {
        return { success: true, value: {} };
      }
      if (!isRecord(value)) {
        return {
          success: false,
          error: new Error("SmartMCP tool arguments must be a JSON object."),
        };
      }
      return { success: true, value };
    },
  };
}

export interface VercelAiToolsOptions<TSchema = VercelAiJsonSchema>
  extends Omit<GetToolsOptions, "deferTools"> {
  /** Optional custom schema wrapper such as Vercel AI SDK's `jsonSchema()` helper. */
  jsonSchema?: (schema: Record<string, unknown>) => TSchema;
  /** Maximum response tokens requested per tool execution. */
  maxResponseTokens?: number;
  /** Optional idempotency key forwarded on REST execution calls. */
  idempotencyKey?: string;
  /** Optional callback invoked when a tool call requires MRTR human approval. */
  onApprovalRequired?: (
    challenge: SmartMcpApprovalRequiredError | McpToolCallResult,
    context: { toolName: string; args: Record<string, unknown> },
  ) => unknown | Promise<unknown>;
  /** Optional callback invoked when upstream OAuth user authorization is required. */
  onAuthRequired?: (
    error: SmartMcpAuthRequiredError,
    context: { toolName: string; args: Record<string, unknown> },
  ) => unknown | Promise<unknown>;
}

/**
 * Converts a SmartMCP profile's tools (`GET .../tools?format=mcp`) into a Vercel AI SDK v5/v6
 * compatible tool map (`{ [toolName]: { description, inputSchema, execute } }`).
 * Automatically wraps `inputSchema` with `Symbol.for("vercel.ai.schema")` unless a custom
 * `jsonSchema` helper is supplied.
 */
export async function toVercelAiTools<TSchema = VercelAiJsonSchema>(
  client: SmartMcpClient,
  options: VercelAiToolsOptions<TSchema> = {},
): Promise<Record<string, VercelAiTool<TSchema>>> {
  const response = await client.getTools("mcp", {
    profileSlug: options.profileSlug,
    profileId: options.profileId,
    servers: options.servers,
    tools: options.tools,
    hideSensitive: options.hideSensitive,
    signal: options.signal,
  });

  const mapped: Record<string, VercelAiTool<TSchema>> = {};
  for (const rawTool of response.tools) {
    const name = typeof rawTool.name === "string" ? rawTool.name.trim() : "";
    if (!name) continue;
    const description = typeof rawTool.description === "string" ? rawTool.description : "";
    const rawSchema = isRecord(rawTool.inputSchema)
      ? rawTool.inputSchema
      : isRecord(rawTool.parameters)
        ? rawTool.parameters
        : { type: "object", properties: {} };
    const inputSchema = options.jsonSchema
      ? options.jsonSchema(rawSchema)
      : (createVercelAiJsonSchema(rawSchema) as unknown as TSchema);

    mapped[name] = {
      description,
      inputSchema,
      execute: async (args: Record<string, unknown>) => {
        try {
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
          if (
            options.onApprovalRequired &&
            execRes.result &&
            (execRes.result.approvalRequired === true ||
              execRes.result.mrtrStatus === "input_required")
          ) {
            const handled = await options.onApprovalRequired(execRes.result, {
              toolName: name,
              args: args ?? {},
            });
            if (handled !== undefined) return handled;
          }
          return execRes;
        } catch (err) {
          if (err instanceof SmartMcpApprovalRequiredError && options.onApprovalRequired) {
            return options.onApprovalRequired(err, { toolName: name, args: args ?? {} });
          }
          if (err instanceof SmartMcpAuthRequiredError && options.onAuthRequired) {
            return options.onAuthRequired(err, { toolName: name, args: args ?? {} });
          }
          throw err;
        }
      },
    };
  }

  return mapped;
}
