import { SmartMcpError } from "../errors.js";
import type { SmartMcpClient } from "../index.js";
import type {
  ExecuteToolOptions,
  ExecuteToolResponse,
  GeminiFunctionCall,
  GeminiFunctionDeclaration,
  GeminiFunctionResponsePart,
  GetToolsOptions,
} from "../types.js";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripDollarSchema(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(stripDollarSchema);
  }
  if (isRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value)) {
      if (key === "$schema") continue;
      out[key] = stripDollarSchema(val);
    }
    return out;
  }
  return value;
}

function formatGeminiResponsePayload(execRes: ExecuteToolResponse): Record<string, unknown> {
  const structured = execRes.result?.structuredContent;
  const items = execRes.result?.content;
  const texts = Array.isArray(items)
    ? items
        .filter((item) => item.type === "text" && typeof item.text === "string")
        .map((item) => item.text as string)
    : [];
  const textOutput = texts.length > 0 ? texts.join("\n") : undefined;

  if (isRecord(structured)) {
    return {
      ok: execRes.ok,
      ...structured,
      ...(textOutput !== undefined ? { output: textOutput } : {}),
    };
  }
  return {
    ok: execRes.ok,
    ...(textOutput !== undefined ? { output: textOutput } : {}),
    ...(execRes.result !== undefined ? { result: execRes.result } : {}),
  };
}

/**
 * Fetches profile tools formatted as Google Gemini `FunctionDeclaration[]` (`?format=gemini`,
 * with `$schema` recursively stripped for `@google/genai` schema compatibility).
 */
export async function toGeminiFunctionDeclarations(
  client: SmartMcpClient,
  options: GetToolsOptions = {},
): Promise<GeminiFunctionDeclaration[]> {
  const response = await client.getTools("gemini", options);
  const declarations: GeminiFunctionDeclaration[] = [];

  for (const rawTool of response.tools) {
    const name = typeof rawTool.name === "string" ? rawTool.name.trim() : "";
    if (!name) continue;
    const description = typeof rawTool.description === "string" ? rawTool.description : "";
    const rawParams = isRecord(rawTool.parameters)
      ? rawTool.parameters
      : isRecord(rawTool.inputSchema)
        ? rawTool.inputSchema
        : { type: "object", properties: {} };
    declarations.push({
      name,
      description,
      parameters: stripDollarSchema(rawParams) as Record<string, unknown>,
    });
  }

  return declarations;
}

/**
 * Convenience wrapper returning `[{ functionDeclarations }]` directly consumable by `@google/genai` `tools`.
 */
export async function toGeminiTools(
  client: SmartMcpClient,
  options: GetToolsOptions = {},
): Promise<Array<{ functionDeclarations: GeminiFunctionDeclaration[] }>> {
  const functionDeclarations = await toGeminiFunctionDeclarations(client, options);
  return [{ functionDeclarations }];
}

/**
 * Executes a Gemini `FunctionCall` via SmartMCP and returns a `{ functionResponse: { name, response } }` part.
 */
export async function handleGeminiFunctionCall(
  client: SmartMcpClient,
  call: GeminiFunctionCall,
  options: ExecuteToolOptions = {},
): Promise<GeminiFunctionResponsePart> {
  const resolved = call.functionCall ?? call;
  const name = (resolved.name ?? "").trim();
  if (!name) {
    throw new SmartMcpError("Gemini functionCall is missing function name.", {
      status: 400,
      code: "invalid_function_call",
    });
  }
  const execRes = await client.executeTool(name, resolved.args ?? {}, options);
  return {
    functionResponse: {
      name,
      response: formatGeminiResponsePayload(execRes),
      ...(resolved.id ? { id: resolved.id } : {}),
    },
  };
}
