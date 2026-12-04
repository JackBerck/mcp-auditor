import type { PromptDef, ResourceDef, ToolDef, ToolSet } from "../core/model.js";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

/**
 * Accepted shapes (saved from a handshake or written by hand):
 * - { tools: [...] , prompts?: [...], resources?: [...] }
 * - { result: { tools: [...] } }               raw JSON-RPC response
 * - { servers: { name: { tools: [...] } } }     multi-server bundle (our own export format)
 * - [ ...tools ]                                bare array
 */
export function looksLikeToolList(doc: unknown): boolean {
  if (Array.isArray(doc))
    return (
      doc.length > 0 &&
      doc.every(
        (t) => isObj(t) && typeof t.name === "string" && ("inputSchema" in t || "description" in t),
      )
    );
  if (!isObj(doc)) return false;
  if (Array.isArray(doc.tools)) return true;
  if (isObj(doc.result) && Array.isArray(doc.result.tools)) return true;
  return false;
}

function toTool(t: unknown): ToolDef | undefined {
  if (!isObj(t) || typeof t.name !== "string") return undefined;
  const tool: ToolDef = { name: t.name };
  if (typeof t.title === "string") tool.title = t.title;
  if (typeof t.description === "string") tool.description = t.description;
  if (t.inputSchema !== undefined) tool.inputSchema = t.inputSchema;
  if (t.outputSchema !== undefined) tool.outputSchema = t.outputSchema;
  if (isObj(t.annotations)) tool.annotations = t.annotations;
  return tool;
}

export function extractToolSet(doc: unknown, sourceFile: string, fallbackName: string): ToolSet {
  const body: Obj = Array.isArray(doc)
    ? { tools: doc }
    : isObj(doc) && isObj(doc.result)
      ? doc.result
      : (doc as Obj);
  const tools = (Array.isArray(body.tools) ? body.tools : [])
    .map(toTool)
    .filter((t): t is ToolDef => !!t);
  const prompts: PromptDef[] = (Array.isArray(body.prompts) ? body.prompts : [])
    .filter((p): p is Obj => isObj(p) && typeof p.name === "string")
    .map((p) => ({
      name: p.name as string,
      ...(typeof p.description === "string" ? { description: p.description } : {}),
      ...(Array.isArray(p.arguments) ? { arguments: p.arguments as PromptDef["arguments"] } : {}),
    }));
  const resources: ResourceDef[] = (Array.isArray(body.resources) ? body.resources : [])
    .filter((r): r is Obj => isObj(r) && typeof r.uri === "string")
    .map((r) => ({
      uri: r.uri as string,
      ...(typeof r.name === "string" ? { name: r.name } : {}),
      ...(typeof r.description === "string" ? { description: r.description } : {}),
      ...(typeof r.mimeType === "string" ? { mimeType: r.mimeType } : {}),
    }));
  const server =
    isObj(doc) && typeof doc.server === "string"
      ? doc.server
      : isObj(doc) && isObj(doc.serverInfo) && typeof doc.serverInfo.name === "string"
        ? doc.serverInfo.name
        : fallbackName;
  const ts: ToolSet = { server, sourceFile, tools, prompts, resources };
  if (isObj(doc) && typeof doc.instructions === "string") ts.instructions = doc.instructions;
  return ts;
}
