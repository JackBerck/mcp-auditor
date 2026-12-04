import type { AgentSettings, HookCommand, ServerEntry } from "../core/model.js";
import { lineOfKey } from "./jsonc.js";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const strArr = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
const strMap = (v: unknown): Record<string, string> => {
  const out: Record<string, string> = {};
  if (isObj(v)) for (const [k, val] of Object.entries(v)) if (typeof val === "string") out[k] = val;
  return out;
};

function transportOf(o: Obj, url: string | undefined): ServerEntry["transport"] {
  const t =
    typeof o.type === "string" ? o.type : typeof o.transport === "string" ? o.transport : undefined;
  if (t === "stdio") return "stdio";
  if (t === "sse") return "sse";
  if (t === "http" || t === "streamable-http" || t === "streamableHttp") return "http";
  if (typeof o.command === "string") return "stdio";
  if (url) return /\/sse\/?$/.test(url) ? "sse" : "http";
  return "unknown";
}

function toEntry(
  name: string,
  o: Obj,
  client: string,
  sourceFile: string,
  pointer: string,
  text?: string,
): ServerEntry {
  const url =
    typeof o.url === "string"
      ? o.url
      : typeof o.serverUrl === "string"
        ? o.serverUrl
        : typeof o.httpUrl === "string"
          ? o.httpUrl
          : undefined;
  const entry: ServerEntry = {
    name,
    client,
    sourceFile,
    pointer,
    transport: transportOf(o, url),
    args: strArr(o.args),
    env: strMap(o.env),
    headers: strMap(o.headers),
    disabled: o.disabled === true || o.enabled === false,
  };
  if (typeof o.command === "string") entry.command = o.command;
  if (url) entry.url = url;
  if (typeof o.cwd === "string") entry.cwd = o.cwd;
  const line = text ? lineOfKey(text, name) : undefined;
  if (line) entry.line = line;
  return entry;
}

function readServerMap(
  map: unknown,
  client: string,
  file: string,
  base: string,
  text?: string,
): ServerEntry[] {
  if (!isObj(map)) return [];
  return Object.keys(map)
    .sort()
    .filter((name) => isObj(map[name]))
    .map((name) => toEntry(name, map[name] as Obj, client, file, `${base}.${name}`, text));
}

/**
 * Extract MCP servers from any supported client config shape:
 * - { mcpServers: {...} }            Claude Desktop, Claude Code .mcp.json, Cursor, Windsurf, Cline, Gemini CLI
 * - { servers: {...} }               VS Code mcp.json
 * - { mcp: { servers: {...} } }      VS Code settings.json (older form)
 * - { projects: { <dir>: { mcpServers } } }  Claude Code ~/.claude.json local scope
 */
export function extractServers(
  doc: unknown,
  client: string,
  file: string,
  text?: string,
): ServerEntry[] {
  if (!isObj(doc)) return [];
  const out: ServerEntry[] = [];
  out.push(...readServerMap(doc.mcpServers, client, file, "mcpServers", text));
  if (isObj(doc.servers)) out.push(...readServerMap(doc.servers, client, file, "servers", text));
  if (isObj(doc.mcp) && isObj(doc.mcp.servers))
    out.push(...readServerMap(doc.mcp.servers, client, file, "mcp.servers", text));
  if (isObj(doc.projects)) {
    for (const dir of Object.keys(doc.projects).sort()) {
      const p = doc.projects[dir];
      if (isObj(p))
        out.push(
          ...readServerMap(
            p.mcpServers,
            client,
            file,
            `projects[${JSON.stringify(dir)}].mcpServers`,
            text,
          ),
        );
    }
  }
  return out;
}

export function looksLikeSettings(doc: unknown): boolean {
  return (
    isObj(doc) &&
    (isObj(doc.permissions) ||
      isObj(doc.hooks) ||
      "enableAllProjectMcpServers" in doc ||
      isObj(doc.extraKnownMarketplaces))
  );
}

export function settingsScopeFromPath(file: string): AgentSettings["scope"] {
  const f = file.replace(/\\/g, "/");
  if (/managed-settings\.json$/.test(f)) return "managed";
  if (/\.claude\/settings\.local\.json$/.test(f)) return "local";
  if (/(^|\/)\.claude\/settings\.json$/.test(f))
    return /(^|\/)(home\/[^/]+|Users\/[^/]+)\/\.claude\//i.test(f) ? "user" : "project";
  return "unknown";
}

/** Parse a Claude Code settings file: permissions, hooks, marketplace sources. */
export function extractSettings(
  doc: unknown,
  file: string,
  scope?: AgentSettings["scope"],
): AgentSettings | undefined {
  if (!looksLikeSettings(doc) || !isObj(doc)) return undefined;
  const perms = isObj(doc.permissions) ? doc.permissions : {};
  const hooks: HookCommand[] = [];
  if (isObj(doc.hooks)) {
    for (const event of Object.keys(doc.hooks).sort()) {
      const groups = doc.hooks[event];
      if (!Array.isArray(groups)) continue;
      groups.forEach((g, gi) => {
        if (!isObj(g)) return;
        const list = Array.isArray(g.hooks) ? g.hooks : [];
        list.forEach((h, hi) => {
          if (isObj(h) && typeof h.command === "string") {
            hooks.push({
              event,
              ...(typeof g.matcher === "string" ? { matcher: g.matcher } : {}),
              command: h.command,
              pointer: `hooks.${event}[${gi}].hooks[${hi}].command`,
            });
          }
        });
      });
    }
  }
  const marketplaces: AgentSettings["marketplaces"] = [];
  if (isObj(doc.extraKnownMarketplaces)) {
    for (const name of Object.keys(doc.extraKnownMarketplaces).sort()) {
      const m = doc.extraKnownMarketplaces[name];
      const src = isObj(m) && isObj(m.source) ? m.source : {};
      const source = [src.source, src.repo, src.url, src.path]
        .filter((x) => typeof x === "string")
        .join(":");
      marketplaces.push({ name, source, pointer: `extraKnownMarketplaces.${name}` });
    }
  }
  const settings: AgentSettings = {
    file,
    scope: scope ?? settingsScopeFromPath(file),
    allow: strArr(perms.allow),
    deny: strArr(perms.deny),
    ask: strArr(perms.ask),
    hooks,
    marketplaces,
  };
  if (typeof perms.defaultMode === "string") settings.defaultMode = perms.defaultMode;
  if (typeof doc.enableAllProjectMcpServers === "boolean")
    settings.enableAllProjectMcpServers = doc.enableAllProjectMcpServers;
  return settings;
}
