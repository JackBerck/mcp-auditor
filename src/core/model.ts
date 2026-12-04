import type { CoverageGap, RawFinding, RuleMeta } from "./types.js";

/** One MCP server as configured in some client. Normalized across client formats. */
export interface ServerEntry {
  name: string;
  /** Client id, e.g. "claude-desktop", "claude-code", "cursor", "vscode", "generic". */
  client: string;
  /** Display path of the config file, forward slashes. */
  sourceFile: string;
  /** Logical pointer to the entry, e.g. "mcpServers.github". */
  pointer: string;
  transport: "stdio" | "http" | "sse" | "unknown";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
  cwd?: string;
  disabled: boolean;
  /** 1-based line of the entry in the source file, when known. */
  line?: number;
}

export interface ToolDef {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: Record<string, unknown>;
}

export interface PromptDef {
  name: string;
  description?: string;
  arguments?: { name: string; description?: string; required?: boolean }[];
}

export interface ResourceDef {
  uri: string;
  name?: string;
  description?: string;
  mimeType?: string;
}

/** The metadata a server advertises: from a saved tools/list file or a handshake. */
export interface ToolSet {
  server: string;
  sourceFile: string;
  tools: ToolDef[];
  prompts: PromptDef[];
  resources: ResourceDef[];
  /** Server-level instructions from initialize, if captured. */
  instructions?: string;
}

export interface HookCommand {
  event: string;
  matcher?: string;
  command: string;
  pointer: string;
}

/** A Claude Code style settings file (.claude/settings*.json). */
export interface AgentSettings {
  file: string;
  scope: "user" | "project" | "local" | "managed" | "unknown";
  allow: string[];
  deny: string[];
  ask: string[];
  defaultMode?: string;
  hooks: HookCommand[];
  enableAllProjectMcpServers?: boolean;
  marketplaces: { name: string; source: string; pointer: string }[];
}

export type InstructionKind =
  "claude-md" | "agents-md" | "skill" | "command" | "agent" | "plugin-manifest" | "other";

/** Free text an agent reads as instructions: CLAUDE.md, SKILL.md, command files, etc. */
export interface InstructionFile {
  file: string;
  kind: InstructionKind;
  text: string;
}

export interface ScanInput {
  /** What the user asked to scan, for the report header. */
  target: string;
  servers: ServerEntry[];
  toolSets: ToolSet[];
  settings: AgentSettings[];
  instructions: InstructionFile[];
  gaps: CoverageGap[];
  errors: string[];
}

export function emptyInput(target: string): ScanInput {
  return {
    target,
    servers: [],
    toolSets: [],
    settings: [],
    instructions: [],
    gaps: [],
    errors: [],
  };
}

export interface AnalyzerContext {
  rule(id: string): RuleMeta | undefined;
  /** Rule param with a default; analyzers must not crash on missing params. */
  param<T>(ruleId: string, key: string, fallback: T): T;
}

/** Plugin interface: an analyzer turns normalized input into raw findings. */
export interface Analyzer {
  id: string;
  analyze(input: ScanInput, ctx: AnalyzerContext): RawFinding[] | Promise<RawFinding[]>;
}
