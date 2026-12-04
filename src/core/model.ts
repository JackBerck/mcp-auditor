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

export type Ecosystem = "npm" | "pypi";

/** A published package artifact, fetched and unpacked in memory by `check`. Never executed. */
export interface PackageInfo {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Canonical ref, e.g. "npm:@scope/name@1.2.3" or "pypi:name==1.2.3". */
  ref: string;
  artifact: {
    url: string;
    filename: string;
    /** Registry-declared hash, SRI style: "sha512-<base64>" or "sha256-<base64>". */
    declared?: string;
    /** Hash of the bytes we downloaded, same algorithm as `declared`. */
    actual: string;
    /** True if `declared` and `actual` match. Undefined when the registry declared none. */
    matches?: boolean;
    kind: "npm-tarball" | "wheel" | "sdist";
  };
  /** First publish of any version (ISO). */
  createdAt?: string;
  /** Publish time of this version (ISO). */
  publishedAt?: string;
  /** Newest publish of any version (ISO). */
  lastPublishAt?: string;
  maintainers: string[];
  /** Declared source repository, normalized to https://host/owner/repo when possible. */
  repository?: string;
  license?: string;
  /** Deprecation message (npm) or yank reason (PyPI). */
  deprecated?: string;
  yanked?: boolean;
  /** Commands that run on install, by hook name. */
  installScripts: Record<string, string>;
  /** Fields where the registry metadata and the unpacked manifest disagree. */
  manifestMismatch: string[];
  provenance?: {
    /** Source repository the attestation names. Signature is NOT verified by vouchmcp. */
    sourceRepo?: string;
    commit?: string;
    /** False if the attestation subject digest does not match the downloaded bytes. */
    subjectMatches?: boolean;
  };
  /** OSV result from the offline cache; undefined when the cache was not available. */
  osv?: {
    syncedAt: string;
    hits: { id: string; aliases: string[]; summary: string; malicious: boolean }[];
  };
  files: { path: string; size: number }[];
  warnings: string[];
}

export interface ScanInput {
  /** What the user asked to scan, for the report header. */
  target: string;
  servers: ServerEntry[];
  toolSets: ToolSet[];
  settings: AgentSettings[];
  instructions: InstructionFile[];
  packages: PackageInfo[];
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
    packages: [],
    gaps: [],
    errors: [],
  };
}

export interface AnalyzerContext {
  /** Fixed "now" for age checks, so tests and reports are reproducible. */
  today: Date;
  rule(id: string): RuleMeta | undefined;
  /** Rule param with a default; analyzers must not crash on missing params. */
  param<T>(ruleId: string, key: string, fallback: T): T;
}

/** Plugin interface: an analyzer turns normalized input into raw findings. */
export interface Analyzer {
  id: string;
  analyze(input: ScanInput, ctx: AnalyzerContext): RawFinding[] | Promise<RawFinding[]>;
}
