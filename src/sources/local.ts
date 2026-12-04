import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { InstructionFile, InstructionKind, ScanInput, ToolSet } from "../core/model.js";
import { emptyInput } from "../core/model.js";
import { LIMITS, readTextBounded } from "../core/limits.js";
import { extractServers, extractSettings, looksLikeSettings } from "../parsers/config.js";
import { parseJsonc } from "../parsers/jsonc.js";
import { extractToolSet, looksLikeToolList } from "../parsers/tools.js";

/** Display path: relative to root when inside it, "~/" for home, forward slashes always. */
export function displayPath(file: string, root?: string): string {
  const abs = path.resolve(file);
  if (root) {
    const rel = path.relative(path.resolve(root), abs);
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) return rel.split(path.sep).join("/");
    if (rel === "") return path.basename(abs);
  }
  const home = os.homedir();
  if (home && (abs === home || abs.startsWith(home + path.sep)))
    return ("~" + abs.slice(home.length)).split(path.sep).join("/");
  return abs.split(path.sep).join("/");
}

function clientFromPath(file: string): string {
  const f = file.replace(/\\/g, "/").toLowerCase();
  if (f.endsWith("claude_desktop_config.json")) return "claude-desktop";
  if (
    f.endsWith("/.claude.json") ||
    f.endsWith(".mcp.json") ||
    f.includes("/.claude/") ||
    f.includes("claudecode")
  )
    return "claude-code";
  if (f.includes("/.cursor/") || f.includes("/cursor/user/")) return "cursor";
  if (f.includes("cline_mcp_settings")) return "cline";
  if (f.includes("/.codeium/windsurf/")) return "windsurf";
  if (f.includes("/.gemini/")) return "gemini-cli";
  if (f.includes("/.vscode/") || /\/code( - insiders)?\/user\//.test(f) || f.includes("vscodium"))
    return "vscode";
  return "generic";
}

export function instructionKind(file: string): InstructionKind | undefined {
  const f = file.replace(/\\/g, "/");
  const base = path.posix.basename(f);
  if (/^CLAUDE(\.local)?\.md$/i.test(base)) return "claude-md";
  if (/^AGENTS\.md$/i.test(base)) return "agents-md";
  if (/^SKILL\.md$/i.test(base)) return "skill";
  if (/\/\.claude\/commands\/.+\.md$/i.test(f)) return "command";
  if (/\/\.claude\/agents\/.+\.md$/i.test(f)) return "agent";
  if (/\/\.claude-plugin\/(plugin|marketplace)\.json$/i.test(f)) return "plugin-manifest";
  return undefined;
}

/** Load one file into the scan input. Unknown shapes become a coverage gap, never a crash. */
export async function loadFile(
  file: string,
  input: ScanInput,
  root?: string,
  clientHint?: string,
): Promise<void> {
  const shown = displayPath(file, root);
  let text: string;
  try {
    text = await readTextBounded(file);
  } catch (err) {
    input.errors.push(`${shown}: ${(err as Error).message}`);
    return;
  }
  const kind = instructionKind(file);
  if (kind && kind !== "plugin-manifest") {
    input.instructions.push({ file: shown, kind, text });
    return;
  }
  if (/\.md$/i.test(file)) {
    input.instructions.push({ file: shown, kind: "other", text });
    return;
  }
  let doc: unknown;
  try {
    doc = parseJsonc(text);
  } catch (err) {
    input.errors.push(`${shown}: not valid JSON (${(err as Error).message.slice(0, 120)})`);
    return;
  }
  if (kind === "plugin-manifest") {
    input.instructions.push({ file: shown, kind, text });
  }
  let used = false;
  if (looksLikeToolList(doc)) {
    const ts: ToolSet = extractToolSet(doc, shown, serverNameFromFile(file));
    input.toolSets.push(ts);
    used = true;
  }
  const servers = extractServers(doc, clientHint ?? clientFromPath(file), shown, text);
  if (servers.length) {
    input.servers.push(...servers);
    used = true;
  }
  if (looksLikeSettings(doc)) {
    const s = extractSettings(doc, shown);
    if (s) input.settings.push(s);
    used = true;
  }
  if (!used && kind !== "plugin-manifest") {
    input.gaps.push({ subject: shown, reason: "file format not recognized; nothing was checked" });
  }
}

function serverNameFromFile(file: string): string {
  return (
    path
      .basename(file)
      .replace(/\.(tools|tools-list|tools_list)?\.?json$/i, "")
      .replace(/[-_.]?tools(-list)?$/i, "") || "server"
  );
}

const PROJECT_FILES = [
  ".mcp.json",
  "mcp.json",
  "mcp_config.json",
  "claude_desktop_config.json",
  "cline_mcp_settings.json",
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".gemini/settings.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  "CLAUDE.md",
  "CLAUDE.local.md",
  ".claude/CLAUDE.md",
  "AGENTS.md",
  ".claude-plugin/plugin.json",
  ".claude-plugin/marketplace.json",
];
const PROJECT_DIRS = [".claude/skills", ".claude/commands", ".claude/agents", "skills"];

/** Scan a project folder: known config files plus bounded walks of skill/command dirs. */
export async function loadDirectory(dir: string): Promise<ScanInput> {
  const input = emptyInput(displayPath(dir));
  for (const rel of PROJECT_FILES) {
    const full = path.join(dir, ...rel.split("/"));
    if (await isFile(full)) await loadFile(full, input, dir);
  }
  for (const rel of PROJECT_DIRS) {
    const base = path.join(dir, ...rel.split("/"));
    for (const f of await walk(base, 6)) {
      if (/\.md$/i.test(f) && (instructionKind(f) || rel !== "skills" || /SKILL\.md$/i.test(f)))
        await loadFile(f, input, dir);
    }
  }
  for (const f of await walk(dir, 1)) {
    if (/(^|[\\/])[^\\/]*tools(-list)?\.json$/i.test(f)) await loadFile(f, input, dir);
  }
  if (
    !input.servers.length &&
    !input.toolSets.length &&
    !input.settings.length &&
    !input.instructions.length
  ) {
    input.gaps.push({
      subject: displayPath(dir),
      reason: "no MCP configs, tool lists, agent settings or instruction files found",
    });
  }
  return input;
}

export async function isFile(p: string): Promise<boolean> {
  try {
    return (await fs.lstat(p)).isFile();
  } catch {
    return false;
  }
}

/** Bounded directory walk. Never follows symlinks. Sorted output for determinism. */
export async function walk(dir: string, maxDepth: number = LIMITS.maxWalkDepth): Promise<string[]> {
  const out: string[] = [];
  async function rec(d: string, depth: number): Promise<void> {
    if (depth > maxDepth || out.length >= LIMITS.maxWalkFiles) return;
    let entries: import("node:fs").Dirent[];
    try {
      entries = await fs.readdir(d, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (out.length >= LIMITS.maxWalkFiles) return;
      if (e.isSymbolicLink()) continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) {
        if (e.name === "node_modules" || e.name === ".git") continue;
        await rec(full, depth + 1);
      } else if (e.isFile()) out.push(full);
    }
  }
  await rec(dir, 1);
  return out;
}

export async function loadPath(target: string): Promise<ScanInput> {
  const stat = await fs.stat(target).catch(() => undefined);
  if (!stat) throw new Error(`path not found: ${target}`);
  if (stat.isDirectory()) return loadDirectory(target);
  const input = emptyInput(displayPath(target));
  await loadFile(target, input, path.dirname(target));
  return input;
}

export type { InstructionFile };
