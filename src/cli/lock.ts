import { promises as fs } from "node:fs";
import path from "node:path";
import { runEngine } from "../core/engine.js";
import { buildLock, diffLock, LOCKFILE_NAME, parseLock } from "../core/lockfile.js";
import type { Analyzer } from "../core/model.js";
import type { RuleSet } from "../core/rules.js";
import type { Severity } from "../core/types.js";
import { renderReport, type Format } from "../reporters/index.js";
import { displayPath, loadPath } from "../sources/local.js";
import { TOOL_VERSION } from "../version.js";
import type { IO } from "./main.js";

function lockPath(
  target: string,
  isDir: boolean,
  explicit: string | undefined,
  cwd: string,
): string {
  if (explicit) return path.resolve(cwd, explicit);
  return path.join(isDir ? target : path.dirname(target), LOCKFILE_NAME);
}

export async function lockCommand(
  target: string,
  explicit: string | undefined,
  io: IO,
): Promise<number> {
  const stat = await fs.stat(target).catch(() => undefined);
  if (!stat) {
    io.err(`vouchmcp: path not found: ${target}\n`);
    return 2;
  }
  const input = await loadPath(target);
  if (!input.servers.length && !input.toolSets.length) {
    io.err("vouchmcp: nothing to lock (no MCP servers or tool lists found)\n");
    return 3;
  }
  const lock = buildLock(input, `vouchmcp ${TOOL_VERSION}`);
  const file = lockPath(target, stat.isDirectory(), explicit, io.cwd);
  await fs.writeFile(file, JSON.stringify(lock, null, 2) + "\n", "utf8");
  io.out(
    `Locked ${Object.keys(lock.servers).length} server(s) and ${Object.keys(lock.toolSets).length} tool list(s) in ${displayPath(file, io.cwd)}\n`,
  );
  return 0;
}

export async function verifyCommand(
  target: string,
  explicit: string | undefined,
  io: IO,
  opts: {
    rules: RuleSet;
    format: Format;
    color: boolean;
    threshold: Severity;
    emit?: (text: string) => Promise<void>;
  },
): Promise<number> {
  const stat = await fs.stat(target).catch(() => undefined);
  if (!stat) {
    io.err(`vouchmcp: path not found: ${target}\n`);
    return 2;
  }
  const file = lockPath(target, stat.isDirectory(), explicit, io.cwd);
  const text = await fs.readFile(file, "utf8").catch(() => undefined);
  if (text === undefined) {
    io.err(
      `vouchmcp: lockfile not found: ${displayPath(file, io.cwd)}. Run \`vouchmcp lock\` first.\n`,
    );
    return 2;
  }
  let locked;
  try {
    locked = parseLock(text);
  } catch (err) {
    io.err(`vouchmcp: ${(err as Error).message}\n`);
    return 2;
  }
  const input = await loadPath(target);
  const current = buildLock(input, `vouchmcp ${TOOL_VERSION}`);
  const drift = diffLock(locked, current, displayPath(file, io.cwd));
  const driftAnalyzer: Analyzer = { id: "drift", analyze: () => drift };
  const report = await runEngine(
    { ...input, gaps: [], target: `${input.target} vs ${displayPath(file, io.cwd)}` },
    { rules: opts.rules, analyzers: [driftAnalyzer], ...(io.today ? { today: io.today } : {}) },
  );
  const rendered = renderReport(report, opts.rules, opts.format, { color: opts.color });
  if (opts.emit) await opts.emit(rendered);
  else io.out(rendered);
  return report.findings.some((f) => !f.suppressed) ? 4 : 0;
}
