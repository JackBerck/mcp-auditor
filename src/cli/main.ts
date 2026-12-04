import { promises as fs } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { ANALYZERS } from "../analyzers/index.js";
import { runEngine } from "../core/engine.js";
import type { Analyzer, ScanInput } from "../core/model.js";
import { loadRules, defaultRulesDir, type RuleSet } from "../core/rules.js";
import { exceedsThreshold } from "../core/scoring.js";
import { IGNORE_FILE, parseSuppressions, type Suppression } from "../core/suppress.js";
import { SEVERITIES, type Report, type Severity } from "../core/types.js";
import { currentEnv, findExisting, loadDiscovered } from "../discovery/discover.js";
import { FORMATS, renderReport, type Format } from "../reporters/index.js";
import { loadPath } from "../sources/local.js";
import { TOOL_VERSION } from "../version.js";
import { loadRegistry, defaultRegistryDir } from "../registry/registry.js";
import { httpGet, offlineFetcher, type Fetcher } from "../sources/http.js";
import { defaultCacheDir } from "../sources/osv.js";
import { RefError } from "../sources/packages.js";
import { osvStatus, osvSync, prepareCheck, submitTemplate, verifyRegistryOnline } from "./check.js";
import { initCi } from "./initci.js";
import { lockCommand, verifyCommand } from "./lock.js";

export const EXIT = { OK: 0, FINDINGS: 1, USAGE: 2, FAILURE: 3, DRIFT: 4 } as const;

export interface IO {
  out: (s: string) => void;
  err: (s: string) => void;
  cwd: string;
  /** Fixed "today" for tests. */
  today?: Date;
  isTTY?: boolean;
  /** Network access for check/osv/registry. Tests pass a fake. */
  fetcher?: Fetcher;
}

export class UsageError extends Error {}

const HELP = `vouchmcp ${TOOL_VERSION}
Audit MCP servers and agent configs before you trust them. Reads files; runs nothing.

Usage:
  vouchmcp scan [path]            Scan a config file, tools-list JSON, or project folder (default: .)
  vouchmcp check <package-ref>    Download a package (no install), verify it, check it. Uses the network.
                                  Refs: npm:<name>@<version>, pypi:<name>==<version>
  vouchmcp osv sync <npm|pypi>    Download the public OSV dump for offline vulnerability checks
  vouchmcp osv status             Show offline OSV data
  vouchmcp registry list          List trust-registry entries
  vouchmcp registry show <id>     Show one entry, e.g. npm/@scope/name
  vouchmcp registry validate [dir] [--online]   Validate entries (--online re-downloads and compares hashes)
  vouchmcp registry submit <ref>  Print a pre-filled entry for reviewers to complete
  vouchmcp discover               List MCP client configs found on this machine
  vouchmcp discover --scan        Discover, then scan everything found
  vouchmcp lock [path]            Write vouchmcp.lock for configs and tool lists under path
  vouchmcp verify [path]          Compare current state with vouchmcp.lock (exit 4 on drift)
  vouchmcp report <report.json>   Convert a saved JSON report to another --format
  vouchmcp explain <RULE_ID>      Show a rule's rationale, fix and references
  vouchmcp rules                  List all rules
  vouchmcp init-ci [dir]          Write .github/workflows/vouchmcp.yml (--force to overwrite, --ref <tag|sha>)

Options:
  --format <text|json|sarif|markdown|html>  Output format (default: text)
  -o, --output <file>                   Write the report to a file
  --severity-threshold <level>          Exit 1 at or above this severity (default: high)
  --rules <dir>                         Extra rules directory (repeatable)
  --ignore-file <file>                  Suppressions file (default: ${IGNORE_FILE} in the scanned folder)
  --baseline <report.json>              Hide findings already present in an earlier JSON report
  --lockfile <file>                     Lockfile path for lock/verify (default: vouchmcp.lock)
  --experimental                        Show experimental rules (never affect the verdict)
  --offline, --no-network               Never use the network (check, osv sync and --online need it)
  --cache-dir <dir>                     Offline data folder (default: per-user cache folder)
  --no-color                            Plain text output
  --json-errors                         Print errors as JSON on stderr
  -h, --help, -v, --version

Exit codes: 0 ok, 1 findings at/above threshold, 2 usage error, 3 scan failure, 4 drift.
`;

export async function main(argv: string[], io: IO): Promise<number> {
  let jsonErrors = argv.includes("--json-errors");
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        format: { type: "string" },
        output: { type: "string", short: "o" },
        "severity-threshold": { type: "string" },
        rules: { type: "string", multiple: true },
        "ignore-file": { type: "string" },
        baseline: { type: "string" },
        lockfile: { type: "string" },
        config: { type: "string" },
        sandbox: { type: "string" },
        experimental: { type: "boolean" },
        offline: { type: "boolean" },
        "no-network": { type: "boolean" },
        "no-color": { type: "boolean" },
        "json-errors": { type: "boolean" },
        scan: { type: "boolean" },
        online: { type: "boolean" },
        "cache-dir": { type: "string" },
        "registry-dir": { type: "string" },
        force: { type: "boolean" },
        ref: { type: "string" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    });
    jsonErrors = values["json-errors"] === true;
    if (values.version) {
      io.out(`${TOOL_VERSION}\n`);
      return EXIT.OK;
    }
    const [command, ...rest] = positionals;
    if (values.help || !command) {
      io.out(HELP);
      return command || values.help ? EXIT.OK : EXIT.USAGE;
    }
    if (values.sandbox)
      throw new UsageError(
        "--sandbox (dynamic mode) is not implemented in this version; nothing was run",
      );
    if (values.config) throw new UsageError("--config is not implemented yet");

    const format = (values.format ?? "text") as Format;
    if (!FORMATS.includes(format)) throw new UsageError(`unknown --format "${format}"`);
    const threshold = (values["severity-threshold"] ?? "high") as Severity;
    if (!SEVERITIES.includes(threshold))
      throw new UsageError(`unknown --severity-threshold "${threshold}"`);
    const rules = await loadRules([
      defaultRulesDir(),
      ...(values.rules ?? []).map((r) => path.resolve(io.cwd, r)),
    ]);
    const color =
      !values["no-color"] && !process.env.NO_COLOR && io.isTTY === true && !values.output;

    const emit = async (report: Report): Promise<void> => {
      const text = renderReport(report, rules, format, { color });
      if (values.output) await fs.writeFile(path.resolve(io.cwd, values.output), text, "utf8");
      else io.out(text);
    };

    const offline = values.offline === true || values["no-network"] === true;
    const fetcher = offline ? offlineFetcher : (io.fetcher ?? httpGet);
    const cacheDir = values["cache-dir"]
      ? path.resolve(io.cwd, values["cache-dir"])
      : defaultCacheDir();
    const registryDir = values["registry-dir"]
      ? path.resolve(io.cwd, values["registry-dir"])
      : defaultRegistryDir();
    const needNetwork = (what: string) => {
      if (offline) throw new UsageError(`${what} needs the network, but --offline was given`);
    };

    const scanInput = async (
      input: ScanInput,
      scanDir: string,
      extra?: { analyzers: Analyzer[]; post: (r: Report) => void },
    ): Promise<number> => {
      addMetadataGaps(input);
      const today = io.today ?? new Date();
      const suppressions = await readSuppressions(
        values["ignore-file"]
          ? path.resolve(io.cwd, values["ignore-file"])
          : path.join(scanDir, IGNORE_FILE),
        today,
      );
      const report = await runEngine(input, {
        rules,
        analyzers: [...ANALYZERS, ...(extra?.analyzers ?? [])],
        suppressions,
        today,
        includeExperimental: values.experimental === true,
      });
      if (values.baseline) await applyBaseline(report, path.resolve(io.cwd, values.baseline));
      extra?.post(report);
      await emit(report);
      if (
        report.errors.length &&
        !report.findings.length &&
        !input.servers.length &&
        !input.toolSets.length &&
        !input.settings.length &&
        !input.instructions.length &&
        !input.packages.length
      ) {
        return EXIT.FAILURE;
      }
      return exceedsThreshold(report.findings, threshold) ? EXIT.FINDINGS : EXIT.OK;
    };

    switch (command) {
      case "scan": {
        const target = path.resolve(io.cwd, rest[0] ?? ".");
        if (/^(npm|pypi|github):/.test(rest[0] ?? ""))
          throw new UsageError("for package references use `vouchmcp check <ref>`");
        const stat = await fs.stat(target).catch(() => undefined);
        if (!stat) throw new UsageError(`path not found: ${rest[0] ?? "."}`);
        const input = await loadPath(target);
        input.target = rest[0] ?? ".";
        return scanInput(input, stat.isDirectory() ? target : path.dirname(target));
      }
      case "discover": {
        const found = await findExisting(await currentEnv(io.cwd));
        if (values.scan) return scanInput(await loadDiscovered(found), io.cwd);
        if (format === "json")
          io.out(
            JSON.stringify(
              found.map(({ path: _p, ...f }) => f),
              null,
              2,
            ) + "\n",
          );
        else if (!found.length) io.out("No known MCP client config files found.\n");
        else
          for (const f of found)
            io.out(
              `${f.client.padEnd(15)} ${f.scope.padEnd(8)} ${f.kind.padEnd(9)} ${f.display}\n`,
            );
        return EXIT.OK;
      }
      case "explain": {
        const id = (rest[0] ?? "").toUpperCase();
        const r = rules.rules.get(id);
        if (!r)
          throw new UsageError(
            `unknown rule "${rest[0] ?? ""}". Run \`vouchmcp rules\` to list rules.`,
          );
        io.out(explainRule(r));
        return EXIT.OK;
      }
      case "rules": {
        for (const r of [...rules.rules.values()].sort((a, b) => a.id.localeCompare(b.id))) {
          io.out(
            `${r.id}  ${r.severity.padEnd(8)} ${r.confidence.padEnd(6)} ${r.status === "stable" ? "" : `[${r.status}] `}${r.title}\n`,
          );
        }
        return EXIT.OK;
      }
      case "report": {
        if (!rest[0]) throw new UsageError("report needs a JSON report file");
        const report = JSON.parse(
          await fs.readFile(path.resolve(io.cwd, rest[0]), "utf8"),
        ) as Report;
        if (report.toolName !== "vouchmcp" || !Array.isArray(report.findings))
          throw new UsageError("not a vouchmcp JSON report");
        await emit(report);
        return EXIT.OK;
      }
      case "lock":
        return lockCommand(path.resolve(io.cwd, rest[0] ?? "."), values.lockfile, io);
      case "verify":
        return verifyCommand(path.resolve(io.cwd, rest[0] ?? "."), values.lockfile, io, {
          rules,
          format,
          color,
          threshold,
          emit: async (text) => {
            if (values.output)
              await fs.writeFile(path.resolve(io.cwd, values.output), text, "utf8");
            else io.out(text);
          },
        });
      case "check": {
        if (!rest[0]) throw new UsageError("check needs a package ref, e.g. npm:name@1.2.3");
        if (rest[0].startsWith("github:"))
          throw new UsageError("github: refs are not supported yet; use npm: or pypi:");
        needNetwork("check");
        const today = io.today ?? new Date();
        const prep = await prepareCheck(rest[0], { fetcher, cacheDir, registryDir, today });
        return scanInput(prep.input, io.cwd, { analyzers: [prep.extra], post: prep.post });
      }
      case "osv": {
        const today = io.today ?? new Date();
        if (rest[0] === "status") {
          await osvStatus(cacheDir, io.out);
          return EXIT.OK;
        }
        if (rest[0] !== "sync")
          throw new UsageError("usage: vouchmcp osv sync <npm|pypi> | osv status");
        needNetwork("osv sync");
        await osvSync(rest[1], { fetcher, cacheDir, registryDir, today }, io.out);
        return EXIT.OK;
      }
      case "registry":
        return registryCommand(rest, {
          dir: rest[0] === "validate" && rest[1] ? path.resolve(io.cwd, rest[1]) : registryDir,
          online: values.online === true,
          needNetwork,
          fetcher,
          io,
          format,
          scanRef: async (ref: string) => {
            const today = io.today ?? new Date();
            const prep = await prepareCheck(ref, { fetcher, cacheDir, registryDir, today });
            const report = await runEngine(prep.input, {
              rules,
              analyzers: [...ANALYZERS, prep.extra],
              today,
            });
            return submitTemplate(prep.pkg, report, today);
          },
        });
      case "init-ci": {
        const root = path.resolve(io.cwd, rest[0] ?? ".");
        const r = await initCi(root, { force: values.force === true, ref: values.ref });
        const shown = path.relative(io.cwd, r.file) || r.file;
        if (!r.written) {
          io.err(`vouchmcp: ${shown} already exists; use --force to overwrite\n`);
          return EXIT.USAGE;
        }
        io.out(
          `Wrote ${shown}${r.verify ? " (with a drift check, because vouchmcp.lock exists)" : ""}.\n` +
            "Commit it, then see findings under Security > Code scanning.\n",
        );
        return EXIT.OK;
      }
      default:
        throw new UsageError(`unknown command "${command}". Run \`vouchmcp --help\`.`);
    }
  } catch (err) {
    const usage =
      err instanceof UsageError ||
      err instanceof RefError ||
      (err as { code?: string }).code?.startsWith("ERR_PARSE_ARGS");
    const msg = (err as Error).message;
    io.err(
      jsonErrors
        ? JSON.stringify({ error: msg, kind: usage ? "usage" : "failure" }) + "\n"
        : `vouchmcp: ${msg}\n`,
    );
    return usage ? EXIT.USAGE : EXIT.FAILURE;
  }
}

interface RegistryOpts {
  dir: string;
  online: boolean;
  needNetwork: (what: string) => void;
  fetcher: Fetcher;
  io: IO;
  format: Format;
  scanRef: (ref: string) => Promise<string>;
}

async function registryCommand(rest: string[], o: RegistryOpts): Promise<number> {
  const [sub, arg] = rest;
  const { io } = o;
  if (sub === "submit") {
    if (!arg) throw new UsageError("registry submit needs a package ref");
    o.needNetwork("registry submit");
    io.out(await o.scanRef(arg));
    return EXIT.OK;
  }
  const reg = await loadRegistry(o.dir);
  switch (sub) {
    case "list":
      if (o.format === "json") io.out(JSON.stringify(reg.entries, null, 2) + "\n");
      else if (!reg.entries.length) io.out("The registry has no entries yet.\n");
      else
        for (const e of reg.entries) {
          const versions = e.reviews.map((r) => `${r.version} (until ${r.expires})`).join(", ");
          io.out(`${e.id.padEnd(50)} ${e.tier.padEnd(19)} ${e.status.padEnd(10)} ${versions}\n`);
        }
      return reg.errors.length ? EXIT.FAILURE : EXIT.OK;
    case "show": {
      const e = reg.entries.find((x) => x.id === arg);
      if (!e) throw new UsageError(`no registry entry "${arg ?? ""}"`);
      io.out(JSON.stringify(e, null, 2) + "\n");
      return EXIT.OK;
    }
    case "validate": {
      for (const bad of reg.errors) {
        for (const p of bad.problems) io.out(`${bad.file}: ${p}\n`);
      }
      let problems: string[] = [];
      if (o.online) {
        o.needNetwork("registry validate --online");
        problems = await verifyRegistryOnline(reg.entries, o.fetcher);
        for (const p of problems) io.out(`online: ${p}\n`);
      }
      const ok = !reg.errors.length && !problems.length;
      io.out(
        `${reg.entries.length} valid entr${reg.entries.length === 1 ? "y" : "ies"}, ` +
          `${reg.errors.length} invalid${o.online ? `, ${problems.length} online problem(s)` : ""}\n`,
      );
      return ok ? EXIT.OK : EXIT.FINDINGS;
    }
    default:
      throw new UsageError("usage: vouchmcp registry <list|show|validate|submit>");
  }
}

/** Every server without tool metadata gets a visible "not checked" note. */
function addMetadataGaps(input: ScanInput): void {
  const withTools = new Set(input.toolSets.map((t) => t.server));
  for (const s of input.servers) {
    if (s.disabled || withTools.has(s.name)) continue;
    const already = input.gaps.some((g) => g.subject === s.name);
    if (!already)
      input.gaps.push({
        subject: s.name,
        reason: "config only: tool descriptions and package contents were not checked",
      });
  }
}

async function readSuppressions(file: string, today: Date): Promise<Suppression[]> {
  const text = await fs.readFile(file, "utf8").catch(() => undefined);
  if (text === undefined) return [];
  try {
    return parseSuppressions(text, today);
  } catch (err) {
    throw new UsageError((err as Error).message);
  }
}

async function applyBaseline(report: Report, file: string): Promise<void> {
  const base = JSON.parse(await fs.readFile(file, "utf8")) as Report;
  const known = new Set((base.findings ?? []).map((f) => f.id));
  for (const f of report.findings) {
    if (known.has(f.id) && !f.suppressed)
      f.suppressed = { reason: "present in baseline", expires: "baseline" };
  }
}

export function explainRule(r: RuleSet["rules"] extends Map<string, infer R> ? R : never): string {
  const lines = [
    `${r.id}: ${r.title}`,
    `Severity: ${r.severity}  Confidence: ${r.confidence}  Status: ${r.status}`,
    "",
    "Why it matters:",
    indent(r.rationale),
    "",
    "How to fix:",
    indent(r.remediation),
  ];
  if (r.example) lines.push("", "Example:", indent(r.example));
  const maps = Object.entries(r.mappings)
    .filter(([, v]) => v && v.length)
    .map(([k, v]) => `${k}: ${v!.join(", ")}`);
  if (r.cwe.length) maps.unshift(`CWE: ${r.cwe.join(", ")}`);
  if (maps.length) lines.push("", "Mappings:", ...maps.map((m) => `  ${m}`));
  if (r.references.length)
    lines.push("", "References:", ...r.references.map((x) => `  - ${x.title}: ${x.url}`));
  lines.push(
    "",
    `Suppress (needs a reason and an expiry date) in ${IGNORE_FILE}:`,
    `  suppressions:`,
    `    - rule: ${r.id}`,
    `      reason: "<why this is acceptable here>"`,
    `      expires: YYYY-MM-DD`,
  );
  return lines.join("\n") + "\n";
}

function indent(s: string): string {
  return s
    .trim()
    .split("\n")
    .map((l) => `  ${l}`)
    .join("\n");
}
