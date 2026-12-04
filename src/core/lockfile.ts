import type { ScanInput, ServerEntry, ToolDef, ToolSet } from "./model.js";
import { hashJson } from "./hash.js";
import { packageLaunch, unwrap } from "../analyzers/cmdline.js";
import type { RawFinding } from "./types.js";

export const LOCKFILE_NAME = "vouchmcp.lock";

export interface LockedServer {
  client: string;
  sourceFile: string;
  transport: string;
  /** Hash of command, args, url, env/header *names* (values excluded so secrets never land in the lock). */
  launchHash: string;
  /** Human-readable launch summary with values of env/headers left out. */
  launch: string;
  package?: { ecosystem: string; spec: string; version?: string };
}

export interface LockedToolSet {
  sourceFile: string;
  definitionHash: string;
  tools: Record<string, string>;
  prompts: Record<string, string>;
  resources: Record<string, string>;
}

export interface Lockfile {
  lockfileVersion: 1;
  generatedBy: string;
  servers: Record<string, LockedServer>;
  toolSets: Record<string, LockedToolSet>;
}

/** Fields that change without a behaviour change (2026-07-28 cache hints, _meta). */
const VOLATILE_KEYS = new Set(["ttlMs", "cacheScope", "_meta"]);

function stripVolatile(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stripVolatile);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v))
      if (!VOLATILE_KEYS.has(k)) out[k] = stripVolatile(val);
    return out;
  }
  return v;
}

export function toolHash(t: ToolDef): string {
  return hashJson(
    stripVolatile({
      name: t.name,
      title: t.title,
      description: t.description,
      inputSchema: t.inputSchema,
      outputSchema: t.outputSchema,
      annotations: t.annotations,
    }),
  );
}

export function serverKey(s: ServerEntry): string {
  return `${s.sourceFile}#${s.pointer}`;
}

export function lockServer(s: ServerEntry): LockedServer {
  const material = {
    transport: s.transport,
    command: s.command ?? null,
    args: s.args,
    url: s.url ?? null,
    envNames: Object.keys(s.env).sort(),
    headerNames: Object.keys(s.headers).sort(),
    cwd: s.cwd ?? null,
  };
  const locked: LockedServer = {
    client: s.client,
    sourceFile: s.sourceFile,
    transport: s.transport,
    launchHash: hashJson(material),
    launch: s.url
      ? s.url.replace(/\?.*$/, "?…")
      : [s.command ?? "", ...s.args.map((a) => (a.length > 60 ? `${a.slice(0, 20)}…` : a))]
          .join(" ")
          .trim(),
  };
  if (s.command) {
    const pkg = packageLaunch(unwrap(s.command, s.args));
    if (pkg)
      locked.package = {
        ecosystem: pkg.ecosystem,
        spec: pkg.spec,
        ...(pkg.version ? { version: pkg.version } : {}),
      };
  }
  return locked;
}

export function lockToolSet(ts: ToolSet): LockedToolSet {
  const tools: Record<string, string> = {};
  for (const t of [...ts.tools].sort((a, b) => a.name.localeCompare(b.name)))
    tools[t.name] = toolHash(t);
  const prompts: Record<string, string> = {};
  for (const p of [...ts.prompts].sort((a, b) => a.name.localeCompare(b.name)))
    prompts[p.name] = hashJson(stripVolatile(p));
  const resources: Record<string, string> = {};
  for (const r of [...ts.resources].sort((a, b) => a.uri.localeCompare(b.uri)))
    resources[r.uri] = hashJson(stripVolatile(r));
  return {
    sourceFile: ts.sourceFile,
    definitionHash: hashJson({ tools, prompts, resources, instructions: ts.instructions ?? null }),
    tools,
    prompts,
    resources,
  };
}

export function buildLock(input: ScanInput, generatedBy: string): Lockfile {
  const servers: Record<string, LockedServer> = {};
  for (const s of [...input.servers].sort((a, b) => serverKey(a).localeCompare(serverKey(b))))
    servers[serverKey(s)] = lockServer(s);
  const toolSets: Record<string, LockedToolSet> = {};
  for (const ts of [...input.toolSets].sort((a, b) => a.server.localeCompare(b.server)))
    toolSets[ts.server] = lockToolSet(ts);
  return { lockfileVersion: 1, generatedBy, servers, toolSets };
}

export function parseLock(text: string): Lockfile {
  const doc = JSON.parse(text) as Lockfile;
  if (
    doc?.lockfileVersion !== 1 ||
    typeof doc.servers !== "object" ||
    typeof doc.toolSets !== "object"
  ) {
    throw new Error("not a vouchmcp lockfile (lockfileVersion 1)");
  }
  return doc;
}

/** Compare the locked state with the current state. Every difference is a DRF finding. */
export function diffLock(locked: Lockfile, current: Lockfile, lockName: string): RawFinding[] {
  const out: RawFinding[] = [];
  const at = (pointer: string) => ({ location: { file: lockName, pointer } });

  for (const key of Object.keys(current.servers).sort()) {
    const now = current.servers[key]!;
    const was = locked.servers[key];
    const name = key.split("#").pop()!.split(".").pop()!;
    if (!was) {
      out.push({
        ruleId: "VMCP-DRF-007",
        subject: name,
        message: `Server "${name}" in ${now.sourceFile} is not in the lockfile.`,
        evidence: { ...at(`servers[${key}]`), snippet: now.launch },
      });
      continue;
    }
    if (was.launchHash !== now.launchHash) {
      const pkgChange =
        was.package &&
        now.package &&
        was.package.spec !== now.package.spec &&
        was.launchHash !== now.launchHash;
      if (pkgChange && was.package!.version !== now.package!.version) {
        out.push({
          ruleId: "VMCP-DRF-004",
          subject: name,
          message: `Package for "${name}" changed from ${was.package!.spec} to ${now.package!.spec}.`,
          evidence: {
            ...at(`servers[${key}].package`),
            snippet: `${was.package!.spec} -> ${now.package!.spec}`,
          },
        });
      } else {
        out.push({
          ruleId: "VMCP-DRF-005",
          subject: name,
          message: `Launch command or URL for "${name}" changed since it was locked.`,
          evidence: {
            ...at(`servers[${key}].launchHash`),
            snippet: `was: ${was.launch} | now: ${now.launch}`,
          },
        });
      }
    }
  }
  for (const key of Object.keys(locked.servers).sort()) {
    if (!current.servers[key]) {
      const name = key.split("#").pop()!.split(".").pop()!;
      out.push({
        ruleId: "VMCP-DRF-008",
        subject: name,
        message: `Locked server "${name}" is no longer configured.`,
        evidence: at(`servers[${key}]`),
      });
    }
  }

  for (const server of Object.keys(current.toolSets).sort()) {
    const now = current.toolSets[server]!;
    const was = locked.toolSets[server];
    if (!was) {
      out.push({
        ruleId: "VMCP-DRF-007",
        subject: server,
        message: `Tool list for "${server}" is not in the lockfile.`,
        evidence: at(`toolSets[${server}]`),
        discriminator: "toolset",
      });
      continue;
    }
    if (was.definitionHash === now.definitionHash) continue;
    for (const kind of ["tools", "prompts", "resources"] as const) {
      for (const item of Object.keys(now[kind]).sort()) {
        if (!(item in was[kind])) {
          out.push({
            ruleId: "VMCP-DRF-002",
            subject: `${server}/${item}`,
            message: `New ${kind.slice(0, -1)} "${item}" appeared on "${server}" since it was locked.`,
            evidence: at(`toolSets[${server}].${kind}[${item}]`),
          });
        } else if (was[kind][item] !== now[kind][item]) {
          out.push({
            ruleId: "VMCP-DRF-001",
            subject: `${server}/${item}`,
            message: `Definition of ${kind.slice(0, -1)} "${item}" on "${server}" changed since it was locked (possible rug pull).`,
            evidence: {
              ...at(`toolSets[${server}].${kind}[${item}]`),
              snippet: `${was[kind][item]!.slice(0, 19)}… -> ${now[kind][item]!.slice(0, 19)}…`,
            },
          });
        }
      }
      for (const item of Object.keys(was[kind]).sort()) {
        if (!(item in now[kind])) {
          out.push({
            ruleId: "VMCP-DRF-003",
            subject: `${server}/${item}`,
            message: `${kind.slice(0, -1)} "${item}" was removed from "${server}".`,
            evidence: at(`toolSets[${server}].${kind}[${item}]`),
          });
        }
      }
    }
    const itemsSame = (["tools", "prompts", "resources"] as const).every(
      (k) => JSON.stringify(was[k]) === JSON.stringify(now[k]),
    );
    if (itemsSame) {
      out.push({
        ruleId: "VMCP-DRF-001",
        subject: server,
        message: `Server instructions for "${server}" changed since it was locked.`,
        evidence: at(`toolSets[${server}].definitionHash`),
        discriminator: "instructions",
      });
    }
  }
  for (const server of Object.keys(locked.toolSets).sort()) {
    if (!current.toolSets[server]) {
      out.push({
        ruleId: "VMCP-DRF-003",
        subject: server,
        message: `Locked tool list for "${server}" is missing now.`,
        evidence: at(`toolSets[${server}]`),
        discriminator: "toolset",
      });
    }
  }
  return out;
}
