import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { AREAS, CONFIDENCES, SEVERITIES, type RuleMeta } from "./types.js";

export const RULE_ID_RE = /^VMCP-(CFG|TMD|DRF|SUP|SRC|AUT|FLW|AGT|SYS)-\d{3}$/;

/** Rules ship next to dist/ and src/: <pkg>/rules. */
export function defaultRulesDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "..", "..", "rules");
}

export class RuleError extends Error {}

export interface RuleSet {
  version: string;
  rules: Map<string, RuleMeta>;
}

export async function loadRules(dirs: string[] = [defaultRulesDir()]): Promise<RuleSet> {
  const rules = new Map<string, RuleMeta>();
  let version = "unknown";
  for (const [i, dir] of dirs.entries()) {
    if (i === 0) {
      version = (
        await fs.readFile(path.join(dir, "VERSION"), "utf8").catch(() => "unknown")
      ).trim();
    }
    const files = (await fs.readdir(dir)).filter((f) => f.endsWith(".yml")).sort();
    for (const file of files) {
      const full = path.join(dir, file);
      const doc = parseYaml(await fs.readFile(full, "utf8")) as unknown;
      const list = Array.isArray(doc) ? doc : [doc];
      for (const raw of list) {
        const rule = validateRule(raw, full);
        if (rules.has(rule.id) && i === 0)
          throw new RuleError(`duplicate rule id ${rule.id} in ${full}`);
        rules.set(rule.id, rule);
      }
    }
  }
  return { version, rules };
}

function str(o: Record<string, unknown>, key: string, where: string): string {
  const v = o[key];
  if (typeof v !== "string" || v.trim() === "")
    throw new RuleError(`${where}: "${key}" must be a non-empty string`);
  return v.trim();
}

function strList(v: unknown, where: string, key: string): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) {
    throw new RuleError(`${where}: "${key}" must be a list of strings`);
  }
  return v as string[];
}

export function validateRule(raw: unknown, file: string): RuleMeta {
  if (!raw || typeof raw !== "object") throw new RuleError(`${file}: rule must be a mapping`);
  const o = raw as Record<string, unknown>;
  const id = str(o, "id", file);
  const where = `${file} (${id})`;
  if (!RULE_ID_RE.test(id)) throw new RuleError(`${where}: id must match ${RULE_ID_RE}`);
  const area = id.split("-")[1] as RuleMeta["area"];
  if (!AREAS.includes(area)) throw new RuleError(`${where}: unknown area`);
  const severity = str(o, "severity", where) as RuleMeta["severity"];
  if (!SEVERITIES.includes(severity)) throw new RuleError(`${where}: bad severity "${severity}"`);
  const confidence = str(o, "confidence", where) as RuleMeta["confidence"];
  if (!CONFIDENCES.includes(confidence))
    throw new RuleError(`${where}: bad confidence "${confidence}"`);
  const status = (o.status ?? "stable") as RuleMeta["status"];
  if (!["stable", "experimental", "deprecated"].includes(status))
    throw new RuleError(`${where}: bad status`);
  const refsRaw = o.references ?? [];
  if (!Array.isArray(refsRaw)) throw new RuleError(`${where}: references must be a list`);
  const references = refsRaw.map((r, n) => {
    const ro = r as Record<string, unknown>;
    if (
      typeof ro?.title !== "string" ||
      typeof ro?.url !== "string" ||
      !/^https:\/\//.test(ro.url)
    ) {
      throw new RuleError(`${where}: references[${n}] needs title and https url`);
    }
    return { title: ro.title, url: ro.url };
  });
  if (area !== "SYS" && references.length === 0)
    throw new RuleError(`${where}: at least one reference required`);
  const m = (o.mappings ?? {}) as Record<string, unknown>;
  const cwe = strList(o.cwe, where, "cwe");
  for (const c of cwe) if (!/^CWE-\d+$/.test(c)) throw new RuleError(`${where}: bad CWE "${c}"`);
  return {
    id,
    title: str(o, "title", where),
    area,
    severity,
    confidence,
    status,
    rationale: str(o, "rationale", where),
    remediation: str(o, "remediation", where),
    ...(typeof o.example === "string" ? { example: o.example } : {}),
    references,
    cwe,
    mappings: {
      owaspMcp: strList(m.owaspMcp, where, "mappings.owaspMcp"),
      owaspLlm: strList(m.owaspLlm, where, "mappings.owaspLlm"),
      owaspAgentic: strList(m.owaspAgentic, where, "mappings.owaspAgentic"),
      mcpSpec: strList(m.mcpSpec, where, "mappings.mcpSpec"),
    },
    ...(o.params && typeof o.params === "object"
      ? { params: o.params as Record<string, unknown> }
      : {}),
  };
}
