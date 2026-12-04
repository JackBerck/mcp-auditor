import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Ecosystem, PackageInfo } from "../core/model.js";
import { computeGrade, countedFindings } from "../core/scoring.js";
import type { Report, Verdict } from "../core/types.js";
import { normalizePypiName } from "../sources/packages.js";

/**
 * Trust registry: human reviews pinned to an exact version and artifact hash.
 * Schema: registry/schema/entry.schema.json. This validator mirrors it without a runtime
 * dependency; test/registry.test.ts checks both agree on the same samples.
 */

export const TIERS = ["reference", "vendor-verified", "community-reviewed", "unreviewed"] as const;
export type Tier = (typeof TIERS)[number];
export const STATUSES = ["active", "superseded", "revoked"] as const;
export type EntryStatus = (typeof STATUSES)[number];
export const VERIFY_METHODS = [
  "repository-org",
  "registry-maintainers",
  "provenance",
  "domain",
] as const;

export interface Link {
  title: string;
  url: string;
}

export interface Review {
  version: string;
  artifact: { filename: string; integrity: string };
  /** sha256 of the canonical tools/list at review time, or null with a reason. */
  toolDefinitionHash: string | null;
  toolDefinitionNote?: string;
  reviewedAt: string;
  expires: string;
  reviewers: string[];
  toolRun: {
    tool: string;
    toolVersion: string;
    rulesVersion: string;
    verdict: Verdict;
    findings: string[];
  };
  evidence: Link[];
  caveats: string[];
}

export interface RegistryEntry {
  schemaVersion: 1;
  id: string;
  ecosystem: Ecosystem;
  package: string;
  repository: string;
  publisher: {
    name: string;
    verification: { method: (typeof VERIFY_METHODS)[number]; detail: string; evidence: string }[];
  };
  tier: Tier;
  status: EntryStatus;
  revocationReason?: string;
  reviews: Review[];
}

export function defaultRegistryDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "..", "..", "registry", "entries");
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const HANDLE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const INTEGRITY_RE: Record<Ecosystem, RegExp> = {
  npm: /^sha512-[A-Za-z0-9+/]{86}==$/,
  pypi: /^sha256-[A-Za-z0-9+/]{43}=$/,
};
const TOOL_HASH_RE = /^sha256:[0-9a-f]{64}$/;
const VERDICTS: Verdict[] = ["BLOCK", "REVIEW", "OK-WITH-NOTES", "NO-FINDINGS"];
const RULE_RE = /^VMCP-[A-Z]{3}-\d{3}$/;

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const isDate = (v: unknown): v is string =>
  typeof v === "string" && DATE_RE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`));
const isHttps = (v: unknown): v is string => typeof v === "string" && /^https:\/\/\S+$/.test(v);
const nonEmpty = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;

function only(obj: Record<string, unknown>, keys: string[], where: string, errs: string[]) {
  for (const k of Object.keys(obj))
    if (!keys.includes(k)) errs.push(`${where}: unknown field "${k}"`);
}

function checkLinks(v: unknown, where: string, errs: string[], min = 0): void {
  if (!Array.isArray(v) || v.length < min) {
    errs.push(`${where}: needs at least ${min} link(s)`);
    return;
  }
  v.forEach((l, i) => {
    if (!isObj(l) || !nonEmpty(l.title) || !isHttps(l.url)) {
      errs.push(`${where}[${i}]: needs title and an https url`);
    } else only(l, ["title", "url"], `${where}[${i}]`, errs);
  });
}

/** Returns a list of problems; empty means valid. `file` is the path relative to entries/. */
export function validateEntry(entry: unknown, file?: string): string[] {
  const errs: string[] = [];
  if (!isObj(entry)) return ["entry must be a JSON object"];
  const todo = findTodo(entry, "entry");
  if (todo) errs.push(`${todo}: still contains a TODO placeholder`);
  only(
    entry,
    [
      "schemaVersion",
      "id",
      "ecosystem",
      "package",
      "repository",
      "publisher",
      "tier",
      "status",
      "revocationReason",
      "reviews",
    ],
    "entry",
    errs,
  );
  if (entry.schemaVersion !== 1) errs.push("schemaVersion must be 1");
  const eco = entry.ecosystem;
  if (eco !== "npm" && eco !== "pypi") errs.push('ecosystem must be "npm" or "pypi"');
  if (!nonEmpty(entry.package)) errs.push("package is required");
  else if (eco === "pypi" && entry.package !== normalizePypiName(entry.package)) {
    errs.push("package must be the PEP 503 normalized name");
  }
  if (typeof eco === "string" && nonEmpty(entry.package)) {
    const want = `${eco}/${entry.package}`;
    if (entry.id !== want) errs.push(`id must be "${want}"`);
    if (file !== undefined && file.replace(/\\/g, "/") !== `${want}.json`) {
      errs.push(`file must be at entries/${want}.json`);
    }
  }
  if (!isHttps(entry.repository)) errs.push("repository must be an https URL");
  if (!isObj(entry.publisher) || !nonEmpty(entry.publisher.name)) {
    errs.push("publisher.name is required");
  } else {
    only(entry.publisher, ["name", "verification"], "publisher", errs);
    const ver = entry.publisher.verification;
    if (!Array.isArray(ver) || ver.length === 0) {
      errs.push("publisher.verification needs at least one method");
    } else {
      ver.forEach((m, i) => {
        const w = `publisher.verification[${i}]`;
        if (!isObj(m)) return errs.push(`${w}: must be an object`);
        only(m, ["method", "detail", "evidence"], w, errs);
        if (!VERIFY_METHODS.includes(m.method as (typeof VERIFY_METHODS)[number])) {
          errs.push(`${w}.method must be one of ${VERIFY_METHODS.join(", ")}`);
        }
        if (!nonEmpty(m.detail)) errs.push(`${w}.detail is required`);
        if (!isHttps(m.evidence)) errs.push(`${w}.evidence must be an https URL`);
      });
    }
  }
  if (!TIERS.includes(entry.tier as Tier)) errs.push(`tier must be one of ${TIERS.join(", ")}`);
  if (!STATUSES.includes(entry.status as EntryStatus)) {
    errs.push(`status must be one of ${STATUSES.join(", ")}`);
  }
  if (entry.status === "revoked" && !nonEmpty(entry.revocationReason)) {
    errs.push("revocationReason is required when status is revoked");
  }
  if (entry.status !== "revoked" && entry.revocationReason !== undefined) {
    errs.push("revocationReason is only allowed when status is revoked");
  }
  if (!Array.isArray(entry.reviews) || entry.reviews.length === 0) {
    errs.push("reviews needs at least one review");
    return errs;
  }
  const seen = new Set<string>();
  entry.reviews.forEach((r, i) => {
    const w = `reviews[${i}]`;
    if (!isObj(r)) return errs.push(`${w}: must be an object`);
    only(
      r,
      [
        "version",
        "artifact",
        "toolDefinitionHash",
        "toolDefinitionNote",
        "reviewedAt",
        "expires",
        "reviewers",
        "toolRun",
        "evidence",
        "caveats",
      ],
      w,
      errs,
    );
    if (!nonEmpty(r.version)) errs.push(`${w}.version is required`);
    else if (seen.has(r.version)) errs.push(`${w}.version ${r.version} is listed twice`);
    else seen.add(r.version);
    const art = r.artifact;
    if (!isObj(art) || !nonEmpty(art.filename) || typeof art.integrity !== "string") {
      errs.push(`${w}.artifact needs filename and integrity`);
    } else {
      only(art, ["filename", "integrity"], `${w}.artifact`, errs);
      if ((eco === "npm" || eco === "pypi") && !INTEGRITY_RE[eco].test(art.integrity)) {
        errs.push(
          `${w}.artifact.integrity must be ${eco === "npm" ? "sha512-<base64>" : "sha256-<base64>"}`,
        );
      }
    }
    if (r.toolDefinitionHash === null) {
      if (!nonEmpty(r.toolDefinitionNote)) {
        errs.push(`${w}.toolDefinitionNote must say why toolDefinitionHash is null`);
      }
    } else if (
      typeof r.toolDefinitionHash !== "string" ||
      !TOOL_HASH_RE.test(r.toolDefinitionHash)
    ) {
      errs.push(`${w}.toolDefinitionHash must be "sha256:<64 hex>" or null`);
    }
    if (!isDate(r.reviewedAt)) errs.push(`${w}.reviewedAt must be YYYY-MM-DD`);
    if (!isDate(r.expires)) errs.push(`${w}.expires must be YYYY-MM-DD`);
    else if (isDate(r.reviewedAt)) {
      const span = (Date.parse(r.expires) - Date.parse(r.reviewedAt)) / 86_400_000;
      if (span <= 0) errs.push(`${w}.expires must be after reviewedAt`);
      if (span > 366) errs.push(`${w}.expires must be at most 366 days after reviewedAt`);
    }
    const revs = r.reviewers;
    if (
      !Array.isArray(revs) ||
      revs.length === 0 ||
      !revs.every((h) => typeof h === "string" && HANDLE_RE.test(h))
    ) {
      errs.push(`${w}.reviewers needs one or more GitHub handles`);
    } else {
      if (new Set(revs).size !== revs.length) errs.push(`${w}.reviewers has duplicates`);
      if (entry.tier === "community-reviewed" && revs.length < 2) {
        errs.push(`${w}: community-reviewed needs two independent reviewers`);
      }
    }
    const run = r.toolRun;
    if (!isObj(run)) errs.push(`${w}.toolRun is required`);
    else {
      only(
        run,
        ["tool", "toolVersion", "rulesVersion", "verdict", "findings"],
        `${w}.toolRun`,
        errs,
      );
      if (!nonEmpty(run.tool) || !nonEmpty(run.toolVersion) || !nonEmpty(run.rulesVersion)) {
        errs.push(`${w}.toolRun needs tool, toolVersion and rulesVersion`);
      }
      if (!VERDICTS.includes(run.verdict as Verdict)) errs.push(`${w}.toolRun.verdict is invalid`);
      if (run.verdict === "BLOCK")
        errs.push(`${w}: a review with a BLOCK verdict cannot be listed`);
      if (
        !Array.isArray(run.findings) ||
        !run.findings.every((f) => typeof f === "string" && RULE_RE.test(f))
      ) {
        errs.push(`${w}.toolRun.findings must be a list of rule IDs`);
      }
    }
    checkLinks(r.evidence, `${w}.evidence`, errs, 1);
    if (!Array.isArray(r.caveats) || !r.caveats.every(nonEmpty)) {
      errs.push(`${w}.caveats must be a list of strings (may be empty)`);
    }
  });
  return errs;
}

/** Finds the first string value with a TODO marker, as left by `registry submit`. */
function findTodo(v: unknown, where: string): string | undefined {
  if (typeof v === "string") return /\bTODO\b/.test(v) ? where : undefined;
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) {
      const hit = findTodo(x, `${where}[${i}]`);
      if (hit) return hit;
    }
  } else if (isObj(v)) {
    for (const [k, x] of Object.entries(v)) {
      const hit = findTodo(x, `${where}.${k}`);
      if (hit) return hit;
    }
  }
  return undefined;
}

export interface LoadedRegistry {
  entries: RegistryEntry[];
  errors: { file: string; problems: string[] }[];
}

/** Loads entries/<ecosystem>/<name>.json (scoped npm names nest one more folder). */
export async function loadRegistry(dir = defaultRegistryDir()): Promise<LoadedRegistry> {
  const out: LoadedRegistry = { entries: [], errors: [] };
  const files: string[] = [];
  const walk = async (d: string, depth: number): Promise<void> => {
    if (depth > 3) return;
    const items = await fs.readdir(d, { withFileTypes: true }).catch(() => []);
    for (const it of items) {
      const p = path.join(d, it.name);
      if (it.isDirectory()) await walk(p, depth + 1);
      else if (it.isFile() && it.name.endsWith(".json")) files.push(p);
    }
  };
  await walk(dir, 0);
  for (const f of files.sort()) {
    const rel = path.relative(dir, f).split(path.sep).join("/");
    let doc: unknown;
    try {
      doc = JSON.parse(await fs.readFile(f, "utf8"));
    } catch (e) {
      out.errors.push({ file: rel, problems: [`invalid JSON: ${(e as Error).message}`] });
      continue;
    }
    const problems = validateEntry(doc, rel);
    if (problems.length) out.errors.push({ file: rel, problems });
    else out.entries.push(doc as RegistryEntry);
  }
  return out;
}

export type MatchKind = "exact" | "version-hash-differs" | "other-version" | "none";

export interface RegistryContext {
  id: string;
  tier: Tier;
  status: EntryStatus;
  match: MatchKind;
  review?: Pick<Review, "version" | "reviewedAt" | "expires" | "reviewers" | "caveats">;
  expired?: boolean;
  revocationReason?: string;
  /** Set when the registry lowered the verdict, e.g. "REVIEW -> OK-WITH-NOTES". */
  verdictChange?: string;
  note: string;
}

export function findEntry(reg: RegistryEntry[], pkg: PackageInfo): RegistryEntry | undefined {
  return reg.find((e) => e.ecosystem === pkg.ecosystem && e.package === pkg.name);
}

export function matchPackage(entry: RegistryEntry, pkg: PackageInfo, today: Date): RegistryContext {
  const base = { id: entry.id, tier: entry.tier, status: entry.status };
  if (entry.status === "revoked") {
    return {
      ...base,
      match: "none",
      revocationReason: entry.revocationReason,
      note: `Registry entry revoked: ${entry.revocationReason}`,
    };
  }
  const review = entry.reviews.find((r) => r.version === pkg.version);
  if (!review) {
    const versions = entry.reviews.map((r) => r.version).join(", ");
    return {
      ...base,
      match: "other-version",
      note: `Reviewed versions: ${versions}. This version was not reviewed.`,
    };
  }
  const summary = {
    version: review.version,
    reviewedAt: review.reviewedAt,
    expires: review.expires,
    reviewers: review.reviewers,
    caveats: review.caveats,
  };
  if (review.artifact.integrity !== pkg.artifact.actual) {
    return {
      ...base,
      match: "version-hash-differs",
      review: summary,
      note: "Same version as the review, but the artifact hash differs. The review does not apply.",
    };
  }
  const expired = Date.parse(`${review.expires}T23:59:59Z`) < today.getTime();
  return {
    ...base,
    match: "exact",
    review: summary,
    expired,
    note: expired
      ? `Review of this exact artifact expired on ${review.expires}.`
      : `This exact artifact was reviewed on ${review.reviewedAt} (${entry.tier}).`,
  };
}

/**
 * The only way the registry affects a verdict: REVIEW may become OK-WITH-NOTES when the exact
 * artifact has an active, unexpired, non-"unreviewed" review and every finding that caused
 * REVIEW was already seen by the reviewers. Findings are never removed. BLOCK never changes.
 */
export function applyRegistry(report: Report, ctx: RegistryContext, acknowledged: string[]): void {
  report.registry = ctx;
  if (report.verdict !== "REVIEW") return;
  if (
    ctx.match !== "exact" ||
    ctx.expired ||
    ctx.status !== "active" ||
    ctx.tier === "unreviewed"
  ) {
    return;
  }
  const causes = countedFindings(report.findings).filter(
    (f) =>
      f.severity === "high" ||
      f.severity === "critical" ||
      (f.severity === "medium" && f.confidence === "high"),
  );
  if (!causes.every((f) => acknowledged.includes(f.ruleId))) return;
  report.verdict = "OK-WITH-NOTES";
  report.grade = computeGrade(report.score, report.verdict);
  ctx.verdictChange = "REVIEW -> OK-WITH-NOTES";
}

export function acknowledgedFor(entry: RegistryEntry, version: string): string[] {
  return entry.reviews.find((r) => r.version === version)?.toolRun.findings ?? [];
}
