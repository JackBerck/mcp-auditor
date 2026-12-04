import type { Analyzer, PackageInfo } from "../core/model.js";
import type { RawFinding } from "../core/types.js";

/** Optimal string alignment distance (Levenshtein plus adjacent swaps). Names are short. */
export function editDistance(a: string, b: string, max = 3): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const rows: number[][] = [];
  for (let i = 0; i <= a.length; i++) {
    const row: number[] = [i];
    for (let j = 1; j <= b.length; j++) {
      if (i === 0) {
        row.push(j);
        continue;
      }
      const prev = rows[i - 1] as number[];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min((prev[j] ?? 0) + 1, (row[j - 1] ?? 0) + 1, (prev[j - 1] ?? 0) + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        v = Math.min(v, ((rows[i - 2] as number[])[j - 2] ?? 0) + 1);
      }
      row.push(v);
    }
    rows.push(row);
  }
  return (rows[a.length] as number[])[b.length] ?? max + 1;
}

const DAY = 86_400_000;
const days = (from: string | undefined, to: Date) =>
  from ? Math.floor((to.getTime() - Date.parse(from)) / DAY) : undefined;

const norm = (eco: PackageInfo["ecosystem"], n: string) =>
  eco === "pypi" ? n.toLowerCase().replace(/[-_.]+/g, "-") : n.toLowerCase();

/** Finds a known name one or two edits away, or the same unscoped name under another scope. */
export function nearKnown(
  eco: PackageInfo["ecosystem"],
  name: string,
  known: string[],
): string | undefined {
  const n = norm(eco, name);
  const list = known.map((k) => norm(eco, k));
  if (list.includes(n)) return undefined;
  for (const k of list) {
    if (k.length < 5) continue;
    const limit = k.length >= 12 ? 2 : 1;
    if (editDistance(n, k, limit) <= limit) return k;
    const base = k.includes("/") ? k.slice(k.indexOf("/") + 1) : undefined;
    const nBase = n.includes("/") ? n.slice(n.indexOf("/") + 1) : n;
    if (base && base.length >= 8 && nBase === base && n !== k) return k;
  }
  return undefined;
}

export const supAnalyzer: Analyzer = {
  id: "sup",
  analyze(input, ctx) {
    const out: RawFinding[] = [];
    const today = ctx.today;
    for (const p of input.packages) {
      const at = (pointer: string, snippet?: string) => ({
        location: { file: p.ref, pointer },
        snippet,
      });
      const known = ctx.param<Record<string, string[]>>("VMCP-SUP-001", "known", {});
      const near = nearKnown(p.ecosystem, p.name, known[p.ecosystem] ?? []);
      if (near) {
        out.push({
          ruleId: "VMCP-SUP-001",
          subject: p.ref,
          message: `"${p.name}" is close to the well-known package "${near}".`,
          evidence: at("name", p.name),
        });
      }

      const age = days(p.createdAt, today);
      const minAge = ctx.param("VMCP-SUP-003", "minAgeDays", 30);
      if (age !== undefined && age < minAge) {
        out.push({
          ruleId: "VMCP-SUP-003",
          subject: p.ref,
          message: `First published ${age} day(s) ago (${p.createdAt?.slice(0, 10)}).`,
          evidence: at("time.created", p.createdAt),
        });
      }

      for (const [hook, cmd] of Object.entries(p.installScripts)) {
        out.push({
          ruleId: "VMCP-SUP-004",
          subject: p.ref,
          discriminator: hook,
          message: `Runs at install time (${hook}): ${cmd}`,
          evidence: at(`scripts.${hook}`, cmd),
        });
      }

      if (!p.provenance) {
        out.push({
          ruleId: "VMCP-SUP-005",
          subject: p.ref,
          message: `${p.artifact.filename} has no ${p.ecosystem === "npm" ? "npm provenance" : "PEP 740 attestation"}.`,
          evidence: at("provenance"),
        });
      }

      for (const hit of p.osv?.hits ?? []) {
        const label = [hit.id, ...hit.aliases.filter((a) => a.startsWith("CVE-"))].join(" / ");
        out.push({
          ruleId: "VMCP-SUP-006",
          subject: p.ref,
          discriminator: hit.id,
          severity: hit.malicious ? "critical" : undefined,
          message: hit.malicious
            ? `Reported as a malicious package: ${label}. ${hit.summary}`
            : `${label} affects this version. ${hit.summary}`,
          evidence: at(`osv.${hit.id}`, `https://osv.dev/vulnerability/${hit.id}`),
        });
      }

      const prov = p.provenance?.sourceRepo;
      if (prov && p.repository && prov !== p.repository) {
        out.push({
          ruleId: "VMCP-SUP-008",
          subject: p.ref,
          message: `Declares ${p.repository} but provenance says it was built from ${prov}.`,
          evidence: at("provenance.sourceRepo", prov),
        });
      }

      const idle = days(p.lastPublishAt, today);
      const maxIdle = ctx.param("VMCP-SUP-009", "maxIdleDays", 730);
      if (idle !== undefined && idle > maxIdle) {
        out.push({
          ruleId: "VMCP-SUP-009",
          subject: p.ref,
          message: `No release in ${idle} days (last ${p.lastPublishAt?.slice(0, 10)}).`,
          evidence: at("time.modified", p.lastPublishAt),
        });
      }

      if (p.artifact.matches === false) {
        out.push({
          ruleId: "VMCP-SUP-010",
          subject: p.ref,
          discriminator: "registry",
          message: `Registry declares ${p.artifact.declared}, downloaded bytes are ${p.artifact.actual}.`,
          evidence: at("dist.integrity", p.artifact.declared),
        });
      }
      if (p.provenance?.subjectMatches === false) {
        out.push({
          ruleId: "VMCP-SUP-010",
          subject: p.ref,
          discriminator: "provenance",
          message:
            "The provenance attestation was made for different bytes than the ones downloaded.",
          evidence: at("provenance.subject"),
        });
      }

      if (p.deprecated !== undefined || p.yanked) {
        out.push({
          ruleId: "VMCP-SUP-011",
          subject: p.ref,
          message: p.yanked
            ? `Version is yanked${p.deprecated ? `: ${p.deprecated}` : ""}.`
            : `Version is deprecated: ${p.deprecated}`,
          evidence: at(p.yanked ? "yanked" : "deprecated", p.deprecated),
        });
      }

      if (p.manifestMismatch.length) {
        out.push({
          ruleId: "VMCP-SUP-012",
          subject: p.ref,
          message: `Registry and tarball package.json differ in: ${p.manifestMismatch.join(", ")}.`,
          evidence: at("package.json", p.manifestMismatch.join(", ")),
        });
      }
    }
    return out;
  },
};
