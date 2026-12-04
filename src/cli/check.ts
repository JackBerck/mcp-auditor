import type { Analyzer, PackageInfo, ScanInput } from "../core/model.js";
import { emptyInput } from "../core/model.js";
import type { RawFinding, Report } from "../core/types.js";
import {
  acknowledgedFor,
  applyRegistry,
  findEntry,
  loadRegistry,
  matchPackage,
  validateEntry,
  type RegistryContext,
  type RegistryEntry,
} from "../registry/registry.js";
import { NetworkError, type Fetcher } from "../sources/http.js";
import { lookupOsv, readOsvMeta, syncOsv } from "../sources/osv.js";
import { fetchPackage, parseRef, RefError } from "../sources/packages.js";
import { TOOL_VERSION } from "../version.js";

export interface CheckDeps {
  fetcher: Fetcher;
  cacheDir: string;
  registryDir: string;
  today: Date;
}

export interface Prepared {
  input: ScanInput;
  pkg: PackageInfo;
  /** Findings that come from the registry comparison, not from analyzers. */
  extra: Analyzer;
  /** Runs after the engine: attaches registry context and may lower REVIEW. */
  post: (report: Report) => void;
}

const OSV_STALE_DAYS = 7;

/** Downloads, verifies and unpacks a package in memory, then gathers OSV and registry context. */
export async function prepareCheck(refStr: string, deps: CheckDeps): Promise<Prepared> {
  const ref = parseRef(refStr);
  const { info: pkg, instructions } = await fetchPackage(deps.fetcher, ref);
  const input = emptyInput(pkg.ref);
  input.packages.push(pkg);
  input.instructions.push(...instructions);
  const gap = (reason: string) => input.gaps.push({ subject: pkg.ref, reason });

  gap("tool metadata not checked: the package was not run (vouchmcp never runs it)");
  gap("source code not analyzed: only package metadata, manifest and instruction files were read");
  if (pkg.provenance) {
    const how =
      pkg.ecosystem === "npm"
        ? "`npm audit signatures`"
        : "a PEP 740 verifier such as pypi-attestations";
    gap(`provenance read but its signature was not verified (use ${how})`);
  }
  for (const w of pkg.warnings) gap(`archive: ${w}`);

  const osv = await lookupOsv(deps.cacheDir, pkg.ecosystem, pkg.name, pkg.version);
  if (!osv) {
    gap(
      `known vulnerabilities not checked: no offline OSV data. Run \`vouchmcp osv sync ${pkg.ecosystem}\``,
    );
  } else {
    pkg.osv = { syncedAt: osv.meta.syncedAt, hits: osv.hits };
    const age = Math.floor((deps.today.getTime() - Date.parse(osv.meta.syncedAt)) / 86_400_000);
    if (age > OSV_STALE_DAYS)
      gap(`OSV data is ${age} days old; run \`vouchmcp osv sync ${pkg.ecosystem}\``);
    if (osv.unknownRanges)
      gap(`${osv.unknownRanges} OSV range(s) could not be compared to this version`);
  }

  const reg = await loadRegistry(deps.registryDir);
  const entry = findEntry(reg.entries, pkg);
  const extraFindings: RawFinding[] = [];
  let ctx: RegistryContext | undefined;
  if (entry) {
    ctx = matchPackage(entry, pkg, deps.today);
    if (entry.status === "revoked") {
      extraFindings.push({
        ruleId: "VMCP-SUP-013",
        subject: pkg.ref,
        message: `Registry entry ${entry.id} was revoked: ${entry.revocationReason ?? ""}`,
        evidence: { location: { file: `registry/entries/${entry.id}.json`, pointer: "status" } },
      });
    }
    if (ctx.match === "version-hash-differs") {
      const review = entry.reviews.find((r) => r.version === pkg.version);
      extraFindings.push({
        ruleId: "VMCP-DRF-006",
        subject: pkg.ref,
        discriminator: "registry",
        message: `Reviewed as ${review?.artifact.integrity}, downloaded ${pkg.artifact.actual}.`,
        evidence: {
          location: {
            file: `registry/entries/${entry.id}.json`,
            pointer: "reviews.artifact.integrity",
          },
        },
      });
    }
  }
  return {
    input,
    pkg,
    extra: { id: "registry", analyze: () => extraFindings },
    post: (report) => {
      if (ctx && entry) applyRegistry(report, ctx, acknowledgedFor(entry, pkg.version));
    },
  };
}

export async function osvSync(
  eco: string | undefined,
  deps: CheckDeps,
  out: (s: string) => void,
): Promise<void> {
  if (eco !== "npm" && eco !== "pypi") throw new RefError('osv sync needs "npm" or "pypi"');
  out(`Downloading the public OSV ${eco} dump (large: about 40 MB for PyPI, 220 MB for npm)...\n`);
  const meta = await syncOsv(deps.fetcher, eco, deps.cacheDir, deps.today);
  out(
    `OSV ${eco}: ${meta.records} records for ${meta.packages} packages, saved in ${deps.cacheDir}\n`,
  );
}

export async function osvStatus(cacheDir: string, out: (s: string) => void): Promise<void> {
  for (const eco of ["npm", "pypi"] as const) {
    const m = await readOsvMeta(cacheDir, eco);
    out(m ? `${eco}: ${m.records} records, synced ${m.syncedAt}\n` : `${eco}: not synced\n`);
  }
}

/** Fetches every reviewed artifact again and compares hashes; checks evidence links load. */
export async function verifyRegistryOnline(
  entries: RegistryEntry[],
  fetcher: Fetcher,
): Promise<string[]> {
  const problems: string[] = [];
  for (const e of entries) {
    for (const r of e.reviews) {
      const ref =
        e.ecosystem === "npm" ? `npm:${e.package}@${r.version}` : `pypi:${e.package}==${r.version}`;
      try {
        const { info } = await fetchPackage(fetcher, parseRef(ref));
        if (info.artifact.filename !== r.artifact.filename) {
          problems.push(
            `${ref}: artifact is ${info.artifact.filename}, entry says ${r.artifact.filename}`,
          );
        }
        if (info.artifact.actual !== r.artifact.integrity) {
          problems.push(
            `${ref}: hash is ${info.artifact.actual}, entry says ${r.artifact.integrity}`,
          );
        }
      } catch (err) {
        problems.push(`${ref}: ${(err as Error).message}`);
      }
      const links = [
        ...r.evidence.map((l) => l.url),
        ...e.publisher.verification.map((v) => v.evidence),
      ];
      for (const url of new Set(links)) {
        try {
          await fetcher(url, { maxBytes: 20 * 1024 * 1024, timeoutMs: 20_000 });
        } catch (err) {
          const status = err instanceof NetworkError ? err.message : (err as Error).message;
          problems.push(`${e.id}: evidence link failed: ${status}`);
        }
      }
    }
  }
  return problems;
}

/** A pre-filled entry for a reviewer to complete. Fields marked TODO fail validation on purpose. */
export function submitTemplate(pkg: PackageInfo, report: Report, today: Date): string {
  const reviewedAt = today.toISOString().slice(0, 10);
  const expires = new Date(today.getTime() + 180 * 86_400_000).toISOString().slice(0, 10);
  const entry = {
    schemaVersion: 1,
    id: `${pkg.ecosystem}/${pkg.name}`,
    ecosystem: pkg.ecosystem,
    package: pkg.name,
    repository: pkg.repository ?? "TODO https URL of the source repository",
    publisher: {
      name: "TODO publisher (person or organization)",
      verification: [
        {
          method: "registry-maintainers",
          detail: `TODO confirm: registry maintainers are ${pkg.maintainers.join(", ") || "unknown"}`,
          evidence:
            pkg.ecosystem === "npm"
              ? `https://www.npmjs.com/package/${pkg.name}`
              : `https://pypi.org/project/${pkg.name}/`,
        },
      ],
    },
    tier: "community-reviewed",
    status: "active",
    reviews: [
      {
        version: pkg.version,
        artifact: { filename: pkg.artifact.filename, integrity: pkg.artifact.actual },
        toolDefinitionHash: null,
        toolDefinitionNote: "TODO hash of tools/list captured in a sandbox, or why it is missing",
        reviewedAt,
        expires,
        reviewers: ["TODO-reviewer-1", "TODO-reviewer-2"],
        toolRun: {
          tool: "vouchmcp",
          toolVersion: TOOL_VERSION,
          rulesVersion: report.rulesVersion,
          verdict: report.verdict,
          findings: [
            ...new Set(report.findings.filter((f) => !f.suppressed).map((f) => f.ruleId)),
          ].sort(),
        },
        evidence: [{ title: "TODO what you checked", url: "https://TODO" }],
        caveats: [],
      },
    ],
  };
  return JSON.stringify(entry, null, 2) + "\n";
}

export { validateEntry };
