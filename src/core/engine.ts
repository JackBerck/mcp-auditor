import { sha256 } from "./hash.js";
import type { Analyzer, AnalyzerContext, ScanInput } from "./model.js";
import type { RuleSet } from "./rules.js";
import { computeGrade, computeScore, computeVerdict } from "./scoring.js";
import { applySuppressions, type Suppression } from "./suppress.js";
import type { Finding, RawFinding, Report } from "./types.js";
import { confidenceRank, severityRank } from "./types.js";
import { TOOL_VERSION } from "../version.js";

export interface EngineOptions {
  rules: RuleSet;
  analyzers: Analyzer[];
  suppressions?: Suppression[];
  today?: Date;
  /** Include experimental rules in output (they never count toward the verdict). */
  includeExperimental?: boolean;
}

export function findingId(r: RawFinding): string {
  const loc = r.evidence.location;
  const key = [
    r.ruleId,
    r.subject ?? "",
    loc.file ?? "",
    loc.pointer ?? "",
    r.discriminator ?? "",
  ].join("\u0000");
  return `f_${sha256(key).slice(0, 16)}`;
}

export function compareFindings(a: Finding, b: Finding): number {
  return (
    severityRank(b.severity) - severityRank(a.severity) ||
    confidenceRank(b.confidence) - confidenceRank(a.confidence) ||
    a.ruleId.localeCompare(b.ruleId) ||
    (a.evidence.location.file ?? "").localeCompare(b.evidence.location.file ?? "") ||
    (a.evidence.location.pointer ?? "").localeCompare(b.evidence.location.pointer ?? "") ||
    a.id.localeCompare(b.id)
  );
}

export function makeContext(rules: RuleSet, today = new Date()): AnalyzerContext {
  return {
    today,
    rule: (id) => rules.rules.get(id),
    param<T>(ruleId: string, key: string, fallback: T): T {
      const v = rules.rules.get(ruleId)?.params?.[key];
      return v === undefined ? fallback : (v as T);
    },
  };
}

function toFinding(raw: RawFinding, rules: RuleSet): Finding | undefined {
  const meta = rules.rules.get(raw.ruleId);
  if (!meta) return undefined;
  return {
    ...raw,
    id: findingId(raw),
    title: meta.title,
    area: meta.area,
    severity: raw.severity ?? meta.severity,
    confidence: raw.confidence ?? meta.confidence,
    status: meta.status,
    remediation: meta.remediation,
  };
}

export async function runEngine(input: ScanInput, opts: EngineOptions): Promise<Report> {
  const today = opts.today ?? new Date();
  const ctx = makeContext(opts.rules, today);
  const errors = [...input.errors];
  const raw: RawFinding[] = [];
  for (const analyzer of opts.analyzers) {
    try {
      raw.push(...(await analyzer.analyze(input, ctx)));
    } catch (err) {
      errors.push(`analyzer ${analyzer.id} failed: ${(err as Error).message}`);
    }
  }

  const byId = new Map<string, Finding>();
  for (const r of raw) {
    const f = toFinding(r, opts.rules);
    if (!f) {
      errors.push(`analyzer emitted unknown rule ${r.ruleId}`);
      continue;
    }
    if (f.status === "deprecated") continue;
    if (f.status === "experimental" && !opts.includeExperimental) continue;
    if (!byId.has(f.id)) byId.set(f.id, f);
  }
  const findings = [...byId.values()];

  for (const extra of applySuppressions(findings, opts.suppressions ?? [], today)) {
    const f = toFinding(extra, opts.rules);
    if (f) findings.push(f);
  }
  findings.sort(compareFindings);

  const verdict = computeVerdict(findings);
  const score = computeScore(findings);
  return {
    schemaVersion: "1",
    toolName: "vouchmcp",
    toolVersion: TOOL_VERSION,
    rulesVersion: opts.rules.version,
    target: input.target,
    findings,
    gaps: [...input.gaps].sort(
      (a, b) => a.subject.localeCompare(b.subject) || a.reason.localeCompare(b.reason),
    ),
    verdict,
    grade: computeGrade(score, verdict),
    score,
    errors,
  };
}
