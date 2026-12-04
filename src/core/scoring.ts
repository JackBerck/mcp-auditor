import type { Confidence, Finding, Grade, Severity, Verdict } from "./types.js";
import { confidenceRank, severityRank } from "./types.js";

/** Published in docs/SCORING.md. Change both together. */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 40,
  high: 15,
  medium: 5,
  low: 1,
  info: 0,
};

export const CONFIDENCE_FACTOR: Record<Confidence, number> = {
  high: 1,
  medium: 0.6,
  low: 0.3,
};

/** Findings that count: not suppressed and not experimental. */
export function countedFindings(findings: Finding[]): Finding[] {
  return findings.filter((f) => !f.suppressed && f.status === "stable");
}

export function computeScore(findings: Finding[]): number {
  const penalty = countedFindings(findings).reduce(
    (sum, f) => sum + SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence],
    0,
  );
  return Math.max(0, Math.round(100 - penalty));
}

export function computeVerdict(findings: Finding[]): Verdict {
  const counted = countedFindings(findings);
  const active = findings.filter((f) => !f.suppressed);
  if (active.length === 0) return "NO-FINDINGS";
  const atLeast = (f: Finding, s: Severity, c: Confidence) =>
    severityRank(f.severity) >= severityRank(s) &&
    confidenceRank(f.confidence) >= confidenceRank(c);
  if (counted.some((f) => atLeast(f, "critical", "medium"))) return "BLOCK";
  if (counted.some((f) => atLeast(f, "high", "low") || atLeast(f, "medium", "high")))
    return "REVIEW";
  return "OK-WITH-NOTES";
}

export function computeGrade(score: number, verdict: Verdict): Grade {
  let grade: Grade =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  if (verdict === "BLOCK") grade = "F";
  else if (verdict === "REVIEW" && (grade === "A" || grade === "B")) grade = "C";
  return grade;
}

export function exceedsThreshold(findings: Finding[], threshold: Severity): boolean {
  return countedFindings(findings).some((f) => severityRank(f.severity) >= severityRank(threshold));
}
