import type { RegistryContext } from "../registry/registry.js";

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ["low", "medium", "high"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const AREAS = ["CFG", "TMD", "DRF", "SUP", "SRC", "AUT", "FLW", "AGT", "SYS"] as const;
export type Area = (typeof AREAS)[number];

export type RuleStatus = "stable" | "experimental" | "deprecated";

export interface RuleReference {
  title: string;
  url: string;
}

/** Rule metadata, loaded from rules/*.yml. Detection logic lives in analyzers. */
export interface RuleMeta {
  id: string;
  title: string;
  area: Area;
  severity: Severity;
  confidence: Confidence;
  status: RuleStatus;
  rationale: string;
  remediation: string;
  example?: string;
  references: RuleReference[];
  cwe: string[];
  mappings: {
    owaspMcp?: string[];
    owaspLlm?: string[];
    owaspAgentic?: string[];
    mcpSpec?: string[];
  };
  /** Rule-specific tunables, read by the analyzer. */
  params?: Record<string, unknown>;
}

export interface Location {
  /** Path relative to the scan root when possible, always with forward slashes. */
  file?: string;
  line?: number;
  column?: number;
  /** Logical pointer, e.g. "mcpServers.fs.args[1]" or "tools[weather].inputSchema.properties.city". */
  pointer?: string;
}

export interface Evidence {
  location: Location;
  /** Already redacted and length-limited. */
  snippet?: string;
}

/** What an analyzer emits. The engine joins it with RuleMeta. */
export interface RawFinding {
  ruleId: string;
  message: string;
  evidence: Evidence;
  /** Subject the finding is about, e.g. server name or package ref. */
  subject?: string;
  /** Optional overrides when an analyzer knows better than the rule default. */
  severity?: Severity;
  confidence?: Confidence;
  /** Extra stable key parts so two findings at the same place stay distinct. */
  discriminator?: string;
}

export interface Finding extends RawFinding {
  /** Stable id: hash of ruleId + subject + pointer/file + discriminator. No timestamps. */
  id: string;
  title: string;
  area: Area;
  severity: Severity;
  confidence: Confidence;
  status: RuleStatus;
  remediation: string;
  suppressed?: { reason: string; expires: string };
}

/** Something the scan could not check. Reported, never hidden. */
export interface CoverageGap {
  subject: string;
  reason: string;
}

export interface Report {
  schemaVersion: "1";
  toolName: "vouchmcp";
  toolVersion: string;
  rulesVersion: string;
  target: string;
  findings: Finding[];
  gaps: CoverageGap[];
  verdict: Verdict;
  grade: Grade;
  score: number;
  /** Errors that stopped part of the scan. */
  errors: string[];
  /** Trust-registry context, only for `check`. Never removes findings. */
  registry?: RegistryContext;
}

export type Verdict = "BLOCK" | "REVIEW" | "OK-WITH-NOTES" | "NO-FINDINGS";
export type Grade = "A" | "B" | "C" | "D" | "F";

export function severityRank(s: Severity): number {
  return SEVERITIES.indexOf(s);
}

export function confidenceRank(c: Confidence): number {
  return CONFIDENCES.indexOf(c);
}
