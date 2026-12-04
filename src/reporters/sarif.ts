import type { RuleSet } from "../core/rules.js";
import type { Finding, Report, Severity } from "../core/types.js";

const LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

/** GitHub code scanning reads "security-severity" (0.0–10.0). */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
  info: "1.0",
};

const INFO_URI = "https://github.com/vouchmcp/vouchmcp/blob/main/docs/RULES.md";

export function toSarif(report: Report, rules: RuleSet): object {
  const usedRuleIds = [...new Set(report.findings.map((f) => f.ruleId))].sort();
  const ruleIndex = new Map(usedRuleIds.map((id, i) => [id, i]));
  const driverRules = usedRuleIds.map((id) => {
    const r = rules.rules.get(id)!;
    return {
      id: r.id,
      name: r.id.replace(/-/g, ""),
      shortDescription: { text: r.title },
      fullDescription: { text: r.rationale },
      help: { text: r.remediation, markdown: r.remediation },
      helpUri: `${INFO_URI}#${r.id.toLowerCase()}`,
      defaultConfiguration: { level: LEVEL[r.severity] },
      properties: {
        tags: ["security", r.area, ...r.cwe.map((c) => `external/cwe/${c.toLowerCase()}`)],
        "security-severity": SECURITY_SEVERITY[r.severity],
        precision: r.confidence === "high" ? "high" : r.confidence === "medium" ? "medium" : "low",
      },
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "vouchmcp",
            version: report.toolVersion,
            semanticVersion: report.toolVersion,
            informationUri: "https://github.com/vouchmcp/vouchmcp",
            rules: driverRules,
          },
        },
        automationDetails: { id: `vouchmcp/${report.rulesVersion}/` },
        results: report.findings.map((f) => toResult(f, ruleIndex.get(f.ruleId)!)),
        properties: {
          rulesVersion: report.rulesVersion,
          verdict: report.verdict,
          grade: report.grade,
          score: report.score,
          gaps: report.gaps,
        },
      },
    ],
  };
}

function toResult(f: Finding, ruleIndex: number): object {
  const loc = f.evidence.location;
  const location: Record<string, unknown> = {};
  if (loc.file) {
    location.physicalLocation = {
      artifactLocation: { uri: encodeURI(loc.file.replace(/\\/g, "/")) },
      ...(loc.line
        ? {
            region: {
              startLine: loc.line,
              ...(f.evidence.snippet ? { snippet: { text: f.evidence.snippet } } : {}),
            },
          }
        : {}),
    };
  }
  if (loc.pointer)
    location.logicalLocations = [{ fullyQualifiedName: loc.pointer, kind: "member" }];
  return {
    ruleId: f.ruleId,
    ruleIndex,
    level: LEVEL[f.severity],
    message: { text: f.message },
    ...(Object.keys(location).length ? { locations: [location] } : {}),
    partialFingerprints: { "vouchmcp/v1": f.id },
    ...(f.suppressed
      ? {
          suppressions: [
            {
              kind: "external",
              justification: `${f.suppressed.reason} (expires ${f.suppressed.expires})`,
            },
          ],
        }
      : {}),
    properties: { severity: f.severity, confidence: f.confidence, subject: f.subject ?? null },
  };
}
