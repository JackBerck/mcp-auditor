import type { Finding, Report, Severity } from "../core/types.js";

const COLORS: Record<Severity, string> = {
  critical: "\x1b[1;31m",
  high: "\x1b[31m",
  medium: "\x1b[33m",
  low: "\x1b[36m",
  info: "\x1b[2m",
};
const RESET = "\x1b[0m";

export interface TextOptions {
  color: boolean;
  showSuppressed?: boolean;
}

export function toText(report: Report, opts: TextOptions): string {
  const c = (s: Severity, t: string) => (opts.color ? `${COLORS[s]}${t}${RESET}` : t);
  const lines: string[] = [];
  lines.push(
    `vouchmcp ${report.toolVersion} · rules ${report.rulesVersion} · target ${report.target}`,
  );
  lines.push("");
  const shown = report.findings.filter((f) => opts.showSuppressed || !f.suppressed);
  for (const f of shown) lines.push(...formatFinding(f, c), "");
  const suppressed = report.findings.length - report.findings.filter((f) => !f.suppressed).length;
  if (report.gaps.length) {
    lines.push("Not checked:");
    for (const g of report.gaps) lines.push(`  - ${g.subject}: ${g.reason}`);
    lines.push("");
  }
  if (report.errors.length) {
    lines.push("Errors:");
    for (const e of report.errors) lines.push(`  - ${e}`);
    lines.push("");
  }
  if (report.registry) {
    const r = report.registry;
    lines.push(`Trust registry: ${r.id} (${r.tier}, ${r.status}). ${r.note}`);
    if (r.review?.caveats.length) lines.push(...r.review.caveats.map((c) => `  caveat: ${c}`));
    if (r.verdictChange) lines.push(`  Verdict changed by the registry: ${r.verdictChange}`);
    lines.push("");
  }
  const counts = countBySeverity(report.findings.filter((f) => !f.suppressed));
  lines.push(
    `Verdict: ${report.verdict}  Grade: ${report.grade} (score ${report.score}/100)  ` +
      `Findings: ${counts}${suppressed ? `  Suppressed: ${suppressed}` : ""}`,
  );
  if (report.errors.length) {
    lines.push(
      `INCOMPLETE: ${report.errors.length} error(s) stopped part of the scan. The verdict above covers only what could be read, not a clean result.`,
    );
  } else if (report.verdict === "NO-FINDINGS") {
    lines.push(
      `No findings at rules version ${report.rulesVersion}. This is not a guarantee of safety.`,
    );
  }
  return lines.join("\n") + "\n";
}

function formatFinding(f: Finding, c: (s: Severity, t: string) => string): string[] {
  const loc = f.evidence.location;
  const where = [loc.file, loc.line ? `line ${loc.line}` : undefined, loc.pointer]
    .filter(Boolean)
    .join(" · ");
  const out = [
    `${c(f.severity, `[${f.severity.toUpperCase()}]`)} ${f.ruleId} ${f.title} (confidence: ${f.confidence})${f.suppressed ? " [suppressed]" : ""}`,
    `    ${f.message}`,
  ];
  if (where) out.push(`    where: ${where}`);
  if (f.evidence.snippet) out.push(`    evidence: ${f.evidence.snippet}`);
  out.push(`    fix: ${f.remediation.split("\n")[0]}`);
  out.push(`    more: vouchmcp explain ${f.ruleId}`);
  return out;
}

function countBySeverity(findings: Finding[]): string {
  if (!findings.length) return "0";
  const m = new Map<string, number>();
  for (const f of findings) m.set(f.severity, (m.get(f.severity) ?? 0) + 1);
  return ["critical", "high", "medium", "low", "info"]
    .filter((s) => m.has(s))
    .map((s) => `${m.get(s)} ${s}`)
    .join(", ");
}
