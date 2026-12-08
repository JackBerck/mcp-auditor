import type { Report } from "../core/types.js";

function esc(s: string): string {
  return s.replace(/[|`<>]/g, (ch) => `\\${ch}`).replace(/\r?\n/g, " ");
}

export function toMarkdown(report: Report): string {
  const out: string[] = [];
  out.push(`# vouchmcp report`, "");
  out.push(`- Target: \`${esc(report.target)}\``);
  out.push(`- Tool version: ${report.toolVersion}`);
  out.push(`- Rules version: ${report.rulesVersion}`);
  out.push(`- Verdict: **${report.verdict}**, grade ${report.grade} (score ${report.score}/100)`);
  if (report.registry) {
    const r = report.registry;
    out.push(`- Trust registry: ${esc(r.id)} (${r.tier}, ${r.status}). ${esc(r.note)}`);
    if (r.verdictChange) out.push(`- Verdict changed by the registry: ${r.verdictChange}`);
  }
  out.push("");
  const active = report.findings.filter((f) => !f.suppressed);
  if (active.length) {
    out.push("| Severity | Confidence | Rule | Subject | Message |", "|---|---|---|---|---|");
    for (const f of active) {
      out.push(
        `| ${f.severity} | ${f.confidence} | ${f.ruleId} | ${esc(f.subject ?? "")} | ${esc(f.message)} |`,
      );
    }
  } else if (report.errors.length) {
    out.push(
      `INCOMPLETE: ${report.errors.length} error(s) stopped part of the scan. No findings were reported for what could be read; this is not a clean result.`,
    );
  } else {
    out.push(
      `No findings at rules version ${report.rulesVersion}. This is not a guarantee of safety.`,
    );
  }
  const suppressed = report.findings.filter((f) => f.suppressed);
  if (suppressed.length) {
    out.push("", "## Suppressed", "");
    for (const f of suppressed)
      out.push(
        `- ${f.ruleId} ${esc(f.subject ?? "")}: ${esc(f.suppressed!.reason)} (expires ${f.suppressed!.expires})`,
      );
  }
  if (report.gaps.length) {
    out.push("", "## Not checked", "");
    for (const g of report.gaps) out.push(`- ${esc(g.subject)}: ${esc(g.reason)}`);
  }
  return out.join("\n") + "\n";
}
