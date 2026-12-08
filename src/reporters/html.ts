import type { Finding, Report, Severity } from "../core/types.js";

/**
 * Self-contained HTML report: inline CSS, no scripts, no external requests. Every value from
 * the scan is escaped, because scanned metadata is attacker-controlled.
 */

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);
}

const SEV_COLOR: Record<Severity, string> = {
  critical: "#7f1d1d",
  high: "#b91c1c",
  medium: "#b45309",
  low: "#0369a1",
  info: "#4b5563",
};

const VERDICT_COLOR: Record<Report["verdict"], string> = {
  BLOCK: "#7f1d1d",
  REVIEW: "#b45309",
  "OK-WITH-NOTES": "#0369a1",
  "NO-FINDINGS": "#166534",
};

const CSS = `
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#111827}
h1{font-size:1.4rem;margin:0 0 .25rem}h2{font-size:1.1rem;margin-top:2rem}
.meta{color:#4b5563;margin:0 0 1rem}
.verdict{display:inline-block;padding:.35rem .75rem;border-radius:.4rem;color:#fff;font-weight:600}
.f{border:1px solid #e5e7eb;border-left-width:6px;border-radius:.4rem;padding:.6rem .9rem;margin:.75rem 0}
.f h3{font-size:1rem;margin:0 0 .3rem}.sev{font-weight:700;text-transform:uppercase;font-size:.75rem;margin-right:.4rem}
.k{color:#6b7280;display:inline-block;min-width:5.5rem}
code,pre{font-family:ui-monospace,Consolas,monospace;font-size:.85rem;background:#f3f4f6;border-radius:.25rem}
code{padding:0 .25rem}pre{padding:.5rem;white-space:pre-wrap;word-break:break-all;margin:.3rem 0}
ul{padding-left:1.2rem}.muted{color:#6b7280}
@media (prefers-color-scheme:dark){body{background:#111827;color:#e5e7eb}.f{border-color:#374151}code,pre{background:#1f2937}.meta,.k,.muted{color:#9ca3af}}
`;

function finding(f: Finding): string {
  const loc = f.evidence.location;
  const where = [loc.file, loc.line ? `line ${loc.line}` : undefined, loc.pointer]
    .filter(Boolean)
    .join(" · ");
  const rows = [
    `<div><span class="k">message</span>${escapeHtml(f.message)}</div>`,
    where ? `<div><span class="k">where</span><code>${escapeHtml(where)}</code></div>` : "",
    f.evidence.snippet
      ? `<div><span class="k">evidence</span><pre>${escapeHtml(f.evidence.snippet)}</pre></div>`
      : "",
    `<div><span class="k">fix</span>${escapeHtml(f.remediation)}</div>`,
    `<div class="muted"><span class="k">confidence</span>${f.confidence} · id <code>${escapeHtml(f.id)}</code> · <code>vouchmcp explain ${escapeHtml(f.ruleId)}</code></div>`,
  ];
  return (
    `<div class="f" style="border-left-color:${SEV_COLOR[f.severity]}">` +
    `<h3><span class="sev" style="color:${SEV_COLOR[f.severity]}">${f.severity}</span>` +
    `${escapeHtml(f.ruleId)} ${escapeHtml(f.title)}</h3>${rows.join("")}</div>`
  );
}

export function toHtml(report: Report): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const suppressed = report.findings.filter((f) => f.suppressed);
  const parts: string[] = [
    "<!DOCTYPE html>",
    '<html lang="en"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`,
    `<title>vouchmcp report: ${escapeHtml(report.target)}</title><style>${CSS}</style></head><body>`,
    `<h1>vouchmcp report</h1>`,
    `<p class="meta">Target <code>${escapeHtml(report.target)}</code> · vouchmcp ${escapeHtml(report.toolVersion)} · rules ${escapeHtml(report.rulesVersion)}</p>`,
    `<p><span class="verdict" style="background:${VERDICT_COLOR[report.verdict]}">${report.verdict}</span> ` +
      `Grade ${report.grade} · score ${report.score}/100 · ${active.length} finding(s)` +
      (suppressed.length ? ` · ${suppressed.length} suppressed` : "") +
      `</p>`,
  ];
  if (report.registry) {
    const r = report.registry;
    parts.push(
      `<p><strong>Trust registry:</strong> ${escapeHtml(r.id)} (${escapeHtml(r.tier)}, ${escapeHtml(r.status)}). ${escapeHtml(r.note)}` +
        (r.verdictChange
          ? ` Verdict changed by the registry: ${escapeHtml(r.verdictChange)}.`
          : "") +
        `</p>`,
    );
  }
  parts.push("<h2>Findings</h2>");
  if (active.length) parts.push(...active.map(finding));
  else if (report.errors.length)
    parts.push(
      `<p>INCOMPLETE: ${report.errors.length} error(s) stopped part of the scan. No findings were reported for what could be read; this is not a clean result.</p>`,
    );
  else
    parts.push(
      `<p>No findings at rules version ${escapeHtml(report.rulesVersion)}. This is not a guarantee of safety.</p>`,
    );
  if (suppressed.length) {
    parts.push("<h2>Suppressed</h2><ul>");
    for (const f of suppressed)
      parts.push(
        `<li><code>${escapeHtml(f.ruleId)}</code> ${escapeHtml(f.subject ?? "")}: ${escapeHtml(f.suppressed?.reason ?? "")} (expires ${escapeHtml(f.suppressed?.expires ?? "")})</li>`,
      );
    parts.push("</ul>");
  }
  if (report.gaps.length) {
    parts.push("<h2>Not checked</h2><ul>");
    for (const g of report.gaps)
      parts.push(`<li><code>${escapeHtml(g.subject)}</code>: ${escapeHtml(g.reason)}</li>`);
    parts.push("</ul>");
  }
  if (report.errors.length) {
    parts.push("<h2>Errors</h2><ul>");
    for (const e of report.errors) parts.push(`<li>${escapeHtml(e)}</li>`);
    parts.push("</ul>");
  }
  parts.push("</body></html>");
  return parts.join("\n") + "\n";
}
