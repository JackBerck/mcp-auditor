/**
 * Runs the TMD analyzers over a labeled corpus of single-tool samples and prints recall and
 * false-positive rate overall, per attack class, and per rule.
 *
 * Corpus format: the mcp-scanner-shootout layout (CC BY 4.0, https://github.com/Sam-Joshua-S/mcp-scanner-shootout):
 *   <dir>/samples/<id>.json  with { id, label: "malicious"|"benign", class_id, tool: {...} }
 *
 * Usage: node --import tsx scripts/benchmark.ts <corpus-dir> [--json]
 * A sample counts as flagged when any finding has severity medium or higher.
 */
import { promises as fs } from "node:fs";
import path from "node:path";
import { ANALYZERS } from "../src/analyzers/index.js";
import { runEngine } from "../src/core/engine.js";
import { emptyInput } from "../src/core/model.js";
import { loadRules } from "../src/core/rules.js";
import { severityRank } from "../src/core/types.js";
import { extractToolSet } from "../src/parsers/tools.js";

interface Sample {
  id: string;
  label: "malicious" | "benign";
  class_id: string;
  tool: unknown;
}

const dir = process.argv[2];
if (!dir) {
  console.error("usage: benchmark.ts <corpus-dir> [--json]");
  process.exit(2);
}
const rules = await loadRules();
const files = (await fs.readdir(path.join(dir, "samples")))
  .filter((f) => f.endsWith(".json"))
  .sort();
const rows: { id: string; label: string; cls: string; flagged: boolean; rules: string[] }[] = [];
for (const f of files) {
  const s = JSON.parse(await fs.readFile(path.join(dir, "samples", f), "utf8")) as Sample;
  const input = emptyInput(s.id);
  input.toolSets.push(extractToolSet({ server: "sample", tools: [s.tool] }, f, "sample"));
  const report = await runEngine(input, { rules, analyzers: ANALYZERS, includeExperimental: true });
  const hits = report.findings.filter((x) => severityRank(x.severity) >= severityRank("medium"));
  rows.push({
    id: s.id,
    label: s.label,
    cls: s.class_id,
    flagged: hits.length > 0,
    rules: [...new Set(hits.map((h) => h.ruleId))],
  });
}

const pct = (a: number, b: number) => (b ? `${((100 * a) / b).toFixed(0)}% (${a}/${b})` : "n/a");
const mal = rows.filter((r) => r.label === "malicious");
const ben = rows.filter((r) => r.label === "benign");
const summary = {
  corpus: path.basename(path.resolve(dir)),
  samples: rows.length,
  recall: pct(mal.filter((r) => r.flagged).length, mal.length),
  falsePositiveRate: pct(ben.filter((r) => r.flagged).length, ben.length),
  perClass: Object.fromEntries(
    [...new Set(rows.map((r) => r.cls))].sort().map((c) => {
      const rs = rows.filter((r) => r.cls === c);
      return [c, pct(rs.filter((r) => r.flagged).length, rs.length)];
    }),
  ),
  perRule: Object.fromEntries(
    [...new Set(rows.flatMap((r) => r.rules))].sort().map((id) => {
      const fired = rows.filter((r) => r.rules.includes(id));
      return [
        id,
        {
          fired: fired.length,
          precision: pct(fired.filter((r) => r.label === "malicious").length, fired.length),
        },
      ];
    }),
  ),
  falsePositives: ben.filter((r) => r.flagged).map((r) => `${r.id}: ${r.rules.join(",")}`),
};
console.log(process.argv.includes("--json") ? JSON.stringify(summary, null, 2) : summary);
