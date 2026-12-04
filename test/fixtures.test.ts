import { readdirSync, existsSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { loadRules } from "../src/core/rules.js";
import { FIXTURES, checkCase, drift, scan } from "./helpers.js";

const ruleSet = await loadRules();
const ids = [...ruleSet.rules.keys()].filter((id) => !id.startsWith("VMCP-SYS")).sort();
const dirs = (p: string) => (existsSync(p) ? readdirSync(p).sort() : []);

describe("every rule has fixtures", () => {
  for (const id of ids) {
    it(`${id} has at least one positive and one negative case`, () => {
      expect(dirs(path.join(FIXTURES, "rules", id, "positive")).length).toBeGreaterThan(0);
      expect(dirs(path.join(FIXTURES, "rules", id, "negative")).length).toBeGreaterThan(0);
    });
  }
});

describe("fixtures", () => {
  for (const id of ids) {
    for (const kind of ["positive", "negative"] as const) {
      for (const name of dirs(path.join(FIXTURES, "rules", id, kind))) {
        it(`${id} ${kind} ${name}`, async () => {
          const dir = path.join(FIXTURES, "rules", id, kind, name);
          const report = existsSync(path.join(dir, "check.json"))
            ? await checkCase(dir)
            : id.startsWith("VMCP-DRF")
              ? await drift(dir)
              : await scan(dir);
          const hits = report.findings.filter((f) => f.ruleId === id);
          if (kind === "positive")
            expect(
              hits.length,
              JSON.stringify(report.findings.map((f) => f.ruleId)),
            ).toBeGreaterThan(0);
          else expect(hits, hits.map((h) => h.message).join("\n")).toEqual([]);
        });
      }
    }
  }
});
