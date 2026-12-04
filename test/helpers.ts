import path from "node:path";
import { ANALYZERS } from "../src/analyzers/index.js";
import { runEngine } from "../src/core/engine.js";
import { buildLock, diffLock } from "../src/core/lockfile.js";
import { loadRules, type RuleSet } from "../src/core/rules.js";
import type { Report } from "../src/core/types.js";
import { loadPath } from "../src/sources/local.js";

let cached: RuleSet | undefined;
export async function rules(): Promise<RuleSet> {
  cached ??= await loadRules();
  return cached;
}

export const FIXTURES = path.resolve(__dirname, "..", "fixtures");
export const TODAY = new Date("2026-12-04T00:00:00Z");

export async function scan(target: string): Promise<Report> {
  const input = await loadPath(target);
  return runEngine(input, {
    rules: await rules(),
    analyzers: ANALYZERS,
    today: TODAY,
    includeExperimental: true,
  });
}

export async function drift(caseDir: string): Promise<Report> {
  const before = await loadPath(path.join(caseDir, "before"));
  const after = await loadPath(path.join(caseDir, "after"));
  const raw = diffLock(buildLock(before, "test"), buildLock(after, "test"), "vouchmcp.lock");
  return runEngine(after, {
    rules: await rules(),
    analyzers: [{ id: "drift", analyze: () => raw }],
    today: TODAY,
  });
}
