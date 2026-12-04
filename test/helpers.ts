import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { prepareCheck } from "../src/cli/check.js";
import { ANALYZERS } from "../src/analyzers/index.js";
import { runEngine } from "../src/core/engine.js";
import { buildLock, diffLock } from "../src/core/lockfile.js";
import { loadRules, type RuleSet } from "../src/core/rules.js";
import type { Report } from "../src/core/types.js";
import { NetworkError, type Fetcher } from "../src/sources/http.js";
import { loadPath } from "../src/sources/local.js";
import { writeOsvIndex } from "../src/sources/osv.js";
import { parseRef } from "../src/sources/packages.js";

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

interface CheckSpec {
  ref: string;
  responses: Record<string, string>;
  osv?: unknown[];
  registry?: { id: string }[];
}

/** Serves a fixture folder as a fake registry: unknown URLs answer 404. */
export function fixtureFetcher(dir: string, responses: Record<string, string>): Fetcher {
  return async (url) => {
    const file = responses[url];
    if (!file) throw new NetworkError(`HTTP 404 for ${url}`, 404);
    return fs.readFile(path.join(dir, file));
  };
}

/** Runs `check` against a fixture's fake registry, OSV records and trust-registry entries. */
export async function checkCase(dir: string): Promise<Report> {
  const spec = JSON.parse(await fs.readFile(path.join(dir, "check.json"), "utf8")) as CheckSpec;
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "vouchmcp-test-"));
  try {
    const registryDir = path.join(tmp, "registry");
    await fs.mkdir(registryDir, { recursive: true });
    for (const e of spec.registry ?? []) {
      const file = path.join(registryDir, ...`${e.id}.json`.split("/"));
      await fs.mkdir(path.dirname(file), { recursive: true });
      await fs.writeFile(file, JSON.stringify(e));
    }
    if (spec.osv) {
      await writeOsvIndex(parseRef(spec.ref).ecosystem, spec.osv, tmp, "fixture", TODAY);
    }
    const prep = await prepareCheck(spec.ref, {
      fetcher: fixtureFetcher(dir, spec.responses),
      cacheDir: tmp,
      registryDir,
      today: TODAY,
    });
    const report = await runEngine(prep.input, {
      rules: await rules(),
      analyzers: [...ANALYZERS, prep.extra],
      today: TODAY,
      includeExperimental: true,
    });
    prep.post(report);
    return report;
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
}
