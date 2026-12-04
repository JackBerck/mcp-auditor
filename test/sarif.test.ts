import { readFileSync } from "node:fs";
import path from "node:path";
import AjvModule from "ajv-draft-04";
import { describe, expect, it } from "vitest";
import { toSarif } from "../src/reporters/sarif.js";
import { FIXTURES, rules, scan } from "./helpers.js";

const schema = JSON.parse(
  readFileSync(path.join(__dirname, "schemas", "sarif-schema-2.1.0.json"), "utf8"),
);
type AjvCtor = new (opts: object) => {
  compile: (s: object) => ((d: unknown) => boolean) & { errors?: unknown };
};
const Ajv = ((AjvModule as unknown as { default?: AjvCtor }).default ??
  AjvModule) as unknown as AjvCtor;
const ajv = new Ajv({ allErrors: true, strict: false });
const validate = ajv.compile(schema);

describe("SARIF output", () => {
  it("validates against the SARIF 2.1.0 schema", async () => {
    const report = await scan(
      path.join(FIXTURES, "rules", "VMCP-TMD-001", "positive", "invariant-style"),
    );
    expect(report.findings.length).toBeGreaterThan(0);
    const sarif = toSarif(report, await rules());
    const ok = validate(sarif);
    expect(validate.errors ?? []).toEqual([]);
    expect(ok).toBe(true);
  });

  it("validates with zero findings", async () => {
    const report = await scan(path.join(FIXTURES, "rules", "VMCP-CFG-001", "negative", "pinned"));
    expect(validate(toSarif(report, await rules()))).toBe(true);
  });

  it("is byte-identical across runs (deterministic)", async () => {
    const dir = path.join(FIXTURES, "rules", "VMCP-FLW-001", "positive", "tool-lists");
    const a = JSON.stringify(toSarif(await scan(dir), await rules()));
    const b = JSON.stringify(toSarif(await scan(dir), await rules()));
    expect(a).toBe(b);
  });
});
