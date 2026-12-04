import { readFileSync } from "node:fs";
import path from "node:path";
import AjvModule from "ajv";
import { describe, expect, it } from "vitest";
import type { PackageInfo } from "../src/core/model.js";
import type { Finding, Report } from "../src/core/types.js";
import {
  applyRegistry,
  loadRegistry,
  matchPackage,
  validateEntry,
  type RegistryEntry,
} from "../src/registry/registry.js";
import { TODAY } from "./helpers.js";

const ROOT = path.resolve(__dirname, "..");
const schema = JSON.parse(
  readFileSync(path.join(ROOT, "registry", "schema", "entry.schema.json"), "utf8"),
) as object;
type AjvCtor = new (opts: object) => {
  compile: (s: object) => ((d: unknown) => boolean) & { errors?: unknown };
};
const Ajv = ((AjvModule as unknown as { default?: AjvCtor }).default ??
  AjvModule) as unknown as AjvCtor;
const ajv = new Ajv({ allErrors: true, strict: false });
const schemaValid = ajv.compile(schema);

const INT = "sha512-" + "A".repeat(86) + "==";
const base = (): RegistryEntry => ({
  schemaVersion: 1,
  id: "npm/@example/demo",
  ecosystem: "npm",
  package: "@example/demo",
  repository: "https://github.com/example/demo",
  publisher: {
    name: "Example",
    verification: [
      { method: "repository-org", detail: "org owns repo", evidence: "https://github.com/example" },
    ],
  },
  tier: "vendor-verified",
  status: "active",
  reviews: [
    {
      version: "1.0.0",
      artifact: { filename: "demo-1.0.0.tgz", integrity: INT },
      toolDefinitionHash: null,
      toolDefinitionNote: "not captured: no sandbox run",
      reviewedAt: "2026-11-01",
      expires: "2027-04-30",
      reviewers: ["alice"],
      toolRun: {
        tool: "vouchmcp",
        toolVersion: "0.0.0",
        rulesVersion: "2026.12.0",
        verdict: "OK-WITH-NOTES",
        findings: ["VMCP-SUP-005"],
      },
      evidence: [{ title: "review notes", url: "https://example.com/r" }],
      caveats: [],
    },
  ],
});

type Mut = (e: RegistryEntry & Record<string, unknown>) => void;
const mutate = (m: Mut) => {
  const e = structuredClone(base()) as RegistryEntry & Record<string, unknown>;
  m(e);
  return e;
};
const rv = (e: RegistryEntry) =>
  e.reviews[0] as RegistryEntry["reviews"][number] & Record<string, unknown>;

describe("registry schema and validator agree", () => {
  it("accept the base entry", () => {
    expect(validateEntry(base(), "npm/@example/demo.json")).toEqual([]);
    expect(schemaValid(base()), JSON.stringify(schemaValid.errors)).toBe(true);
  });

  const both: [string, Mut][] = [
    ["unknown field", (e) => (e.extra = 1)],
    ["bad ecosystem", (e) => (e.ecosystem = "cargo" as "npm")],
    ["bad tier", (e) => (e.tier = "gold" as "reference")],
    ["http repository", (e) => (e.repository = "http://github.com/x/y")],
    ["no verification", (e) => (e.publisher.verification = [])],
    ["revoked without reason", (e) => (e.status = "revoked")],
    ["no reviews", (e) => (e.reviews = [])],
    ["npm sha256 integrity", (e) => (rv(e).artifact.integrity = "sha256-" + "A".repeat(43) + "=")],
    ["null hash without note", (e) => delete rv(e).toolDefinitionNote],
    ["bad tool hash", (e) => (rv(e).toolDefinitionHash = "md5:abc")],
    ["bad date", (e) => (rv(e).reviewedAt = "01/11/2026")],
    ["bad reviewer handle", (e) => (rv(e).reviewers = ["not a handle!"])],
    ["duplicate reviewers", (e) => (rv(e).reviewers = ["a", "a"])],
    ["BLOCK verdict", (e) => (rv(e).toolRun.verdict = "BLOCK")],
    ["bad finding id", (e) => (rv(e).toolRun.findings = ["CFG-1"])],
    ["no evidence", (e) => (rv(e).evidence = [])],
    ["evidence over http", (e) => (rv(e).evidence = [{ title: "x", url: "http://x" }])],
    ["unknown review field", (e) => (rv(e).score = 5)],
  ];
  it.each(both)("both reject: %s", (_n, m) => {
    const e = mutate(m);
    expect(validateEntry(e, "npm/@example/demo.json").length).toBeGreaterThan(0);
    expect(schemaValid(e)).toBe(false);
  });

  // Cross-field rules JSON Schema cannot express; only the code validator enforces them.
  const codeOnly: [string, Mut][] = [
    ["id mismatch", (e) => (e.id = "npm/other")],
    ["expiry over 366 days", (e) => (rv(e).expires = "2028-01-01")],
    ["expiry before review", (e) => (rv(e).expires = "2026-10-01")],
    ["community-reviewed with one reviewer", (e) => (e.tier = "community-reviewed")],
    ["reason on active entry", (e) => (e.revocationReason = "x")],
    ["duplicate versions", (e) => e.reviews.push(structuredClone(rv(e)))],
    [
      "unnormalized pypi name",
      (e) => Object.assign(e, { ecosystem: "pypi", package: "Foo_Bar", id: "pypi/Foo_Bar" }),
    ],
  ];
  it.each(codeOnly)("code rejects: %s", (_n, m) => {
    expect(validateEntry(mutate(m)).length).toBeGreaterThan(0);
  });
  it("file path must match id", () => {
    expect(validateEntry(base(), "npm/demo.json")).toContain(
      "file must be at entries/npm/@example/demo.json",
    );
  });
});

const pkg = (actual = INT, version = "1.0.0"): PackageInfo => ({
  ecosystem: "npm",
  name: "@example/demo",
  version,
  ref: `npm:@example/demo@${version}`,
  artifact: { url: "https://x", filename: "demo-1.0.0.tgz", actual, kind: "npm-tarball" },
  maintainers: [],
  installScripts: {},
  manifestMismatch: [],
  files: [],
  warnings: [],
});

const finding = (
  ruleId: string,
  severity: Finding["severity"],
  confidence: Finding["confidence"] = "high",
): Finding => ({
  ruleId,
  severity,
  confidence,
  id: ruleId,
  title: "",
  area: "SUP",
  status: "stable",
  remediation: "",
  message: "",
  evidence: { location: {} },
});
const report = (findings: Finding[], verdict: Report["verdict"]): Report => ({
  schemaVersion: "1",
  toolName: "vouchmcp",
  toolVersion: "0",
  rulesVersion: "x",
  target: "t",
  findings,
  gaps: [],
  verdict,
  grade: "C",
  score: 85,
  errors: [],
});

describe("registry matching", () => {
  it("exact, other version, hash differs, expired, revoked", () => {
    expect(matchPackage(base(), pkg(), TODAY).match).toBe("exact");
    expect(matchPackage(base(), pkg(INT, "1.0.1"), TODAY).match).toBe("other-version");
    expect(matchPackage(base(), pkg("sha512-" + "B".repeat(86) + "=="), TODAY).match).toBe(
      "version-hash-differs",
    );
    expect(matchPackage(base(), pkg(), new Date("2027-05-01T00:00:00Z")).expired).toBe(true);
    const revoked = { ...base(), status: "revoked" as const, revocationReason: "takeover" };
    expect(matchPackage(revoked, pkg(), TODAY).match).toBe("none");
  });

  it("lowers REVIEW only for an exact match whose causes were acknowledged", () => {
    const e = base();
    const r = report([finding("VMCP-SUP-004", "medium")], "REVIEW");
    applyRegistry(r, matchPackage(e, pkg(), TODAY), ["VMCP-SUP-004"]);
    expect(r.verdict).toBe("OK-WITH-NOTES");
    expect(r.findings).toHaveLength(1);
    expect(r.registry?.verdictChange).toBe("REVIEW -> OK-WITH-NOTES");
  });
  it("keeps REVIEW when a cause is new to the reviewers", () => {
    const r = report([finding("VMCP-SUP-006", "high")], "REVIEW");
    applyRegistry(r, matchPackage(base(), pkg(), TODAY), ["VMCP-SUP-004"]);
    expect(r.verdict).toBe("REVIEW");
  });
  it("never changes BLOCK, and ignores non-exact or expired matches", () => {
    const b = report([finding("VMCP-SUP-010", "critical")], "BLOCK");
    applyRegistry(b, matchPackage(base(), pkg(), TODAY), ["VMCP-SUP-010"]);
    expect(b.verdict).toBe("BLOCK");
    const other = report([finding("VMCP-SUP-004", "medium")], "REVIEW");
    applyRegistry(other, matchPackage(base(), pkg(INT, "1.0.1"), TODAY), ["VMCP-SUP-004"]);
    expect(other.verdict).toBe("REVIEW");
    const old = report([finding("VMCP-SUP-004", "medium")], "REVIEW");
    applyRegistry(old, matchPackage(base(), pkg(), new Date("2027-06-01T00:00:00Z")), [
      "VMCP-SUP-004",
    ]);
    expect(old.verdict).toBe("REVIEW");
    const unrev = report([finding("VMCP-SUP-004", "medium")], "REVIEW");
    applyRegistry(unrev, matchPackage({ ...base(), tier: "unreviewed" }, pkg(), TODAY), [
      "VMCP-SUP-004",
    ]);
    expect(unrev.verdict).toBe("REVIEW");
  });
});

describe("shipped registry", () => {
  it("every entry in registry/entries validates", async () => {
    const reg = await loadRegistry(path.join(ROOT, "registry", "entries"));
    expect(reg.errors).toEqual([]);
    for (const e of reg.entries) expect(schemaValid(e), e.id).toBe(true);
  });
});
