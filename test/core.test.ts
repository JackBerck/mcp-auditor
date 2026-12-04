import { describe, expect, it } from "vitest";
import { findingId } from "../src/core/engine.js";
import { canonicalJson, hashJson } from "../src/core/hash.js";
import { redactText, redactValue, safeSnippet } from "../src/core/redact.js";
import { computeGrade, computeScore, computeVerdict } from "../src/core/scoring.js";
import { applySuppressions, parseSuppressions, SuppressionError } from "../src/core/suppress.js";
import type { Finding } from "../src/core/types.js";
import { TODAY } from "./helpers.js";

const f = (over: Partial<Finding>): Finding => ({
  id: "f_x",
  ruleId: "VMCP-CFG-001",
  title: "t",
  area: "CFG",
  severity: "medium",
  confidence: "high",
  status: "stable",
  remediation: "r",
  message: "m",
  evidence: { location: {} },
  ...over,
});

describe("redaction", () => {
  it("shows at most first 4 and last 2 characters", () => {
    const r = redactValue("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
    expect(r.startsWith("ghp_")).toBe(true);
    expect(r.endsWith("89")).toBe(true);
    expect(r).not.toContain("ABCDEF");
  });
  it("fully masks short values", () => expect(redactValue("abc123")).toBe("******"));
  it("redacts secrets inside text", () => {
    const t = redactText("token AKIAABCDEFGHIJKLMNOP here");
    expect(t).not.toContain("ABCDEFGHIJKLMNOP");
  });
  it("makes invisible characters visible in snippets", () => {
    expect(safeSnippet("a\u200bb")).toBe("a\\u{200b}b");
    expect(safeSnippet("x\u001b[8my")).toContain("\\x1b");
  });
});

describe("hashing", () => {
  it("is independent of key order", () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe(
      canonicalJson({ a: { c: 3, d: 2 }, b: 1 }),
    );
    expect(hashJson({ x: 1 })).toMatch(/^sha256:[0-9a-f]{64}$/);
  });
  it("finding ids are stable and contain no time", () => {
    const raw = {
      ruleId: "VMCP-CFG-001",
      message: "m",
      subject: "s",
      evidence: { location: { file: "a", pointer: "p" } },
    };
    expect(findingId(raw)).toBe(findingId({ ...raw, message: "different message" }));
  });
});

describe("scoring", () => {
  it("no findings", () => {
    expect(computeVerdict([])).toBe("NO-FINDINGS");
    expect(computeScore([])).toBe(100);
    expect(computeGrade(100, "NO-FINDINGS")).toBe("A");
  });
  it("critical with medium confidence blocks and grades F", () => {
    const list = [f({ severity: "critical", confidence: "medium" })];
    expect(computeVerdict(list)).toBe("BLOCK");
    expect(computeGrade(computeScore(list), "BLOCK")).toBe("F");
  });
  it("high means review, capped at C", () => {
    const list = [f({ severity: "high", confidence: "low" })];
    expect(computeVerdict(list)).toBe("REVIEW");
    expect(computeGrade(computeScore(list), "REVIEW")).toBe("C");
  });
  it("low-only is ok-with-notes", () =>
    expect(computeVerdict([f({ severity: "low" })])).toBe("OK-WITH-NOTES"));
  it("experimental and suppressed findings do not count", () => {
    expect(computeVerdict([f({ severity: "critical", status: "experimental" })])).toBe(
      "OK-WITH-NOTES",
    );
    expect(
      computeVerdict([
        f({ severity: "critical", suppressed: { reason: "r", expires: "2027-01-01" } }),
      ]),
    ).toBe("NO-FINDINGS");
    expect(computeScore([f({ severity: "critical", status: "experimental" })])).toBe(100);
  });
});

describe("suppressions", () => {
  const yml = (expires: string, reason = "Accepted: internal server, reviewed by security team") =>
    `suppressions:\n  - rule: VMCP-CFG-001\n    reason: "${reason}"\n    expires: ${expires}\n`;
  it("requires reason and expiry", () => {
    expect(() => parseSuppressions("suppressions:\n  - rule: VMCP-CFG-001\n", TODAY)).toThrow(
      SuppressionError,
    );
    expect(() => parseSuppressions(yml("2027-01-01", "short"), TODAY)).toThrow(/reason/);
  });
  it("rejects expiry more than a year out", () =>
    expect(() => parseSuppressions(yml("2030-01-01"), TODAY)).toThrow(/days away/));
  it("suppresses matching findings while valid", () => {
    const list = [f({})];
    const extra = applySuppressions(list, parseSuppressions(yml("2027-01-01"), TODAY), TODAY);
    expect(extra).toEqual([]);
    expect(list[0]!.suppressed?.expires).toBe("2027-01-01");
  });
  it("expired suppression does not suppress and raises VMCP-SYS-001", () => {
    const list = [f({})];
    const sups = parseSuppressions(yml("2026-11-01"), new Date("2026-10-01"));
    const extra = applySuppressions(list, sups, TODAY);
    expect(list[0]!.suppressed).toBeUndefined();
    expect(extra.map((e) => e.ruleId)).toEqual(["VMCP-SYS-001"]);
  });
});
