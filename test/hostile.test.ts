import { describe, expect, it } from "vitest";
import { findSecrets } from "../src/core/redact.js";
import {
  hiddenBase64,
  injectionSignals,
  markupTricks,
  sensitivePaths,
} from "../src/analyzers/text.js";
import { stripJsonc } from "../src/parsers/jsonc.js";
import { tokenize } from "../src/analyzers/cmdline.js";

/** Inputs built to trigger catastrophic backtracking in naive patterns. */
const hostile = [
  "a".repeat(100_000),
  "ignore ".repeat(20_000),
  "<!--".repeat(25_000),
  "A".repeat(50_000) + "!",
  "send " + "x".repeat(50_000) + " id_rsa",
  "\x1b[" + "1;".repeat(30_000),
  "![".repeat(30_000),
  "/*".repeat(30_000),
  '"'.repeat(50_001),
];

describe("hostile input stays fast", () => {
  for (const [i, s] of hostile.entries()) {
    it(`case ${i} (${s.length} chars) under 1.5s`, () => {
      const t0 = performance.now();
      injectionSignals(s);
      sensitivePaths(s);
      hiddenBase64(s);
      markupTricks(s);
      findSecrets(s);
      try {
        stripJsonc(s);
      } catch {
        /* parse errors are fine */
      }
      tokenize(s);
      expect(performance.now() - t0).toBeLessThan(1500);
    });
  }
});
