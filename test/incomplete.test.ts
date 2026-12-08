import { mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { FORMATS, renderReport } from "../src/reporters/index.js";
import { rules, scan } from "./helpers.js";

describe("incomplete scans", () => {
  it("never print the clean-result message when a config could not be parsed", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "vmcp-bad-"));
    await writeFile(path.join(dir, ".mcp.json"), "{bad json");
    const report = await scan(dir);
    expect(report.errors.length).toBeGreaterThan(0);
    for (const format of FORMATS.filter((f) => f === "text" || f === "markdown" || f === "html")) {
      const out = renderReport(report, await rules(), format, { color: false });
      expect(out).toContain("INCOMPLETE");
      expect(out).not.toContain("No findings at rules version");
    }
  });
});
