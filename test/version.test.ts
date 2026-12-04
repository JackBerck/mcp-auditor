import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { TOOL_VERSION } from "../src/version.js";

it("TOOL_VERSION matches package.json", () => {
  expect(TOOL_VERSION).toBe(JSON.parse(readFileSync("package.json", "utf8")).version);
});
