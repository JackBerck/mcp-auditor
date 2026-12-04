// Fails if any runtime (non-dev) dependency has a license outside the allow list.
/* global console, process */
import { readFileSync } from "node:fs";
const ALLOW = new Set([
  "MIT",
  "ISC",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "0BSD",
  "BlueOak-1.0.0",
]);
const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
const bad = [];
for (const [path, meta] of Object.entries(lock.packages)) {
  if (!path || meta.dev) continue;
  const lic = meta.license ?? "UNKNOWN";
  if (!ALLOW.has(lic)) bad.push(`${path}: ${lic}`);
}
if (bad.length) {
  console.error("Disallowed runtime licenses:\n" + bad.join("\n"));
  process.exit(1);
}
console.log("Runtime dependency licenses OK");
