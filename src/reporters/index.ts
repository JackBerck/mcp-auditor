import type { RuleSet } from "../core/rules.js";
import type { Report } from "../core/types.js";
import { toHtml } from "./html.js";
import { toMarkdown } from "./markdown.js";
import { toSarif } from "./sarif.js";
import { toText } from "./text.js";

export type Format = "text" | "json" | "sarif" | "markdown" | "html";
export const FORMATS: Format[] = ["text", "json", "sarif", "markdown", "html"];

export function renderReport(
  report: Report,
  rules: RuleSet,
  format: Format,
  opts: { color: boolean },
): string {
  switch (format) {
    case "json":
      return JSON.stringify(report, null, 2) + "\n";
    case "sarif":
      return JSON.stringify(toSarif(report, rules), null, 2) + "\n";
    case "markdown":
      return toMarkdown(report);
    case "html":
      return toHtml(report);
    default:
      return toText(report, { color: opts.color });
  }
}
