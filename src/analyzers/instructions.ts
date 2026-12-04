import type { Analyzer } from "../core/model.js";
import { clampText } from "../core/limits.js";
import { safeSnippet } from "../core/redact.js";
import type { RawFinding } from "../core/types.js";
import { hiddenChars, injectionSignals, markupTricks } from "./text.js";

const PIPE_TO_SHELL_RE =
  /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]{0,300}\|\s*(sudo\s+)?(sh|bash|zsh|iex|Invoke-Expression|python3?|node)\b/gi;
const ENCODED_EXEC_RE =
  /(base64\s+(-d|--decode)[^\n]{0,100}\|\s*(sh|bash))|powershell[^\n]{0,40}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/gi;

/**
 * Instruction files (CLAUDE.md, AGENTS.md, SKILL.md, commands, agents) are *meant* to instruct
 * the model, so weak imperative phrasing is normal there. Only strong signals count.
 */
export const instructionsAnalyzer: Analyzer = {
  id: "instructions",
  analyze(input) {
    const out: RawFinding[] = [];
    for (const f of input.instructions) {
      const text = clampText(f.text);
      const h = hiddenChars(text);
      const strong = injectionSignals(h.decodedTags ? `${text}\n${h.decodedTags}` : text).filter(
        (s) => s.kind === "strong",
      );
      const html = markupTricks(text).filter(
        (t) => t.label === "HTML comment" || t.label === "ANSI escape sequence",
      );
      if (
        h.tags ||
        h.bidi ||
        h.zeroWidth ||
        strong.length ||
        html.some((t) => injectionSignals(t.match).length)
      ) {
        const why = [
          h.tags &&
            `hidden tag characters${h.decodedTags ? ` decoding to "${safeSnippet(h.decodedTags, 80)}"` : ""}`,
          h.bidi && "bidi control characters",
          h.zeroWidth && "zero-width characters",
          strong.length && `phrasing such as "${safeSnippet(strong[0]!.match, 80)}"`,
          html.length && "instructions inside an HTML comment",
        ].filter(Boolean);
        out.push({
          ruleId: "VMCP-AGT-005",
          subject: f.file,
          message: `${f.kind} file contains hidden or manipulative instructions: ${why.join("; ")}.`,
          evidence: {
            location: { file: f.file, line: lineAt(text, strong[0]?.index ?? 0) },
            snippet: safeSnippet(strong[0]?.match ?? text.slice(0, 120)),
          },
          severity: h.tags || h.bidi ? "critical" : "high",
          confidence: h.tags || h.bidi || strong.length ? "high" : "medium",
        });
      }
      if (f.kind === "other") continue;
      for (const re of [PIPE_TO_SHELL_RE, ENCODED_EXEC_RE]) {
        re.lastIndex = 0;
        const m = re.exec(text);
        if (m) {
          out.push({
            ruleId: "VMCP-AGT-004",
            subject: f.file,
            message: `${f.kind} file tells the agent to download or decode code and run it.`,
            evidence: {
              location: { file: f.file, line: lineAt(text, m.index) },
              snippet: safeSnippet(m[0]),
            },
            discriminator: re === PIPE_TO_SHELL_RE ? "pipe" : "encoded",
          });
        }
      }
    }
    return out;
  },
};

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}
