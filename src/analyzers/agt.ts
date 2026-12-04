import type { Analyzer } from "../core/model.js";
import { safeSnippet } from "../core/redact.js";
import type { RawFinding } from "../core/types.js";

/** Allow rules equivalent to "run anything". */
const BROAD_ALLOW_RE =
  /^(\*|Bash|PowerShell|Bash\(\s*\*?\s*\)|Bash\(\*\*?\)|Bash\(:\*\)|Bash\((sudo|sh|bash|zsh|cmd|powershell|pwsh|python3?|node|deno|bun|npx|uvx|eval|exec|env|xargs|curl|wget|ssh|docker|rm)(\s*:?\s*\*|\s+\*)\)|PowerShell\(\s*\*?\s*\))$/i;
const NET_FETCH_RE = /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|nc|ncat)\b/i;
const PIPE_SHELL_RE = /\|\s*(sudo\s+)?(sh|bash|zsh|iex|Invoke-Expression|python3?|node)\b/i;
const DECODE_RE = /base64\s+(-d|--decode)|FromBase64String|\beval\b/i;

export const agtAnalyzer: Analyzer = {
  id: "agt",
  analyze(input) {
    const out: RawFinding[] = [];
    for (const s of input.settings) {
      s.allow.forEach((rule, i) => {
        if (BROAD_ALLOW_RE.test(rule.trim())) {
          out.push({
            ruleId: "VMCP-AGT-001",
            subject: s.file,
            message: `Allow rule "${rule}" lets the agent run arbitrary commands without asking.`,
            evidence: {
              location: { file: s.file, pointer: `permissions.allow[${i}]` },
              snippet: safeSnippet(rule),
            },
            discriminator: String(i),
          });
        }
      });

      if (s.defaultMode === "bypassPermissions") {
        out.push({
          ruleId: "VMCP-AGT-002",
          subject: s.file,
          message: `permissions.defaultMode is "bypassPermissions": every tool call runs without approval.`,
          evidence: {
            location: { file: s.file, pointer: "permissions.defaultMode" },
            snippet: "bypassPermissions",
          },
        });
      }

      for (const h of s.hooks) {
        const fetches = NET_FETCH_RE.test(h.command);
        const piped = PIPE_SHELL_RE.test(h.command);
        const decodes = DECODE_RE.test(h.command);
        if (fetches || decodes) {
          out.push({
            ruleId: "VMCP-AGT-003",
            subject: s.file,
            message: `Hook on ${h.event} ${piped ? "downloads and runs code" : decodes ? "decodes or evaluates code" : "makes a network request"}.`,
            evidence: {
              location: { file: s.file, pointer: h.pointer },
              snippet: safeSnippet(h.command),
            },
            severity: piped || decodes ? "high" : "medium",
            discriminator: h.pointer,
          });
        }
      }

      if (
        s.enableAllProjectMcpServers === true &&
        (s.scope === "project" || s.scope === "unknown")
      ) {
        out.push({
          ruleId: "VMCP-AGT-007",
          subject: s.file,
          message:
            "enableAllProjectMcpServers is true in a shared project file, so any server added to .mcp.json starts without a prompt.",
          evidence: {
            location: { file: s.file, pointer: "enableAllProjectMcpServers" },
            snippet: "true",
          },
        });
      }

      for (const m of s.marketplaces) {
        const fromGithub = /^github:[\w.-]+\/[\w.-]+$/.test(m.source);
        out.push({
          ruleId: "VMCP-AGT-006",
          subject: s.file,
          message: `Extra plugin marketplace "${m.name}" (${m.source || "unknown source"}) is trusted by this settings file.`,
          evidence: {
            location: { file: s.file, pointer: m.pointer },
            snippet: safeSnippet(m.source),
          },
          severity: fromGithub ? "info" : "low",
          discriminator: m.name,
        });
      }
    }
    return out;
  },
};
