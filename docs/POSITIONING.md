# Positioning memo (M0 gap decision)

Date: 2026-12-04. Evidence: COMPETITIVE-ANALYSIS.md and REFERENCES.md.

## Finding

The gap for "another MCP scanner" is weak. Five or more maintained open-source tools already cover the core of the brief.

- MCP Trust Checker (MIT, TypeScript) already ships most of our planned architecture: an offline deterministic engine, a lockfile with drift detection, toxic-flow analysis, safe package fetch, SARIF, a published score formula and a CI benchmark.
- AgentAuditKit (Apache-2.0, Python) already covers MCP configs, `.claude/` settings, hooks, skills, pinning and SARIF, with hundreds of rules.
- mcpscan covers `.claude/` hooks and permissions with zero network.
- Snyk Agent Scan is the most popular tool (about 3.3k stars). It needs a token and sends descriptions to Snyk, so privacy-minded users already have offline alternatives.

Building the full M1–M7 plan would mostly re-implement these tools.

## Which differentiators survived

| # | Differentiator | Verdict |
|---|---|---|
| 1 | Offline, zero telemetry | Dropped. At least four tools already do this. |
| 2 | Windows-first | Kept, but weak alone. No tool claims tested Windows coverage of Claude Desktop, VS Code, Cursor, WSL2 paths and PowerShell or `cmd /c` quoting. |
| 3 | MCP + skills + hooks + settings in one tool | Dropped. AgentAuditKit and mcpscan do this. |
| 4 | Human-reviewed, version- and hash-pinned trust registry | **Kept. Strongest gap.** Every "registry" found is either metadata (official MCP Registry) or automated grades (MCP Trust Checker, Manifold, CraftedTrust). None found records who reviewed which exact artifact hash, when it expires, and how to appeal. |
| 5 | Lockfile rug-pull guard | Dropped as a differentiator. We still need it, as table stakes. |
| 6 | Deterministic core, optional LLM | Dropped. Common. |
| 7 | Explanations, Indonesian docs | Minor plus. |
| new | Public, reproducible precision/recall on a third-party corpus | Partial. The mcp-scanner-shootout corpus shows existing tools at 0–28% recall on poisoning. Reporting honest numbers on that corpus is credible, not unique. |

## Honest one-sentence pitch

"A human-reviewed, hash-pinned trust registry for MCP servers, plus a small offline CLI that checks the servers on your machine, including Windows, against it and against a lockfile."

## Options

**A. Narrow go (recommended).** Build the registry as the product and a thin CLI around it.
- Registry: schema, governance, review records pinned to npm `dist.integrity` or PyPI sha256 and to a tool-definition hash, expiry, revocation, appeal.
- CLI: `discover` (Windows-tested), `lock`/`verify`, `check <package-ref>` (safe fetch, registry lookup), a focused set of CFG and TMD rules, SARIF output.
- Interop: import SARIF from AgentAuditKit, MCP Trust Checker or Cisco instead of re-implementing their deep source analysis. Contribute rules upstream where they fit (AgentAuditKit is Apache-2.0).
- Drops from the original plan: M5 full AST source analysis and most of M6 dynamic sandboxing, unless a gap appears later.
- Risk: a registry needs reviewers. Without a community, it stays small. The seed is 3–5 entries.

**B. Full build as briefed.** Feasible, but it duplicates MCP Trust Checker almost feature for feature. Adoption would be hard to win. Not recommended.

**C. No-go on a new tool.** Contribute Windows discovery fixes and rules to AgentAuditKit or MCP Trust Checker, and publish the registry as a plain data repository any scanner can read. Lowest effort, least ownership.

## Recommendation

Go with option A. The registry is the only differentiator that survived research, and a thin, Windows-tested CLI makes it usable. Re-check the gap at M4: if a human-reviewed registry appears elsewhere first, switch to option C.

## MVP scope for option A

1. Finding model, rule YAML loader, suppressions with expiry, text/JSON/SARIF reporters, `explain`.
2. `discover` for Claude Desktop, Claude Code (user, project, local), Cursor, VS Code, Windsurf, Cline, with Windows path tests.
3. CFG rules and a focused TMD set (hidden Unicode, injection phrasing in nested schemas, sensitive paths, cross-tool references, name collisions), measured against the shootout corpus.
4. `lock` / `verify` with DRF rules, tolerant of 2026-07-28 fields such as `ttlMs`.
5. Safe npm and PyPI fetch (no install, archive-bomb limits) for `check`.
6. Registry schema, validator, governance, 3–5 seed entries after a STOP.
7. SARIF import from other scanners (stretch).

## Name

`mcp-auditor` is taken on npm (an MCP interaction logger, 0.1.1) and on PyPI (an "agentic security testing" tool, 0.5.0). Checked 2026-12-04 via the registry APIs.

Free on both npm and PyPI on 2026-12-04: `mcp-lockguard`, `mcpwarden`, `vouchmcp`, `vettool`. GitHub name availability could not be checked from the build environment.

Suggestion for option A: `vouchmcp`, because the product is review records that vouch for a specific artifact. `mcpwarden` fits better if the CLI stays the main surface.
