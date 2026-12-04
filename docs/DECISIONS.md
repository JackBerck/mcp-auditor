# Decisions

## ADR-0001: Build environment differs from the brief

- Context: The brief assumes Windows and `D:\Code`. This session runs in a Linux cloud container at `/home/user/mcp-auditor`. Its network policy blocks `nvd.nist.gov`, `api.osv.dev`, `modelcontextprotocol.io`, `genai.owasp.org`, `invariantlabs.ai`, and the GitHub REST API for repos outside the session.
- Decision: Build here. Use `raw.githubusercontent.com`, the npm and PyPI registry APIs, and the OSV bucket dumps as primary sources. Mark anything that could not be read from a primary source as unverified.
- Alternatives: Attach the user's Windows machine; widen the network policy.
- Consequences: "Tests pass on Windows" cannot be proven here. It needs a Windows CI runner or the user's machine. Some references stay marked unverified until re-checked.

## ADR-0002: Scope is option A

- Context: Research shows heavy overlap with existing tools. See POSITIONING.md.
- Decision: The maintainer chose option A on 2026-12-04: a curated registry plus a thin, Windows-tested CLI. Registry covers npm and PyPI.
- Alternatives: B, full build; C, contribute upstream.
- Consequences: M5 (source analysis) shrinks to what `check` needs. M6 (dynamic and remote probes) is mostly dropped. SRC and AUT rules stay in the outline as future work.

## ADR-0003: Name `vouchmcp`, rule prefix `VMCP`

- Context: The brief used the working name "MCP Auditor" and IDs `MCPA-*`. Name checks are in POSITIONING.md.
- Decision: Package and binary `vouchmcp`. Rule IDs `VMCP-<AREA>-<NNN>`. License Apache-2.0.
- Consequences: The repo folder is still `mcp-auditor`. It does not ship, so it stays.

## ADR-0004: Dependencies

- Runtime: `yaml` 2.9.1 (ISC) only. Rules and suppressions are YAML; Node has no YAML parser. JSON with comments uses a small in-repo stripper (`src/parsers/jsonc.ts`) instead of a dependency.
- No CLI framework. `src/cli/main.ts` parses arguments by hand, which avoids a dependency for a small flag set.
- Dev only: typescript, vitest, eslint with typescript-eslint, prettier, tsx (run scripts), ajv with ajv-formats and ajv-draft-04 (validate SARIF output against the official 2.1.0 schema in tests).
- All versions pinned exactly (`.npmrc` save-exact). `scripts/check-licenses.mjs` fails on any runtime license outside an allow list (MIT, ISC, Apache-2.0, BSD-2/3-Clause, 0BSD, BlueOak-1.0.0), so copyleft and unknown licenses are rejected.

## ADR-0005: Scoring formula

- Decision: See SCORING.md. Weights 40/15/5/1/0 by severity, times confidence factor 1/0.6/0.3. Verdict rules are separate from the score, so one critical finding always gives BLOCK whatever the score.
- Why: Simple and explainable in one table. Users read the verdict first; the score helps compare runs.
- Consequences: Score is not a calibrated probability. Docs say so.

## ADR-0006: Rules as data, analyzers as code

- Decision: Each rule's metadata (severity, confidence, text, references, CWE) is YAML in `rules/`. Detection logic is TypeScript in `src/analyzers/`. The engine refuses findings for unknown rule IDs, and a test fails if a rule has no positive and negative fixture.
- Alternatives: Pattern DSL in YAML. Rejected: most checks need parsing (command lines, schemas), not one regex.

## ADR-0007: Benchmark method and a post-hoc change

- Decision: Use the public shootout corpus (CC BY 4.0), fetched at test time and not vendored. Tune on v1 only and run v1.1 once as held-out.
- What happened: After the held-out run, TMD-003 (sensitive paths) alone was lowered from medium to low because it caused most false positives on both sets. This was a change made after seeing v1.1. BENCHMARKS.md reports the held-out number (41% recall, 7% FPR) and the current post-hoc number (39%, 2%) side by side.
- Consequences: A new, unseen corpus is needed for a clean number. Until then, quote the held-out figure.

## ADR-0008: Lockfile hashes exclude secrets and cache hints

- Decision: The launch hash covers command, args, URL, and env and header *names* only. The tool hash ignores `ttlMs`, `cacheScope` (spec 2026-07-28) and `_meta`. No timestamps, so the file is byte-stable.
- Why: Secret values must never land in a committed file. Cache hints change without the tool changing.
- Consequences: Rotating a secret value is not drift. Changing an env var's name is.
