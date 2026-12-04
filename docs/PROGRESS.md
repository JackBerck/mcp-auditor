# Progress

## Current milestone

M4 Registry and `check`: not started. M1–M3 done (see below).

## Decisions taken at the M0 gate (2026-12-04)

Scope option A, name `vouchmcp`, registry npm plus PyPI, license Apache-2.0. See DECISIONS.md ADR-0002 and ADR-0003.

## Done

- M0: research docs (COMPETITIVE-ANALYSIS, REFERENCES, POSITIONING, THREAT-MODEL, RULE-CATALOG-OUTLINE).
- M1 foundations:
  - TypeScript strict, ESM, Node 20+.
  - ESLint, Prettier, Vitest.
  - CI matrix (Windows, Ubuntu, macOS × Node 20, 22) with pinned action SHAs.
  - LICENSE, NOTICE, Dependabot, CODEOWNERS, templates.
  - Core: types, redaction, canonical hashing, size limits, rule loader, scoring, suppressions, engine.
  - Reporters: text, JSON, SARIF 2.1.0 (schema-validated in tests), Markdown.
- M2 static analysis:
  - Discovery of client configs on Windows, macOS, Linux and WSL2 (DISCOVERY.md).
  - Parsers for every client config shape, Windows command-line unwrapping.
  - 41 rules: CFG, AGT, TMD, FLW, DRF, SYS (RULES.md).
  - 107 fixture cases, at least one positive and one negative per rule.
  - Benchmark on the shootout corpus (BENCHMARKS.md).
- M3 lockfile: `lock` and `verify`, DRF rules, exit 4 on drift.
- Docs: README, CLI, SCORING, DISCOVERY, BENCHMARKS, SECURITY, DISCLOSURE, CONTRIBUTING, CODE_OF_CONDUCT, CHANGELOG.

## Verified here

- `npm run typecheck`, `npm run lint`, `npm run format:check`, `npm test` pass on Linux, Node 20.
- 204 tests, including ReDoS timing tests on hostile inputs.

## Not verified

- Windows and macOS: CI has never run, because nothing is pushed. Windows path logic is unit-tested with `path.win32` on Linux only.
- Real client configs on a real machine.
- Unverified discovery paths, marked in DISCOVERY.md.

## Next

- M4: safe npm and PyPI fetch (tarball only, archive limits, no install), SUP rules, offline OSV cache, `check` command, registry schema and validator.
- **STOP** before seeding registry entries. Show entries and evidence first.

## Blockers

- Build environment is Linux, not Windows (ADR-0001).
- Blocked hosts: NVD, OSV API, modelcontextprotocol.io, genai.owasp.org, invariantlabs.ai.
