# Progress

## Current milestone

M4 Package sources, supply chain, trust registry: **built, at STOP gate**. The registry ships empty. Seed entries and their evidence are drafted for the maintainer's review and not committed.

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
- M4:
  - `check` for npm and PyPI: in-memory download, hash check, safe tar and zip readers with limits, provenance read.
  - Offline OSV (`osv sync`, `osv status`).
  - SUP rules 001, 003–006 and 008–013; DRF-006.
  - Registry schema, validator, CLI (`list`, `show`, `validate --online`, `submit`), REGISTRY-GOVERNANCE.md, CI job.
  - 53 rules, 138 fixture cases.

## Verified here

- `npm run typecheck`, `npm run lint`, `npm run format:check`, `npm test` pass on Linux (Node 22 here; engines allow 20+).
- 357 tests, including ReDoS timing tests, tar/zip traversal and bomb tests, and registry schema-versus-code agreement.
- Live checks on 2026-12-04 against the real npm and PyPI registries and the real OSV dumps:
  - `check` finds CVE-2025-53109 and CVE-2025-53110 in `@modelcontextprotocol/server-filesystem@2025.3.28`, and none in 2.4.1;
  - CVE-2025-6514 in `mcp-remote@0.1.15`, and none in 0.1.16;
  - a postinstall hook in `esbuild@0.25.0`.

## Not verified

- Windows and macOS: CI has never run, because nothing is pushed. Windows path logic is unit-tested with `path.win32` on Linux only.
- Real client configs on a real machine.
- Unverified discovery paths, marked in DISCOVERY.md.

## Not built in M4

- `github:` refs: codeload and the GitHub API are blocked here, and option A does not need them yet.
- SUP-002 (brand impersonation) and SUP-007 (license).
- Sigstore signature verification (ADR-0011).
- `toolDefinitionHash` for registry reviews needs a sandboxed handshake, which does not exist yet. Seed entries will have `null` with a note.

## Next

- Maintainer decision on the seed entries, then commit them.
- M5 (reduced under option A) or M7 release-candidate prep.

## Blockers

- Build environment is Linux, not Windows (ADR-0001).
- Blocked hosts: NVD, OSV API, modelcontextprotocol.io, genai.owasp.org, invariantlabs.ai.
