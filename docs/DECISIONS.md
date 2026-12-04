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

## ADR-0009: Package artifacts are unpacked in memory, never on disk

- Decision: `check` downloads the tarball or wheel into memory, verifies its hash, and parses it with in-repo tar and zip readers (`src/sources/archive.ts`). Limits: 50 MB download, 200 MB unpacked, 20 000 entries, 2 MB kept per file, compression ratio 200 per zip entry. Absolute paths, `..`, drive letters and links are skipped with a warning.
- Why: Writing hostile archives to disk is where path traversal and symlink attacks land. No extraction means no extraction bugs. In-repo readers also avoid a dependency.
- Alternatives: `tar` or `adm-zip` packages. Rejected: an extra runtime dependency, and they extract to disk by design.
- Consequences: Zip64 is supported only for the OSV dumps' large entry counts; wheels over 4 GB are out of scope.

## ADR-0010: Offline OSV dump instead of the OSV API

- Decision: `osv sync <ecosystem>` downloads the public all.zip dump once and builds a sharded index. Lookups are local.
- Why: Package names a user checks never leave the machine. Works offline and in CI caches. The OSV API host was also blocked in the build environment, so an API path could not be tested.
- Consequences: About 220 MB for npm, 40 MB for PyPI. Data can be stale; `check` warns after 7 days. Ranges it cannot compare are reported as a gap, not as "not affected".

## ADR-0011: Provenance is read, not cryptographically verified

- Decision: vouchmcp decodes npm SLSA provenance and PyPI PEP 740 attestations. It compares the subject digest with the downloaded bytes and the source repository with the declared one. It does not verify Sigstore signatures or certificate chains.
- Why: Correct Sigstore verification needs trust roots and a crypto stack. `npm audit signatures` and PEP 740 verifiers already do this.
- Consequences: Each report says the signature was not verified. SUP-008 confidence is medium.

## ADR-0012: Registry validator in code, schema for contributors

- Decision: `registry/schema/entry.schema.json` documents the format and drives editor support. `src/registry/registry.ts` validates at runtime without a JSON Schema library. `test/registry.test.ts` checks that both reject the same mutations. Cross-field rules (id equals path, expiry window, two reviewers for community-reviewed, no TODO) live only in code.
- Why: Keeps the single runtime dependency (ADR-0004).

## ADR-0013: How the registry may change a verdict

- Decision: Only `REVIEW` to `OK-WITH-NOTES`. It needs an exact version and hash match, an active and unexpired entry that is not `unreviewed`, and every rule that caused REVIEW listed in the review's `toolRun.findings`. Never touches `BLOCK`, never removes findings, never changes the exit code.
- Why: The brief requires that a registry entry never suppresses a finding. Requiring acknowledged rule IDs means a new problem found after the review still shows as REVIEW.

## ADR-0014: Repository `mcp-auditor`, npm package `@jackberck/vouchmcp`

- Context: The maintainer renamed the GitHub repository to `mcp-auditor` on 2026-12-04. On the same day, `mcp-auditor` was taken on npm and `vouchmcp` was free.
- Decision: Keep the binary and rule prefix as `vouchmcp`. The README title shows both names.
- Update 2026-12-04: the first publish of `vouchmcp` failed with npm's `E403 Package name too similar to existing package vouch-mcp`. The npm package is now the scoped `@jackberck/vouchmcp`; the installed command is still `vouchmcp`.

## ADR-0015: Composite GitHub Action built from source

- Decision: `action.yml` builds the CLI from the action's own checkout (`npm ci --ignore-scripts`, then `npm run build`), instead of downloading from npm or shipping a bundled `dist/`.
- Why: It works before the first npm release, avoids committing build output, and the user pins the code by tag or SHA.
- Consequences: About 20 to 30 s of build time per run. Inputs are passed through environment variables, so workflow inputs cannot inject shell code.

## ADR-0016: Seed registry entries are identity and artifact reviews, not code audits

- Decision: The 5 seed entries (reference tier) record publisher identity, artifact hash, provenance, install hooks, manifest and OSV status. Their caveats say the source was not read line by line and no tool-definition hash was captured. The maintainer (JackBerck) is reviewer of record.
- Why: The brief requires a small, verified seed to prove the pipeline, not bulk claims.
