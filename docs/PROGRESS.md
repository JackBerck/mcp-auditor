# Progress

## Current milestone

M0 Research and positioning: **done, at STOP gate**. Waiting for the maintainer's decisions.

## Done

- Repo created, `git init`.
- `docs/COMPETITIVE-ANALYSIS.md`: 8 tools, gateways, official registry, public benchmark.
- `docs/REFERENCES.md`: MCP spec 2026-07-28 (auth, client registration, best practices, transports, tools), OWASP lists, attack write-ups, 6 CVEs verified against the OSV dump.
- `docs/POSITIONING.md`: gap memo with go/no-go recommendation and name check.
- `docs/THREAT-MODEL.md`: draft.
- `docs/RULE-CATALOG-OUTLINE.md`: IDs and titles.

## Next

- Depends on the answers to the open questions. If option A: M1 foundations, scoped to the MVP list in POSITIONING.md.

## Blockers

- Build environment is Linux, not Windows (ADR-0001).
- Blocked hosts: NVD, OSV API, modelcontextprotocol.io, genai.owasp.org, invariantlabs.ai. Some references are marked unverified.

## Open questions for the maintainer

1. Scope: option A (registry plus thin CLI), B (full build) or C (contribute upstream)?
2. Name: `vouchmcp`, `mcpwarden`, or another?
3. Registry scope for seeding: npm only, or npm plus PyPI?
4. License: confirm Apache-2.0.
