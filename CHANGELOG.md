# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: SemVer. Rule set versions (`rules/VERSION`) are tracked separately.

## [Unreleased]

### Fixed

- Text, Markdown and HTML reports no longer say "No findings ... not a guarantee of safety" when part of the scan failed (for example an unparseable `.mcp.json`). They now print `INCOMPLETE` with the error count. Exit code 3 is unchanged.

## [0.1.0-rc.1] - 2026-12-04

### Added

- `scan`, `discover`, `lock`, `verify`, `report`, `explain` and `rules` commands.
- Rules for CFG, AGT, TMD, FLW, DRF and SYS (41 at first, 53 with the later additions below), rule set 2026.12.0.
- Text, JSON, SARIF 2.1.0 and Markdown output.
- Suppressions with required reason and expiry. Baseline support.
- Deterministic lockfile `vouchmcp.lock`.
- `check <package-ref>` for npm and PyPI: in-memory download, hash and provenance checks, no install.
- `osv sync` and `osv status`: offline OSV vulnerability data.
- Trust registry: schema, validator, `registry list|show|validate|submit`, governance doc, and 5 seed entries (MCP reference servers).
- HTML report format (self-contained, no scripts, Content-Security-Policy `default-src 'none'`).
- `init-ci` command and a composite GitHub Action (`JackBerck/mcp-auditor@<ref>`) with SARIF output and a job summary.
- `verify` honours `--output`.
- Manual release workflow with SBOM and npm provenance. Published on npm as `@jackberck/vouchmcp` (command `vouchmcp`).
- SUP rules 001, 003–006, 008–013 and DRF-006. Rule set now 53 rules.
