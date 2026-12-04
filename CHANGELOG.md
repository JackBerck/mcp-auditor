# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: SemVer. Rule set versions (`rules/VERSION`) are tracked separately.

## [Unreleased]

### Added

- `scan`, `discover`, `lock`, `verify`, `report`, `explain` and `rules` commands.
- 41 rules (CFG, AGT, TMD, FLW, DRF, SYS), rule set 2026.12.0.
- Text, JSON, SARIF 2.1.0 and Markdown output.
- Suppressions with required reason and expiry. Baseline support.
- Deterministic lockfile `vouchmcp.lock`.
