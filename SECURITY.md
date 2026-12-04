# Security policy

## Reporting a vulnerability in vouchmcp

Use GitHub private vulnerability reporting on this repository ("Security" tab, "Report a vulnerability"). Do not open a public issue.

We aim to acknowledge reports within 7 days and to agree a fix date with you. We credit reporters who want credit.

In scope:

- Code execution or file writes triggered by scanning a crafted config, tool list or package.
- Path traversal or resource exhaustion in archive handling.
- Regex denial of service.
- Secrets leaking into reports, lockfiles or logs without redaction.
- Network requests the docs say do not happen.
- Archive bombs or path traversal that get past the limits in `src/sources/archive.ts`.

Out of scope: detection gaps, meaning a malicious sample that vouchmcp does not flag. Report those as normal issues or rule proposals.

## Supported versions

Only the latest release gets fixes before 1.0.

## Our own guarantees

- vouchmcp never executes scanned code and never installs scanned packages.
- Only `check`, `registry submit`, `osv sync` and `registry validate --online` use the network, with HTTPS GET requests to public registries and datasets. `--offline` refuses them.
- Downloaded archives are unpacked in memory with size, entry-count and compression-ratio limits. Absolute paths, `..` and links are skipped.
- No telemetry.

## Reporting a problem in someone else's MCP server

See [docs/DISCLOSURE.md](docs/DISCLOSURE.md).
