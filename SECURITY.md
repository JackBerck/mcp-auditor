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

Out of scope: detection gaps, meaning a malicious sample that vouchmcp does not flag. Report those as normal issues or rule proposals.

## Supported versions

Only the latest release gets fixes before 1.0.

## Our own guarantees

- vouchmcp never executes scanned code and never installs scanned packages.
- Commands that use the network say so, and `--offline` disables them.
- No telemetry.

## Reporting a problem in someone else's MCP server

See [docs/DISCLOSURE.md](docs/DISCLOSURE.md).
