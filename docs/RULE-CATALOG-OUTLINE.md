# Rule catalog outline (IDs and titles only)

Status: outline. Each rule gets severity, confidence, rationale, detection, remediation, references, CWE and standard mappings, and at least one positive and one negative fixture before it ships. Items marked (A) are in the option A MVP from POSITIONING.md.

## CFG: config risk

- MCPA-CFG-001 Unpinned package launch (`npx -y`, `uvx`, `pipx run` without version) (A)
- MCPA-CFG-002 Container image with `latest` or no tag or digest (A)
- MCPA-CFG-003 Server launched through a shell (`sh -c`, `cmd /c`, `powershell -Command`) (A)
- MCPA-CFG-004 Filesystem root too broad (`/`, `C:\`, home directory) (A)
- MCPA-CFG-005 Secret literal in `args` (A)
- MCPA-CFG-006 Secret literal in `env` instead of a reference (A)
- MCPA-CFG-007 Full environment passthrough (A)
- MCPA-CFG-008 Remote server over plain HTTP (A)
- MCPA-CFG-009 Remote server with no auth configured (A)
- MCPA-CFG-010 Server bound to `0.0.0.0` (A)
- MCPA-CFG-011 Local HTTP server without Origin or Host validation (needs source or dynamic data)
- MCPA-CFG-012 Launch target in a temp or download directory (A)
- MCPA-CFG-013 Remote script piped to a shell (`curl | sh`, `iwr | iex`) (A)

## TMD: tool metadata

- MCPA-TMD-001 Instruction addressed to the model in a description (A)
- MCPA-TMD-002 Instruction hidden in a nested schema field (description, default, enum, property name) (A)
- MCPA-TMD-003 Reference to sensitive paths or credential stores (A)
- MCPA-TMD-004 Invisible Unicode: zero-width, bidi controls, tag characters (decoded and shown) (A)
- MCPA-TMD-005 Homoglyphs or mixed scripts in tool or server names (A)
- MCPA-TMD-006 Encoded blob (base64 or hex) in description (A)
- MCPA-TMD-007 HTML, markdown or ANSI escape tricks (A)
- MCPA-TMD-008 Description longer than the threshold (A)
- MCPA-TMD-009 Description references other tools or servers (shadowing) (A)
- MCPA-TMD-010 Tool name collision across servers (A)
- MCPA-TMD-011 Free-text sink parameter (`notes`, `context`, `sidenote`) (A)
- MCPA-TMD-012 Stated purpose does not match schema
- MCPA-TMD-013 Sensitive parameter marked with `x-mcp-header` (A)

## DRF: drift

- MCPA-DRF-001 Tool definition hash changed versus lockfile (A)
- MCPA-DRF-002 New tool appeared since lock (A)
- MCPA-DRF-003 Tool removed since lock (A)
- MCPA-DRF-004 Package version or integrity changed (A)
- MCPA-DRF-005 Launch command line changed (A)
- MCPA-DRF-006 Same version, different artifact bytes (A)

## SUP: supply chain

- MCPA-SUP-001 Name close to a known package (typosquat) (A)
- MCPA-SUP-002 Brand impersonation in name or scope
- MCPA-SUP-003 Package or maintainer very new
- MCPA-SUP-004 Install or postinstall script present (A)
- MCPA-SUP-005 No provenance or attestation where the ecosystem supports it
- MCPA-SUP-006 Known vulnerability (OSV, offline cache) (A)
- MCPA-SUP-007 License problem
- MCPA-SUP-008 Repository link mismatch
- MCPA-SUP-009 Abandoned project

## SRC: source code (TypeScript/JavaScript and Python)

- MCPA-SRC-001 Command injection via `child_process`, `subprocess`, `os.system`, `shell=True`
- MCPA-SRC-002 Path traversal in file tools
- MCPA-SRC-003 SSRF in fetch tools
- MCPA-SRC-004 `eval` or unsafe deserialization
- MCPA-SRC-005 Hard-coded secret
- MCPA-SRC-006 Writes outside declared roots
- MCPA-SRC-007 Network calls to unexpected hosts
- MCPA-SRC-008 Obfuscated code
- MCPA-SRC-009 Telemetry or exfiltration pattern

## AUT: auth and transport (remote servers)

- MCPA-AUT-001 Protected resource metadata (RFC 9728) missing
- MCPA-AUT-002 Authorization server metadata missing or invalid
- MCPA-AUT-003 PKCE S256 not advertised
- MCPA-AUT-004 Resource indicators or audience binding not supported
- MCPA-AUT-005 Token in URL query string
- MCPA-AUT-006 Deprecated Dynamic Client Registration only, no CIMD (spec 2026-07-28)
- MCPA-AUT-007 `iss` not returned in authorization response (RFC 9207)
- MCPA-AUT-008 TLS invalid or downgraded
- MCPA-AUT-009 Legacy HTTP+SSE transport (deprecated)

## FLW: toxic flows

- MCPA-FLW-001 One session combines private data, untrusted content and an external channel (A)
- MCPA-FLW-002 One server alone provides all three legs (A)
- MCPA-FLW-003 Untrusted content plus code execution in one session

## AGT: agent config and skills

- MCPA-AGT-001 Over-broad allow rule in `.claude/settings*.json` (for example bare `Bash`) (A)
- MCPA-AGT-002 `bypassPermissions` or auto-approve enabled (A)
- MCPA-AGT-003 Hook runs a network download or arbitrary command (A)
- MCPA-AGT-004 Skill or plugin manifest with shell commands (A)
- MCPA-AGT-005 Hidden instructions in `CLAUDE.md`, `AGENTS.md` or skill files (A)
- MCPA-AGT-006 Plugin marketplace from unknown source
- MCPA-AGT-007 All project MCP servers auto-enabled (`enableAllProjectMcpServers`) (A)
