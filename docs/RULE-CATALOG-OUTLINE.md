# Rule catalog outline (IDs and titles only)

Status: outline. Implemented rules and their full metadata are in `docs/RULES.md` (generated). This file keeps the plan, including rules not built yet. Each rule gets severity, confidence, rationale, detection, remediation, references, CWE and standard mappings, and at least one positive and one negative fixture before it ships. Items marked (A) are in the option A MVP from POSITIONING.md.

## CFG: config risk

- VMCP-CFG-001 Unpinned package launch (`npx -y`, `uvx`, `pipx run` without version) (A)
- VMCP-CFG-002 Container image with `latest` or no tag or digest (A)
- VMCP-CFG-003 Server launched through a shell (`sh -c`, `cmd /c`, `powershell -Command`) (A)
- VMCP-CFG-004 Filesystem root too broad (`/`, `C:\`, home directory) (A)
- VMCP-CFG-005 Secret literal in `args` (A)
- VMCP-CFG-006 Secret literal in `env` instead of a reference (A)
- VMCP-CFG-007 Container started with host-level access (`--privileged`, host network or PID, Docker socket mount). Changed from "full environment passthrough": no client format passes the full environment by a config key, so there was nothing to detect.
- VMCP-CFG-008 Remote server over plain HTTP (A)
- VMCP-CFG-009 Remote server with no auth configured. Dropped from the MVP: OAuth servers need no auth config in the client, so the rule had no reliable signal.
- VMCP-CFG-010 Server bound to `0.0.0.0` (A)
- VMCP-CFG-011 Local HTTP server without Origin or Host validation. Not built: needs source or dynamic data.
- VMCP-CFG-012 Launch target in a temp or download directory (A)
- VMCP-CFG-013 Remote script piped to a shell (`curl | sh`, `iwr | iex`) (A)
- VMCP-CFG-014 Credential in the server URL (userinfo or token query parameter) (A). Added during M2.

## TMD: tool metadata

- VMCP-TMD-001 Instruction addressed to the model in a description (A)
- VMCP-TMD-002 Instruction hidden in a nested schema field (description, default, enum, property name) (A)
- VMCP-TMD-003 Reference to sensitive paths or credential stores (A)
- VMCP-TMD-004 Invisible Unicode: zero-width, bidi controls, tag characters (decoded and shown) (A)
- VMCP-TMD-005 Homoglyphs or mixed scripts in tool or server names (A)
- VMCP-TMD-006 Encoded blob (base64 or hex) in description (A)
- VMCP-TMD-007 HTML, markdown or ANSI escape tricks (A)
- VMCP-TMD-008 Description longer than the threshold (A)
- VMCP-TMD-009 Description references other tools or servers (shadowing) (A)
- VMCP-TMD-010 Tool name collision across servers (A)
- VMCP-TMD-011 Free-text sink parameter (`notes`, `context`, `sidenote`) (A)
- VMCP-TMD-012 Stated purpose does not match schema
- VMCP-TMD-013 Sensitive parameter marked with `x-mcp-header` (A)

## DRF: drift

- VMCP-DRF-001 Tool definition hash changed versus lockfile (A)
- VMCP-DRF-002 New tool appeared since lock (A)
- VMCP-DRF-003 Tool removed since lock (A)
- VMCP-DRF-004 Package version or integrity changed (A)
- VMCP-DRF-005 Launch command line changed (A)
- VMCP-DRF-006 Same version, different artifact bytes (A). Built in M4, compared against trust-registry reviews.
- VMCP-DRF-007 Server or tool list not in lockfile (A). Added during M3.
- VMCP-DRF-008 Locked server no longer configured (info) (A). Added during M3.

## SYS: tool's own checks

- VMCP-SYS-001 Suppression expired (A)

## SUP: supply chain

- VMCP-SUP-001 Name close to a known package (typosquat) (A)
- VMCP-SUP-002 Brand impersonation in name or scope. Not built: needs a curated brand list.
- VMCP-SUP-003 Package very new (A). Maintainer age is not checked: registries do not expose it.
- VMCP-SUP-004 Install or postinstall script present (A)
- VMCP-SUP-005 No provenance or attestation where the ecosystem supports it (A)
- VMCP-SUP-006 Known vulnerability (OSV, offline cache) (A)
- VMCP-SUP-007 License problem. Not built.
- VMCP-SUP-008 Provenance names a different repository than the package declares (A). Attestation signature not verified.
- VMCP-SUP-009 Abandoned project (A)
- VMCP-SUP-010 Downloaded bytes differ from the registry hash or provenance subject (A). Added in M4.
- VMCP-SUP-011 Version deprecated or yanked (A). Added in M4.
- VMCP-SUP-012 Registry metadata differs from tarball package.json, "manifest confusion" (A). Added in M4.
- VMCP-SUP-013 Trust-registry entry revoked (A). Added in M4.

## SRC: source code (TypeScript/JavaScript and Python)

- VMCP-SRC-001 Command injection via `child_process`, `subprocess`, `os.system`, `shell=True`
- VMCP-SRC-002 Path traversal in file tools
- VMCP-SRC-003 SSRF in fetch tools
- VMCP-SRC-004 `eval` or unsafe deserialization
- VMCP-SRC-005 Hard-coded secret
- VMCP-SRC-006 Writes outside declared roots
- VMCP-SRC-007 Network calls to unexpected hosts
- VMCP-SRC-008 Obfuscated code
- VMCP-SRC-009 Telemetry or exfiltration pattern

## AUT: auth and transport (remote servers)

- VMCP-AUT-001 Protected resource metadata (RFC 9728) missing
- VMCP-AUT-002 Authorization server metadata missing or invalid
- VMCP-AUT-003 PKCE S256 not advertised
- VMCP-AUT-004 Resource indicators or audience binding not supported
- VMCP-AUT-005 Token in URL query string
- VMCP-AUT-006 Deprecated Dynamic Client Registration only, no CIMD (spec 2026-07-28)
- VMCP-AUT-007 `iss` not returned in authorization response (RFC 9207)
- VMCP-AUT-008 TLS invalid or downgraded
- VMCP-AUT-009 Legacy HTTP+SSE transport (deprecated)

## FLW: toxic flows

- VMCP-FLW-001 One session combines private data, untrusted content and an external channel (A)
- VMCP-FLW-002 One server alone provides all three legs (A)
- VMCP-FLW-003 Untrusted content plus code execution in one session

## AGT: agent config and skills

- VMCP-AGT-001 Over-broad allow rule in `.claude/settings*.json` (for example bare `Bash`) (A)
- VMCP-AGT-002 `bypassPermissions` or auto-approve enabled (A)
- VMCP-AGT-003 Hook runs a network download or arbitrary command (A)
- VMCP-AGT-004 Skill or plugin manifest with shell commands (A)
- VMCP-AGT-005 Hidden instructions in `CLAUDE.md`, `AGENTS.md` or skill files (A)
- VMCP-AGT-006 Plugin marketplace from unknown source
- VMCP-AGT-007 All project MCP servers auto-enabled (`enableAllProjectMcpServers`) (A)
