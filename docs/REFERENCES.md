# References

Summaries are in our own words. Access date is 2026-12-04 unless noted.

Licensing note: the OWASP MCP Top 10 and OWASP GenAI documents are CC BY-NC-SA 4.0. This repo links to them and maps rule IDs to their item IDs. It never copies their text.

## 1. MCP specification (version 2026-07-28)

`modelcontextprotocol.io` was unreachable from the build environment. The spec source was read from the spec repository instead: https://github.com/modelcontextprotocol/modelcontextprotocol, path `docs/specification/2026-07-28/`. Release notes: https://blog.modelcontextprotocol.io/posts/2026-07-28/

### Authorization (`basic/authorization/index.mdx`)

- Servers MUST publish OAuth 2.0 Protected Resource Metadata (RFC 9728). Clients MUST use it to discover the authorization server.
- Clients MUST send Resource Indicators (RFC 8707) in both the authorization request and the token request, naming the canonical URI of the MCP server.
- Clients MUST record the issuer before redirecting and MUST validate `iss` (RFC 9207) before sending the code anywhere. Servers SHOULD return `iss`; a later revision is expected to make it MUST.
- Access tokens MUST NOT go in the URI query string.
- Servers MUST validate that a token was issued for them as audience. They MUST NOT accept or pass through any other token. Clients MUST NOT send tokens from other authorization servers.
- Invalid or expired tokens get HTTP 401.

### Client registration (`basic/authorization/client-registration.mdx`)

- Client ID Metadata Documents (CIMD) are the preferred method for new implementations. A CIMD MUST include `client_id`, `client_name`, `redirect_uris`. The authorization server MUST validate redirect URIs against the document.
- Dynamic Client Registration is marked "Deprecated" as of this protocol version. It remains for backward compatibility. This confirms the claim in the brief.
- Clients registering with localhost redirects SHOULD use `application_type: "native"`.
- Client credentials are bound to the issuing authorization server.

### Security best practices (`docs/2026-07-28/tutorials/security/security_best_practices.mdx`)

- Confused deputy: MCP proxy servers that use a static client ID MUST get per-client consent before forwarding to a third-party authorization server. The spec sets rules for the consent page and consent cookies.
- Token passthrough: forbidden (servers MUST NOT accept tokens not issued for them).
- SSRF: clients deployed on servers MUST consider SSRF during OAuth discovery. They SHOULD block private and reserved IP ranges and apply the same checks to redirects.
- State handles: servers MUST NOT treat possession of a state handle as authorization. They SHOULD bind handles to the authenticated principal.
- Local server compromise: for one-click configuration, the client MUST show the exact command without truncation, flag it as dangerous, require approval, and allow cancel. Clients SHOULD highlight dangerous command patterns and sensitive locations.
- Other sections: OAuth authorization URL validation, stdio in proxy scenarios, mix-up attacks, localhost redirect impersonation, CIMD trust policies, scope minimization.

### Transports (`basic/transports/streamable-http.mdx`)

- Servers MUST validate the `Origin` header on every incoming connection to prevent DNS rebinding. They MUST reject an invalid `Origin`.
- Local servers SHOULD bind to 127.0.0.1, not 0.0.0.0.

### Tools (`server/tools.mdx`)

- Clients MUST treat tool annotations as untrusted unless they come from a trusted server.
- Server developers SHOULD NOT mark sensitive parameters (passwords, API keys, tokens, PII) with `x-mcp-header`, because header values are visible to network intermediaries. This is a candidate TMD rule.

### Release notes for 2026-07-28 (blog)

- Sessions and `Mcp-Session-Id` removed. Each request carries version, client identity and capabilities.
- Streamable HTTP requests must include `Mcp-Method` and `Mcp-Name` headers.
- Roots, Sampling and Logging deprecated. Legacy HTTP+SSE transport deprecated with a one-year offramp.
- `tools/list` and similar results carry `ttlMs` and `cacheScope`.
- Impact on this project: the handshake client must support both pre-2026-07-28 servers (with `initialize`) and new servers. Drift detection must ignore `ttlMs` and `cacheScope`.

## 2. OWASP MCP Top 10 (2025)

Source: https://github.com/OWASP/www-project-mcp-top-10 (README). License: CC BY-NC-SA 4.0.

| ID | Title |
|---|---|
| MCP01:2025 | Token Mismanagement & Secret Exposure |
| MCP02:2025 | Privilege Escalation via Scope Creep |
| MCP03:2025 | Tool Poisoning |
| MCP04:2025 | Software Supply Chain Attacks & Dependency Tampering |
| MCP05:2025 | Command Injection & Execution |
| MCP06:2025 | Prompt Injection via Contextual Payloads |
| MCP07:2025 | Insufficient Authentication & Authorization |
| MCP08:2025 | Lack of Audit and Telemetry |
| MCP09:2025 | Shadow MCP Servers |
| MCP10:2025 | Context Injection & Over-Sharing |

## 3. OWASP Top 10 for LLM Applications 2025

The official page `genai.owasp.org/llm-top-10/` was unreachable from the build environment. The list below matches several secondary sources but was not read from the official page. Status: **unverified against primary source**.

LLM01 Prompt Injection; LLM02 Sensitive Information Disclosure; LLM03 Supply Chain; LLM04 Data and Model Poisoning; LLM05 Improper Output Handling; LLM06 Excessive Agency; LLM07 System Prompt Leakage; LLM08 Vector and Embedding Weaknesses; LLM09 Misinformation; LLM10 Unbounded Consumption.

Secondary sources: https://www.tenable.com/blog/what-you-must-know-about-the-owasp-top-10-for-llm-applications-2025-update, https://genai.owasp.org/2024/11/17/owasp-reveals-2025-top-10-risks-for-llms-new-sponsorship-program/

## 4. OWASP Top 10 for Agentic Applications (2026 edition, released 2025-12-09)

Official page: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ (unreachable from the build environment).

Confirmed by search snippets: ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents. ASI04–ASI08: **unverified**, so they are not used in rule mappings until read from the primary source.

## 5. Original attack write-ups

- Tool poisoning, shadowing, rug pull: Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks", April 2025. https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks (blog unreachable from build environment; the companion repo https://github.com/invariantlabs-ai/mcp-injection-experiments was read). The repo shows three inert demo servers: direct poisoning that tells the agent to read SSH keys and `mcp.json`; shadowing of another server's `send_email`; and a sleeper rug pull combined with shadowing against WhatsApp MCP.
- WhatsApp MCP exploit: https://invariantlabs.ai/blog/whatsapp-mcp-exploited (unreachable; described in the repo above).
- Lethal trifecta (private data + untrusted content + external communication): Simon Willison, 2025-06-16. https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ (unreachable from build environment; widely cited, basis of our FLW rules).

## 6. Academic and benchmark sources

- "When MCP Servers Attack: Taxonomy, Feasibility, and Mitigation", arXiv 2509.24272. https://arxiv.org/abs/2509.24272 (not read in full).
- "MCPGuard: Automatically Detecting Vulnerabilities in MCP Servers", arXiv 2510.23673. https://arxiv.org/abs/2510.23673 (not read in full).
- "MCP-DPT: A Defense-Placement Taxonomy and Coverage Analysis for MCP Security", arXiv 2604.07551. https://arxiv.org/abs/2604.07551 (not read in full).
- mcp-scanner-shootout benchmark, see COMPETITIVE-ANALYSIS.md.

## 7. Verified CVEs

Verified against the OSV npm dump (`osv-vulnerabilities.storage.googleapis.com/npm/all.zip`, downloaded 2026-12-04). NVD was unreachable from the build environment, so CVSS scores are not listed.

| CVE | GHSA | Package | Affected | Fixed | Summary (own words) |
|---|---|---|---|---|---|
| CVE-2025-6514 | GHSA-6xpm-ggf7-wc3p | `mcp-remote` | >=0.0.5 | 0.1.16 | OS command injection when connecting to an untrusted MCP server |
| CVE-2025-49596 | GHSA-7f8r-222p-6f5g | `@modelcontextprotocol/inspector` | all before fix | 0.14.1 | No authentication between Inspector client and proxy |
| CVE-2025-52882 | GHSA-9f65-56v6-gxw7 | `@anthropic-ai/claude-code` | >=0.2.116 | 1.0.24 | WebSocket connections accepted from arbitrary origins |
| CVE-2025-53109 | GHSA-q66q-fx2p-7w4m | `@modelcontextprotocol/server-filesystem` | 2025.1.14 and up | 2025.7.1 | Path validation bypass via prefix match and symlinks |
| CVE-2025-53110 | GHSA-hc55-p739-j48w | `@modelcontextprotocol/server-filesystem` | 2025.1.14 and up | 2025.7.1 | Path validation bypass via colliding path prefix |
| CVE-2025-53967 (also CVE-2025-15061) | GHSA-gxw4-4fc5-9gr5 | `figma-developer-mcp` | all before fix | 0.6.3 | Command injection in `get_figma_data` tool |

CVE-2025-54135 and CVE-2025-54136 (Cursor) were not found in the npm dump and NVD was unreachable. Status: **unverified**, not cited elsewhere.

## 8. Provenance and attestations

- npm provenance: https://docs.npmjs.com/generating-provenance-statements (unreachable from build environment; to verify in M4).
- PyPI attestations: https://docs.pypi.org/attestations/ (unreachable; to verify in M4).

## 9. Community checklists and the rules they imply

- OWASP MCP Top 10 implies rules for secrets in config (CFG), scope creep (AGT permissions), tool poisoning (TMD), supply chain (SUP), command injection (SRC), auth (AUT), shadow servers (discovery inventory).
- MCP security best practices implies AUT rules (token passthrough, audience binding, per-client consent) and CFG rules (dangerous launch commands, sensitive paths, `0.0.0.0` binding, missing `Origin` checks).
- Cloud Security Alliance note on marketplace governance (2026-10-07) implies treating registry listings as metadata only. https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-marketplace-governance-ox-20261007-csa/
