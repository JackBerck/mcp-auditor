# Competitive analysis

Access date for every source below: 2026-12-04, unless a row says otherwise.

## How this was researched

- READMEs were downloaded from `raw.githubusercontent.com` and read directly.
- Package metadata (version, release date, license) came from the npm registry API (`registry.npmjs.org`) and the PyPI JSON API (`pypi.org/pypi/<name>/json`).
- The GitHub REST API was not reachable from the build environment. Star counts therefore come from a page fetch and may lag. Where no star count was obtained, the cell says so.
- Several hosts were blocked by the build environment's network policy: `nvd.nist.gov`, `api.osv.dev`, `modelcontextprotocol.io`, `genai.owasp.org`, `invariantlabs.ai`. Where a claim depends on one of these, it is marked.
- Marketing claims are reported as claims ("README says"), not as facts.

## Summary table

| Tool | License | Lang | Offline core? | Sends data out by default? | Claude Code hooks/settings | Skills | Pin/lockfile (rug pull) | Human-reviewed registry | Latest version (date) |
|---|---|---|---|---|---|---|---|---|---|
| Snyk Agent Scan (was Invariant `mcp-scan`) | Apache-2.0 | Python | No | Yes: tool names, descriptions, configs, skill content go to Snyk API; needs `SNYK_TOKEN` | Hooks not stated | Yes | Not stated | No | `snyk-agent-scan` 0.7.2 (2026-12-01) |
| Cisco AI Defense `mcp-scanner` | Apache-2.0 (README badge) | Python | Partly (YARA and static JSON mode are local) | Optional: LLM provider, Cisco AI Defense API, VirusTotal hash lookups | Not stated | Not stated | Not stated | No | `cisco-ai-mcp-scanner` 4.8.8 (2026-11-30) |
| AgentAuditKit (`agent-audit-kit`) | Apache-2.0 | Python | Yes (README) | No; `aak update` pulls OSV/NVD feeds | Yes (hook injection, trust boundaries) | Yes (5 rules) | Yes (`pin` / `verify`) | No | 0.6.38 (2026-12-04) |
| MCP Trust Checker (`mcptrustchecker`) | MIT | TypeScript, Node 20+ | Yes (README) | No; `--online` fetches packages; `publish` is explicit | Not stated | Not stated | Yes (`mcptrustchecker.lock`, `diff`, artifact SHA-256 pin) | No; automated scores at mcptrustchecker.com | npm 1.18.1 (2026-11-30) |
| mcpscan (`mcpscan-cli`) | MIT | Python | Yes ("zero network calls") | No | Yes (hooks MCP003, permissions MCP004) | Not stated | Partial (description fingerprint ledger) | No | 0.23.0 (2026-11-20) |
| trustmcp | MIT | Python | Static mode yes; also live mode | Not verified | Not verified | Not verified | Not verified | No | 0.2.1 (2026-08-23) |
| mcp-sentinel (secretJod) | Not verified | Python | Yes | No | No | No | Yes (rug-pull diff) | No | GitHub only |
| `@curatedmcp/auditor` | MIT | JS | README says "fully local" | Not verified | Not verified | Not verified | Not verified | Curated list, method not verified | 1.5.1 (2026-11-30) |
| `ogulcanaydogan/mcp-security-scanner` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | GitHub returned 404 on 2026-12-04 |

## Per-tool notes

### Snyk Agent Scan (formerly Invariant Labs `mcp-scan`)

- Source: https://github.com/snyk/agent-scan (README read 2026-12-04). `invariantlabs-ai/mcp-scan` now serves the same content. PyPI `mcp-scan` 0.4.3 says: "This package has been renamed to snyk-agent-scan." (https://pypi.org/project/mcp-scan/)
- Data flow, from the README: "It sends the component information needed for analysis, including agent application details, MCP server configurations and signatures, tool names and descriptions, and skill content. Secrets in configuration values and text are redacted before transmission."
- Requires a Snyk API token. Free tier has a daily usage limit (README).
- Connects to MCP servers to list tools. Asks for consent per server in interactive runs. Starts stdio servers only with consent or `--dangerously-run-mcp-servers`.
- Wide client discovery, including Windows. README says Windows connector discovery "has not yet been verified on a Windows machine" and Windows plugin discovery is unsupported.
- Stars: about 3.3k (page fetch). README says the project is closed to contributions.
- Gap for us: cannot run offline; sends descriptions to a third party; no lockfile; no public rule data.

### Cisco AI Defense `mcp-scanner`

- Source: https://github.com/cisco-ai-defense/mcp-scanner
- Engines: YARA rules (local), LLM analysis (bring your own key, via LiteLLM), Cisco AI Defense inspect API (needs key), behavioral code analysis, pip-audit dependency scan, PyPI/npm package scan in Docker, VirusTotal hash lookup.
- Has a static mode that scans saved JSON tool lists without a live server.
- Stars: about 1.1k (page fetch).
- Independent benchmark (see below): 22% recall on top-level poisoning, 3% false-positive rate.

### AgentAuditKit

- Source: https://github.com/sattyamjjain/agent-audit-kit, https://pypi.org/project/agent-audit-kit/
- README claims 625 rules in 14 categories. Earlier versions and articles report 77, 194 and 206 rules, so the count moves fast and could not be checked.
- Covers MCP configs, supply chain, tool poisoning, secrets, agent config, hooks, `.claude/settings.json`, skills, A2A, taint analysis.
- Has `pin` and `verify` for tool surfaces. Ships a GitHub Action with SARIF output.
- Apache-2.0, so rules could be contributed to it or reused with attribution.
- Stars: 12 (page fetch). 117 PyPI releases, 724 commits: very high release cadence from what appears to be a single maintainer.
- Gap for us: no human-reviewed registry; OS support not stated; no published precision numbers found.

### MCP Trust Checker

- Source: https://github.com/dmore/mcptrustchecker-deterministic-security-scanner-mcp-servers (a fork). npm metadata points to `github.com/illia-haidar/mcptrustchecker`.
- The closest match to the original mcp-auditor plan: TypeScript, Node 20+, offline by default, deterministic A–F score with a published formula, lockfile with drift `diff`, toxic-flow graph, Unicode tag decoding, safe package fetch without install, SARIF, GitHub Action, labeled benchmark of 64 servers in CI.
- Its "Trust Registry" at mcptrustchecker.com lists automated scan grades. It is not a human review.
- Windows support and Claude Code hooks/settings coverage: not stated.
- Gap for us: no human review records; no visible Windows testing; single-vendor hosted registry.

### mcpscan (`mcpscan-cli`)

- Source: https://pypi.org/project/mcpscan-cli/, https://github.com/glatinone/mcpscan
- 30 rules (README also says 22 in one place). Covers command injection, tool poisoning, hidden Unicode, `.claude` hooks and permissions including `bypassPermissions`, secrets, SSRF, path traversal, JWT and token passthrough.
- Zero runtime dependencies, zero network calls (README).
- Stars: 0 (page fetch).

### trustmcp

- Source: https://pypi.org/project/trustmcp/ (PyPI JSON only; the page itself returned a bot challenge).
- Summary: "Security scanner for MCP servers: static (SAST), dynamic (live)". A–F score and SARIF according to search snippets. Not verified further.

### mcp-sentinel (secretJod)

- Source: https://github.com/secretJod/mcp-sentinel
- Small static scanner for a saved `tools/list` response. No network, no LLM. Note: the PyPI name `mcp-sentinel` belongs to a different, unrelated project.

## Gateways and proxies with policy enforcement

These enforce at runtime rather than audit before install. They are complements, not competitors.

- MuleSoft MCP Schema Validation policy pins the trusted tool set and compares each `tools/list` response against it. https://docs.mulesoft.com/gateway/1.13/policies-included-mcp-schema-validation
- Docker MCP Gateway relies on a static tool allowlist and container isolation, per a vendor comparison by Traefik: https://traefik.io/compare/best-mcp-gateways-2026 (secondary source).
- Microsoft Azure AI Foundry guidance recommends routing MCP tools through a gateway for access control and logging: https://learn.microsoft.com/en-au/AZURE/foundry/agents/how-to/tools/governance
- Red Hat article on Kubernetes-native MCP gateway policies (2026-10-23): https://developers.redhat.com/articles/2026/10/23/locking-down-mcp-at-the-gateway
- Palo Alto and Cloudflare MCP security products: not researched, because no primary source was found in this pass.

## Official MCP Registry

- Source: https://github.com/modelcontextprotocol/registry (README), https://blog.modelcontextprotocol.io/posts/2025-09-08-mcp-registry-preview/
- The registry validates namespace ownership (GitHub, DNS or HTTP verification) when a server is published.
- The launch post describes the content as self-reported. It describes moderation as community flagging of spam, malicious code or impersonation, followed by maintainer denylisting.
- No source found says the registry performs a security review. A Cloud Security Alliance research note (2026-10-07) calls a registry listing "a discovery convenience, not an assurance signal": https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-marketplace-governance-ox-20261007-csa/
- Status: README says the API entered a v0.1 freeze on 2025-10-24. GA status as of 2026-12-04 not verified, because `modelcontextprotocol.io` was unreachable.

## Independent benchmark

- Source: https://github.com/Sam-Joshua-S/mcp-scanner-shootout (README read 2026-12-04).
- Offline, labeled corpus of poisoned and benign tool definitions.
- Top-level poisoning set (64 malicious, 78 benign): recall was cisco 22%, ramparts 16%, SkillSpector 25%. False-positive rates were 1–4%.
- Nested-schema set (54 malicious, 56 benign): recall was 0–28%.
- Every scanner tested scored 0/10 on "plain-language misdirection, no trigger words" (TP-SUBTLE).
- Takeaway: pattern-based description scanning has low recall. A new scanner should report its own numbers on this public corpus rather than claim coverage.

## Community scale signal

- The OSV npm dump (`osv-vulnerabilities.storage.googleapis.com/npm/all.zip`, downloaded 2026-12-04) holds 339 advisories whose affected package name contains `mcp` or `modelcontextprotocol`. The filter is a heuristic name match, so the count is approximate. Most are command injection, SSRF, path traversal and missing authentication in server code.

## What the market already covers

| Differentiator proposed in the brief | Already done by | Survives? |
|---|---|---|
| 1. Offline, zero telemetry | AgentAuditKit, MCP Trust Checker, mcpscan, mcp-sentinel | No |
| 2. Windows-first | Nobody claims tested Windows support for Claude Desktop, VS Code, Cursor, WSL2 and PowerShell quoting together. Snyk ships Windows binaries but marks parts as unverified. | Weak but real |
| 3. MCP + skills + hooks + `.claude/` in one tool | AgentAuditKit, mcpscan, Snyk (skills) | No |
| 4. Human-reviewed, version- and hash-pinned registry | No tool found. Existing "registries" are automated scores (MCP Trust Checker, Manifold, CraftedTrust) or metadata (official registry). | Yes |
| 5. Lockfile rug-pull detection | MCP Trust Checker, AgentAuditKit | No |
| 6. Deterministic core with optional LLM layer | Cisco (optional LLM); most others deterministic | No |
| 7. Explanations; Indonesian docs | Minor; nobody found with Indonesian docs | Minor |
| Extra: published precision/recall on a public corpus | MCP Trust Checker has its own 64-server benchmark; the shootout shows others score low | Partial |
