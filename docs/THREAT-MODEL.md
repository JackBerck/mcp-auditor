# Threat model (draft, M0)

Status: draft. It covers the full brief. If scope narrows to option A in POSITIONING.md, the SRC and dynamic-mode sections shrink.

## 1. What we protect

| Asset | Where it lives |
|---|---|
| User secrets: SSH keys, cloud credentials, API tokens, browser profiles, `.env` files | User's machine |
| Data reachable by connected MCP servers: files, mail, repos, databases | User's machine and SaaS accounts |
| The agent's decisions: which tools it calls with which arguments | Agent session |
| Integrity of the user's approved tool set | Client config, our lockfile |
| Integrity of this tool's own output: findings, verdicts, registry entries | Our process, our repo |
| The machine running the audit | User's machine, CI runner |

## 2. Attackers

1. **Malicious server author.** Publishes a package with poisoned descriptions, install scripts or hidden code.
2. **Compromised maintainer or registry account.** Pushes a malicious new version of a trusted package (rug pull or supply-chain takeover).
3. **Typosquatter.** Publishes a look-alike package name.
4. **Remote content attacker.** Plants text in data a benign server returns (web pages, issues, emails). This is indirect prompt injection.
5. **Network attacker.** DNS rebinding against local HTTP servers, or interception of plain-HTTP remote servers.
6. **Attacker targeting the auditor.** Crafts inputs to crash, hang or mislead this tool: ReDoS strings, archive bombs, path traversal in archives, huge JSON, Unicode tricks, prompt injection aimed at the optional LLM triage.
7. **Registry abuser.** Submits false review entries, or uses false reports to get a competitor revoked.

## 3. Trust boundaries

```
[package registry / GitHub] --download--> [our safe extractor] --data--> [analyzers]
[client config files]       --read------> [discovery]          --data--> [analyzers]
[remote MCP server]         --metadata--> [handshake client]   --data--> [analyzers]
[local MCP server]          --only inside sandbox, opt-in-----> [handshake client]
[analyzers] --findings--> [scoring] --report--> [user / CI]
[registry entries (PRs)] --schema + review--> [registry signal]  (never suppresses findings)
[optional LLM] <--delimited data only, no tools-- [triage] (may add context or lower confidence; cannot remove findings)
```

Everything left of an arrow into our process is untrusted.

## 4. Controls in this tool

- Never execute scanned code by default. Fetch with registry tarball URLs, not `npm install` or `pip install`. Never run install scripts.
- Extract into a fresh temp directory under `os.tmpdir()`. Reject `..`, absolute paths and links that escape the root. Cap file count, total bytes and depth.
- Linear-time or bounded regex only. Cap input size and analysis time per artifact.
- Treat all scanned text as data. The LLM layer is off by default, gets no tools, and cannot remove a deterministic finding.
- Dynamic mode only with an explicit flag, inside Docker, Podman or WSL2. No host mounts, dropped capabilities, resource limits, no network by default. Only handshake and list calls; never `tools/call`. If no sandbox exists, refuse.
- Remote servers: only those the user configured or named. Only metadata calls and OAuth discovery documents.
- Redact secrets in all output: at most the first 4 and last 2 characters.
- Deterministic output: stable ordering, `rulesVersion` and `toolVersion` in every report.
- A registry entry never suppresses a finding. It can lower the verdict only on an exact version plus hash match.

## 5. What we do not protect against

- Attacks with no static trace, such as server-side behavior that changes per request, or a remote server that returns different tool lists to us than to the agent.
- Plain-language misdirection with no trigger words. The public benchmark shows every tested scanner at 0% here, and we expect the same.
- Indirect prompt injection in tool outputs at runtime. We audit before install, not during sessions. Use a gateway or client-side guard for that.
- Malicious code that our analyzers do not model, such as heavy obfuscation or native binaries.
- A compromised machine, compromised Node runtime, or compromised dependency of this tool. Mitigation: minimal pinned dependencies, lockfile, provenance on release.
- Social engineering of reviewers. The registry mitigates this through two independent reviewers, conflict-of-interest rules and revocation, but does not prevent it.

A clean result means "no findings at rules version X, for artifact hash Y, as of date Z". It never means "safe".
