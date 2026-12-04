# Decisions

## ADR-0001: Build environment differs from the brief

- Context: The brief assumes Windows and `D:\Code`. This session runs in a Linux cloud container at `/home/user/mcp-auditor`. Its network policy blocks `nvd.nist.gov`, `api.osv.dev`, `modelcontextprotocol.io`, `genai.owasp.org`, `invariantlabs.ai`, and the GitHub REST API for repos outside the session.
- Decision: Build here. Use `raw.githubusercontent.com`, the npm and PyPI registry APIs, and the OSV bucket dumps as primary sources. Mark anything that could not be read from a primary source as unverified.
- Alternatives: Attach the user's Windows machine; widen the network policy.
- Consequences: "Tests pass on Windows" cannot be proven here. It needs a Windows CI runner or the user's machine. Some references stay marked unverified until re-checked.

## ADR-0002: Gap decision pending

- Context: Research shows heavy overlap with existing tools. See POSITIONING.md.
- Decision: Recommend option A (registry plus thin Windows-tested CLI). Waiting for the maintainer's answer.
- Alternatives: B, full build; C, contribute upstream.
- Consequences: No product code until the maintainer decides.
