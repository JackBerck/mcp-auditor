# CLI

```
vouchmcp scan [path]            Scan a config file, tools-list JSON, or project folder (default: .)
vouchmcp check <package-ref>    Download a package without installing it, verify it, check it
vouchmcp osv sync <npm|pypi>    Download the public OSV dump for offline vulnerability checks
vouchmcp osv status             Show offline OSV data
vouchmcp registry list|show <id>|validate [dir] [--online]|submit <ref>
vouchmcp init-ci [dir]          Write .github/workflows/vouchmcp.yml (--force, --ref <tag|sha>)
vouchmcp discover               List MCP client configs found on this machine
vouchmcp discover --scan        Discover, then scan everything found
vouchmcp lock [path]            Write vouchmcp.lock for configs and tool lists under path
vouchmcp verify [path]          Compare current state with vouchmcp.lock (exit 4 on drift)
vouchmcp report <report.json>   Convert a saved JSON report to another --format
vouchmcp explain <RULE_ID>      Show a rule's rationale, fix and references
vouchmcp rules                  List all rules
```

Planned and not implemented yet: `github:` package refs, `--config`, `--sandbox`. Each one exits 2 with a clear message instead of doing something partial.

## Network use

Only these commands use the network, and only with HTTPS GET requests to public registries and datasets:

| Command | Hosts |
|---|---|
| `check`, `registry submit` | `registry.npmjs.org` or `pypi.org` and `files.pythonhosted.org` |
| `osv sync` | `osv-vulnerabilities.storage.googleapis.com` |
| `registry validate --online` | the registries above, plus the evidence links in the entries |

Nothing about your machine or configs is sent: requests name only the package you asked about. Vulnerability lookups run against the local OSV copy, so package names are not sent to OSV. `--offline` makes these commands exit 2 before any request. Proxies: recent Node versions (tested with 22.23) honour `HTTPS_PROXY` when `NODE_USE_ENV_PROXY=1` is set.

## `check <package-ref>`

```
vouchmcp check npm:@scope/name@1.2.3
vouchmcp check pypi:name==1.2.3
```

Steps:

1. Read the registry metadata.
2. Download the tarball or wheel. Prefer a pure-Python wheel; fall back to the sdist.
3. Compare its hash with the registry's.
4. Unpack it in memory. Archive limits apply, unsafe paths are skipped, and nothing is written to disk or executed.
5. Read the npm provenance or the PEP 740 attestation.
6. Look up the local OSV data.
7. Compare with the trust registry.

Exact versions are required; a dist-tag such as `latest` or no version resolves to the newest release. Ranges are refused.

`check` does not run the server, so it cannot see the server's tool descriptions, and it does not analyze source code. The report says so under "Not checked".

## Offline vulnerability data

`vouchmcp osv sync npm` downloads about 220 MB; `osv sync pypi` downloads about 40 MB. Each builds a sharded index in the cache folder:

- `VOUCHMCP_CACHE_DIR` if set;
- otherwise `%LOCALAPPDATA%\vouchmcp\cache` on Windows, `~/Library/Caches/vouchmcp` on macOS, or `$XDG_CACHE_HOME/vouchmcp` (default `~/.cache/vouchmcp`) elsewhere.

`check` warns when the data is more than 7 days old. Without it, `check` reports vulnerabilities as not checked.

## What `scan` reads

- A single file:
  - any MCP client config (`mcpServers`, `servers`, `mcp.servers`, `projects.*.mcpServers`);
  - a Claude Code settings file;
  - a tools list (`{tools: [...]}`, a JSON-RPC `{result: {tools}}`, or a bare array);
  - a Markdown instruction file.
- A folder:
  - `.mcp.json`, `mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`;
  - `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`;
  - `.claude/settings.json`, `.claude/settings.local.json`;
  - `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md`, `.claude-plugin/*.json`;
  - Markdown files under `.claude/skills`, `.claude/commands`, `.claude/agents` and `skills/`;
  - top-level `*tools.json` and `*tools-list.json`.

`scan` never starts a server, installs a package or sends a network request.

## Getting a tools list without running anything new

If a server already runs in your client, save its `tools/list` response as `<server>.tools.json` next to your config. `scan` and `lock` will pick it up. A sandboxed handshake (`--sandbox`) is planned. It will refuse to run when no sandbox is available.

## Options

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif\|markdown\|html` | Output format. SARIF 2.1.0 works with GitHub code scanning. HTML is one self-contained file with no scripts. |
| `-o, --output <file>` | Write the report to a file |
| `--severity-threshold <level>` | Exit 1 at or above this severity (default `high`) |
| `--rules <dir>` | Extra rule YAML directory (repeatable) |
| `--ignore-file <file>` | Suppressions file (default `.vouchmcp-ignore.yml` in the scanned folder) |
| `--baseline <report.json>` | Hide findings whose IDs appear in an earlier JSON report |
| `--lockfile <file>` | Lockfile path for `lock` and `verify` |
| `--experimental` | Show experimental rules (never counted) |
| `--offline`, `--no-network` | Refuse any network use (exit 2 for commands that need it) |
| `--cache-dir <dir>` | Offline data folder for OSV |
| `--online` | `registry validate`: also re-download artifacts and check links |
| `--no-color` | Plain text. `NO_COLOR` is also honoured. |
| `--json-errors` | Errors as `{"error","kind"}` JSON on stderr |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK: no counted finding at or above the threshold |
| 1 | Findings at or above the threshold |
| 2 | Usage error: bad flag, unknown rule, invalid suppression file, missing lockfile |
| 3 | Scan failure: nothing could be read |
| 4 | Drift: `verify` found differences from the lockfile |

## Suppressions

```yaml
# .vouchmcp-ignore.yml
suppressions:
  - rule: VMCP-CFG-001
    subject: internal-docs          # optional: server or tool subject
    id: f_0123456789abcdef          # optional: one exact finding
    reason: "Served from our pinned internal mirror; reviewed in SEC-123"
    expires: 2027-03-01             # required, at most 366 days ahead
```

An expired suppression stops suppressing and raises `VMCP-SYS-001` (high), which fails CI until someone renews or removes it.

## Lockfile

`vouchmcp.lock` is deterministic JSON with no timestamps. It contains:

- per server: launch hash (command, args, URL, env and header *names*; values are excluded, so secrets never enter the lockfile) and the package spec;
- per tool list: a hash per tool, prompt and resource.

The 2026-07-28 cache fields `ttlMs` and `cacheScope`, and `_meta`, are ignored. Commit the lockfile and run `vouchmcp verify` in CI.

## GitHub Action

`action.yml` at the repository root is a composite action. It builds vouchmcp from the pinned ref, runs `scan` or `verify`, writes SARIF and adds a Markdown job summary.

| Input | Default | Meaning |
|---|---|---|
| `command` | `scan` | `scan` or `verify` |
| `path` | `.` | Folder or file to audit |
| `severity-threshold` | `high` | Fail the step at or above this severity |
| `sarif-file` | `vouchmcp.sarif` | SARIF output path |

The output `exit-code` gives the vouchmcp exit code. `vouchmcp init-ci` writes a workflow that uses the action and uploads SARIF to code scanning. Inputs reach the shell only through environment variables, never through `${{ }}` inside `run:`.
