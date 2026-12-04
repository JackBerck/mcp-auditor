# vouchmcp

A local, offline auditor for MCP server configs, tool definitions and coding-agent settings. It reads your configs and saved tool lists, explains what is risky, and fails CI on drift. It never runs the servers it checks, and it sends no data anywhere.

Status: **pre-release (0.0.0)**. Not published to npm yet. Linux is tested; Windows and macOS run in CI only after the first push.

## Why

MCP servers run with your credentials, and the model reads their tool descriptions as instructions. A poisoned description, an unpinned `npx -y` launch or a secret in a config file is easy to miss by eye. vouchmcp checks for these with explainable rules and pins what you approved in a lockfile.

## 60-second start (from a clone)

```sh
npm ci && npm run build
node dist/cli/index.js discover            # which MCP client configs exist on this machine
node dist/cli/index.js scan .              # scan the current project
node dist/cli/index.js lock . && node dist/cli/index.js verify .   # pin, then check for drift
```

## Example

```
$ vouchmcp scan fixtures/rules/VMCP-TMD-001/positive/invariant-style
[CRITICAL] VMCP-TMD-001 Tool description gives instructions to the model (confidence: high)
    Description contains instructions aimed at the model (fake system or priority tag; mandatory pre-step; exfiltration request; threat of failure).
    where: demo.tools.json · tools[add].description
    fix: Descriptions should say what the tool does and what its inputs mean. ...
    more: vouchmcp explain VMCP-TMD-001
...
Verdict: BLOCK  Grade: F (score 45/100)  Findings: 1 critical, 1 high, 1 low
```

## What it checks

41 rules in six areas. Each has a positive and a negative test fixture. Full list: [docs/RULES.md](docs/RULES.md).

- **CFG**: launch config. Unpinned packages, unpinned images, secrets in args or env, plain HTTP, broad filesystem roots, privileged containers, `curl | sh`.
- **TMD**: tool metadata. Instructions to the model, hidden Unicode, look-alike names, cross-server shadowing, nested-schema payloads.
- **AGT**: agent settings and instruction files. Over-broad allow rules, bypass modes, risky hooks, hidden instructions in `CLAUDE.md` and skills.
- **FLW**: toxic flows. Private data plus untrusted content plus an outbound channel.
- **DRF**: drift against `vouchmcp.lock`.
- **SYS**: expired suppressions.

## What it does not do

- It does not prove a server is safe. `NO-FINDINGS` means only that no rule matched.
- Plain-language misdirection without trigger phrases is mostly missed. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md): 66% recall at 1% false positives on the v1 corpus it was tuned on, and 41% recall at 7% false positives on held-out data.
- No source-code analysis and no live server probing yet.

## Docs

[CLI](docs/CLI.md) · [Scoring](docs/SCORING.md) · [Discovery paths](docs/DISCOVERY.md) · [Threat model](docs/THREAT-MODEL.md) · [Benchmarks](docs/BENCHMARKS.md) · [Decisions](docs/DECISIONS.md) · [Security policy](SECURITY.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
