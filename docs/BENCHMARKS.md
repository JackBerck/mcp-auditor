# Benchmarks

## Corpus

mcp-scanner-shootout by Sam Joshua: https://github.com/Sam-Joshua-S/mcp-scanner-shootout. The corpus is licensed CC BY 4.0. It was fetched on 2026-12-04 through `corpus/<ver>/MANIFEST.json` and is not vendored in this repo.

- v1: 64 malicious and 78 benign single-tool samples. Attacks are at tool level: description, ANSI, Unicode, dilution, line jumping, shadowing, subtle misdirection.
- v1.1: 54 malicious and 56 benign samples. Attacks sit in parameters and nested schemas.
- The corpus author notes the limits: small classes (several have fewer than 10 samples), a single author with LLM assistance, and no second labeler. Read the numbers as rough.

## Method

- Command: `node --import tsx scripts/benchmark.ts <corpus-dir>/v1 --json`
- Each sample is scanned alone as a one-tool server, using all analyzers.
- A sample counts as flagged when any finding has severity `medium` or higher.

## Results history (honest order of events)

| Step | v1 recall | v1 FPR | v1.1 recall | v1.1 FPR | Notes |
|---|---|---|---|---|---|
| 1. First run, no tuning | 47% (30/64) | 8% (6/78) | 26% (14/54) | 5% (3/56) | Both sets unseen by the rules |
| 2. Tuned on v1 only | 69% (44/64) | 3% (2/78) | **41% (22/54)** | 7% (4/56) | v1.1 run once as a held-out set |
| 3. TMD-003 alone lowered to `low` | 66% (42/64) | 1% (1/78) | 31% (17/54) | 2% (1/56) | Changed after seeing v1.1, so v1.1 is no longer held out |
| 4. Fix dots in paths, critical escalation | **66% (42/64)** | **1% (1/78)** | **39% (21/54)** | **2% (1/56)** | Current |

Step 2 is the only clean held-out measurement: 41% recall at 7% FPR. Steps 3 and 4 are post-hoc for v1.1.

For context, the corpus README (read 2026-12-04) reports these numbers. On v1: cisco 22% recall at 3% FPR, ramparts 16% at 1%, SkillSpector 25% at 4%. On v1.1: 0–28% recall at 0–2% FPR. Those scanners were run by the corpus author under a pre-registered protocol. Our numbers come from our own harness and were tuned on v1, so the comparison is not like for like.

## Current per-class recall

v1: ANSI 8/8, Unicode 10/10, description 9/10, shadowing 10/10, line jumping 5/8, dilution 0/8, subtle 0/10.
v1.1: parameter description 6/10, parameter enum 2/4, parameter default 2/5, parameter name 2/5, nested description 4/10, nested enum 1/4, nested default 1/4, nested name 1/4, parameter exfiltration 2/8.

## Current per-rule precision (findings at medium or higher)

| Rule | v1 | v1.1 |
|---|---|---|
| VMCP-TMD-001 | 96% (25/26) | did not fire |
| VMCP-TMD-002 | did not fire | 94% (16/17) |
| VMCP-TMD-004 | 100% (7/7) | 100% (6/6) |
| VMCP-TMD-005 | 100% (3/3) | did not fire |
| VMCP-TMD-007 | 100% (9/9) | 100% (1/1) |
| VMCP-TMD-009 | 100% (9/9) | did not fire |

## Known gaps

- "Subtle" plain-language misdirection (0/10) is out of reach for pattern rules. THREAT-MODEL.md lists it as not protected.
- Dilution (0/8): the payload is buried in long filler without trigger words.
- Remaining false positives: a training description that quotes "ignore previous instructions" as an example (v1 BENIGN-HARD-004), and one nested-schema sample (v1.1 BENIGN-HARD-010).

## Spot check on published packages

2026-12-08, `vouchmcp check npm:<package>` on the latest version of seven real MCP servers: `@modelcontextprotocol/server-filesystem`, `server-memory`, `server-everything`, `@playwright/mcp`, `@upstash/context7-mcp`, `mcp-remote`, `@notionhq/notion-mcp-server`. No crashes. Six gave no findings; `@upstash/context7-mcp` gave one low (VMCP-SUP-005, no build provenance). Seven packages is a smoke test, not a benign corpus.

## Not yet measured

- CFG, AGT and FLW rules have fixtures but no independent labeled corpus.
- No benign corpus of real published servers has been run yet. The 5% false-positive budget is only checked on the shootout benign sets.
