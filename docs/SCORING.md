# Scoring

Code: `src/core/scoring.ts`. Change this document and the code together.

## What counts

A finding counts toward the verdict and score only if all of these hold:

- it is not suppressed (by `.vouchmcp-ignore.yml` or `--baseline`);
- its rule has status `stable`. Experimental rules are shown with `--experimental` but never counted.

## Verdict

Rules are checked in this order:

1. No unsuppressed findings: `NO-FINDINGS`.
2. Any counted finding that is `critical` with confidence `medium` or `high`: `BLOCK`.
3. Any counted finding that is `high` (any confidence), or `medium` with confidence `high`: `REVIEW`.
4. Otherwise: `OK-WITH-NOTES`.

`NO-FINDINGS` means "no findings at rules version X for this input on this date". It never means safe. Every report also lists what was not checked.

## Score (0–100)

```
penalty = sum over counted findings of weight(severity) × factor(confidence)
score   = max(0, round(100 − penalty))
```

| Severity | Weight | | Confidence | Factor |
|---|---|---|---|---|
| critical | 40 | | high | 1.0 |
| high | 15 | | medium | 0.6 |
| medium | 5 | | low | 0.3 |
| low | 1 | | | |
| info | 0 | | | |

## Grade

| Score | Grade |
|---|---|
| ≥ 90 | A |
| ≥ 75 | B |
| ≥ 60 | C |
| ≥ 40 | D |
| < 40 | F |

Caps: `BLOCK` always grades F. `REVIEW` grades C at best.

## Exit code

`scan` exits 1 when any counted finding has severity at or above `--severity-threshold` (default `high`). The verdict does not change the exit code.

## Registry signal (`check` only)

A registry entry never removes a finding. It can change `REVIEW` to `OK-WITH-NOTES` only when:

- the version and artifact hash match the review exactly;
- the entry is active and unexpired;
- the reviewers already saw every rule that caused `REVIEW`.

`BLOCK` never changes. The grade is recomputed from the same score. The exit code is unchanged, because it depends only on `--severity-threshold`. Details are in REGISTRY-GOVERNANCE.md.
