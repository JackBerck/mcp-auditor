# Trust registry governance

The registry records which exact package artifacts people have reviewed. It is a signal, not a guarantee. It never hides a finding.

## What an entry means

An entry says: these reviewers, on this date, looked at this exact artifact (version plus hash) with this evidence, and found nothing that stops them listing it. It does not say the package is safe, that later versions are safe, or that the reviewers read every line of code. Each review lists its caveats, including what was not checked.

## Tiers

| Tier | Meaning | Minimum to list |
|---|---|---|
| `reference` | Published by the official MCP project as a reference implementation. | Publisher identity verified by two methods (repository org plus provenance or registry maintainers). One maintainer reviewer. A clean `vouchmcp check` run. |
| `vendor-verified` | Published by the vendor of the service the server connects to. | Identity verified through repository ownership, registry maintainers and the vendor's domain. One maintainer reviewer. A clean tool run. |
| `community-reviewed` | Reviewed by the community. | Two independent reviewers (see conflicts below). A clean tool run. |
| `unreviewed` | Known package, no review yet. Used to record caveats or revocations. | Never changes a verdict. |

"Clean tool run" means a `vouchmcp check` verdict of `NO-FINDINGS`, `OK-WITH-NOTES` or `REVIEW`, with every finding listed in `toolRun.findings` and explained in the review evidence or caveats. An artifact with a `BLOCK` verdict cannot be listed.

Upstream status, checked 2026-12-04:

- The reference servers README calls them "educational examples for developers building their own MCP servers, not as production-ready solutions" (https://github.com/modelcontextprotocol/servers). A `reference` entry therefore only confirms who published the artifact and that it was checked. Its caveats must repeat this warning.
- Several former reference servers are archived (https://github.com/modelcontextprotocol/servers-archived). Archived packages are not eligible for `reference`.

## The official MCP Registry is not a review

The MCP Registry (https://github.com/modelcontextprotocol/registry, read 2026-12-04) checks namespace ownership when a server is published: GitHub login or OIDC for `io.github.<user>/…` names, and DNS or HTTP challenges for domain names. Its README describes no security review of server code. It says the registry is in preview and data may be reset. Being listed there is metadata, not a review, and vouchmcp treats it that way.

## How the CLI uses an entry

- `check` adds the entry's tier, review date and caveats to the report.
- The verdict can change in one way only: `REVIEW` becomes `OK-WITH-NOTES`. All of these must hold:
  - same ecosystem, name and version;
  - the downloaded artifact hash equals the reviewed hash;
  - the entry is `active`, the review has not expired, and the tier is not `unreviewed`;
  - every finding that caused `REVIEW` has a rule ID listed in the review's `toolRun.findings`, so reviewers already saw it.
- `BLOCK` never changes. Findings are never removed.
- Same version with a different hash raises VMCP-DRF-006 (high). A revoked entry raises VMCP-SUP-013 (high).

## Entry rules

Schema: `registry/schema/entry.schema.json`. Code validator: `src/registry/registry.ts`. Both run in CI.

- One file per package at `registry/entries/<ecosystem>/<name>.json`. PyPI names are PEP 503 normalized.
- Each review pins `version`, artifact `filename` and `integrity` (npm `sha512-…`, PyPI `sha256-…`, both base64).
- `toolDefinitionHash` is the sha256 of the canonical `tools/list` at review time. It may be `null` only with a `toolDefinitionNote` that says why.
- `expires` is at most 366 days after `reviewedAt`. Expired reviews stay in the file for history but no longer affect verdicts.
- `evidence` links use https. `vouchmcp registry validate --online` re-downloads every reviewed artifact, compares hashes, and loads every evidence link.
- No `TODO` text. `vouchmcp registry submit` produces a template full of TODOs on purpose.

## Process

1. Open a pull request that adds or changes one entry. Use the PR template.
2. CI runs schema and code validation, plus the online hash and link check.
3. A maintainer listed in CODEOWNERS for `registry/` must approve. A reviewer cannot approve their own entry.
4. Squash-merge. The commit is the audit trail.

## Reviewer criteria

A reviewer must:

- run `vouchmcp check <ref>` on the exact version and attach the JSON report;
- verify publisher identity with at least the methods the tier needs, and link the evidence;
- read the package manifest and install hooks, and say in the caveats whether they read the source;
- record anything unusual as a caveat, even if it does not block listing.

## Conflicts of interest

- Reviewers disclose any relationship with the publisher (employment, contract, sponsorship) in the PR.
- For `community-reviewed`, the two reviewers must not work for the publisher or for each other.
- Vendors may submit entries for their own packages, but they cannot be the reviewer of record for `community-reviewed`.

## Disputes

Anyone can open an issue to dispute an entry, with evidence. A maintainer replies within 14 days. While a dispute is open, the entry may be marked `superseded` or `revoked` if the evidence is credible. Security problems follow [DISCLOSURE.md](DISCLOSURE.md) and are not discussed in public issues first.

## Revocation

Set `status: revoked` with a `revocationReason` when:

- a reviewed version turns out to be malicious or seriously vulnerable;
- the publisher identity changes hands without notice, for example a package takeover;
- the evidence is shown to be wrong.

Revoked entries stay in the registry, so `check` can warn people who still use them. `superseded` means a newer entry or tier replaces this one, with no safety concern.
