# Contributing

## Setup

Node 20 or newer.

```sh
npm ci
npm run typecheck && npm run lint && npm test
```

## Adding or changing a rule

1. Add or edit the rule metadata in `rules/<area>.yml`. ID format: `VMCP-<AREA>-<NNN>`. Never reuse a retired ID.
2. Put detection logic in the matching analyzer in `src/analyzers/`.
3. Add at least one positive and one negative fixture under `fixtures/rules/<ID>/`. `scripts/make-fixtures.py` generates the standard set. Fixtures must be synthetic and inert:
   - no real secrets;
   - no working exploits;
   - no real third-party server names presented as malicious.
4. Run `npm run docs:rules` to regenerate `docs/RULES.md`.
5. New rules start as `status: experimental`. Promote a rule to `stable` only with a false-positive check on benign data. Say in the PR what you ran.

## Registry entries

Run `vouchmcp registry submit <ref>` and complete every TODO. Follow docs/REGISTRY-GOVERNANCE.md, and copy `.github/registry_entry_template.md` into the PR description. CI re-downloads the artifact and checks the hash.

## Pull requests

- Conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- Keep runtime dependencies at one (`yaml`). Adding one needs an ADR in `docs/DECISIONS.md` and a permissive license.
- Use `path.join`, `os.tmpdir()` and other cross-platform APIs. No shell-specific code paths without a Windows test.
- Every external claim in docs needs a link and the date you read it.

## Code of conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
