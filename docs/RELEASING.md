# Releasing

Releases are manual. Nothing publishes on push.

## Checklist

1. Make sure `main` is green in CI on all six Windows, macOS and Linux × Node 20 and 22 jobs, plus audit, registry and self-scan.
2. Update `CHANGELOG.md`. Move items from Unreleased under the new version.
3. Bump the version in both places: `npm version <x.y.z> --no-git-tag-version`, then edit `src/version.ts`. `test/version.test.ts` fails if they differ.
4. If any rule changed, bump `rules/VERSION` and run `npm run docs:rules`.
5. Check the package contents: `npm pack --dry-run`. It must contain only `dist/`, `rules/`, `registry/entries/`, `registry/schema/`, README, LICENSE, NOTICE and `package.json`.
6. Commit as `chore(release): vX.Y.Z`, tag `vX.Y.Z`, and push the tag. The GitHub Action is referenced by tag (`JackBerck/mcp-auditor@vX.Y.Z`), so the tag is what users pin.
7. Run the **release** workflow (Actions, then release, then Run workflow):
   - `publish` unticked: builds, tests, packs and writes a CycloneDX SBOM as an artifact. Use this to check.
   - `publish` ticked: also runs `npm publish --provenance`. Versions with a `-` (for example `0.1.0-rc.1`) go to the `next` dist-tag; others go to `latest`.
8. Create a GitHub release from the tag. Attach the `.tgz` and the SBOM from the workflow run.

## npm setup (once)

- The package name is `@jackberck/vouchmcp` (scoped, published with `--access public`). npm rejects the unscoped `vouchmcp` as too similar to `vouch-mcp`, and `mcp-auditor` is taken. The command is `vouchmcp`.
- Option A, token: create a granular access token on npmjs.com with **Read and write (publish and stage)**, **All packages** (until the package exists) and **Bypass two-factor authentication** ticked. Without bypass 2FA, publishing fails with `E403 ... Two-factor authentication or granular access token with bypass 2fa enabled is required`. Save it as the repository secret `NPM_TOKEN`.
- Option B, trusted publishing (preferred once the package exists): on npmjs.com, open the package, then Settings, then Trusted publisher, then GitHub Actions. Owner `JackBerck`, repository `mcp-auditor`, workflow `release.yml`. Then delete the `NPM_TOKEN` secret. The workflow upgrades npm to 11.x, which trusted publishing needs.
- Provenance needs `id-token: write`, which the workflow already has.

## SBOM and licenses

- `npm sbom --omit dev --sbom-format cyclonedx` lists the runtime tree: `yaml` only.
- `node scripts/check-licenses.mjs` fails on any runtime license outside the allow list.
