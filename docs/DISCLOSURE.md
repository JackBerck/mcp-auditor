# Disclosure policy for third-party findings

vouchmcp may find problems in other people's MCP servers. This policy covers what maintainers of this project do with them.

1. **Verify first.** Reproduce the finding by hand from the published artifact, without running it outside a sandbox. Pattern matches alone are not a vulnerability claim.
2. **Report privately.** Use the project's security policy or private reporting channel. If there is none, contact the package maintainer listed on the registry. Include the version, the evidence and a suggested fix.
3. **Wait.** The default window is 90 days, or until a fix ships, whichever comes first. The window can be extended if the maintainer is working on it. If a flaw is under active exploitation, the window may be shortened, and the reporter will tell the maintainer why.
4. **Then publish carefully.** Name the package and version only after the window. Describe the class of issue. Do not publish a working exploit.

Registry entries and benchmark docs never name a third-party server as vulnerable before these steps are done. Known public advisories (CVE, GHSA, OSV) may be cited with links.

Malicious packages are different from vulnerable ones. Report those to the registry (npm or PyPI security) at once, as well as to OSV via its contribution process.
