import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { editDistance, nearKnown } from "../src/analyzers/sup.js";
import {
  comparePep440,
  compareSemver,
  defaultCacheDir,
  isAffected,
  lookupOsv,
  writeOsvIndex,
} from "../src/sources/osv.js";
import { normalizePypiName, normalizeRepo, parseRef, RefError } from "../src/sources/packages.js";
import { TODAY } from "./helpers.js";

describe("parseRef", () => {
  it.each([
    ["npm:@scope/name@1.2.3", { ecosystem: "npm", name: "@scope/name", version: "1.2.3" }],
    ["npm:name@1.0.0-rc.1", { ecosystem: "npm", name: "name", version: "1.0.0-rc.1" }],
    ["npm:name", { ecosystem: "npm", name: "name", version: undefined }],
    ["npm:name@next", { ecosystem: "npm", name: "name", version: "next" }],
    [
      "pypi:mcp-server-git==2025.1.14",
      { ecosystem: "pypi", name: "mcp-server-git", version: "2025.1.14" },
    ],
    ["pypi:Some_Pkg@1.0", { ecosystem: "pypi", name: "Some_Pkg", version: "1.0" }],
  ])("%s", (ref, want) => expect(parseRef(ref)).toEqual(want));
  it.each([
    "npm:name@^1.0.0",
    "npm:name@>=1",
    "pypi:x>=1.0",
    "npm:../x@1.0.0",
    "cargo:x@1",
    "npm:Name@1.0.0",
    "pypi:a==1==2",
  ])("refuses %s", (ref) => expect(() => parseRef(ref)).toThrow(RefError));
});

describe("normalizers", () => {
  it.each([
    ["git+https://github.com/Owner/Repo.git", "https://github.com/owner/repo"],
    ["git@github.com:owner/repo.git", "https://github.com/owner/repo"],
    ["github:owner/repo", "https://github.com/owner/repo"],
    ["owner/repo", "https://github.com/owner/repo"],
    ["https://github.com/owner/repo/tree/main/src/x", "https://github.com/owner/repo"],
    ["ssh://git@gitlab.com/g/p.git", "https://gitlab.com/g/p"],
  ])("repo %s", (raw, want) => expect(normalizeRepo(raw)).toBe(want));
  it("repo object and junk", () => {
    expect(normalizeRepo({ type: "git", url: "https://github.com/a/b" })).toBe(
      "https://github.com/a/b",
    );
    expect(normalizeRepo("not a url")).toBeUndefined();
    expect(normalizeRepo(42)).toBeUndefined();
  });
  it("PEP 503", () => expect(normalizePypiName("Foo__Bar.baz")).toBe("foo-bar-baz"));
});

describe("version ordering", () => {
  it.each([
    ["1.0.0", "1.0.1", -1],
    ["2.4.1", "2025.7.1", -1],
    ["1.0.0-alpha", "1.0.0", -1],
    ["1.0.0-alpha.1", "1.0.0-alpha.beta", -1],
    ["1.0.0-beta.11", "1.0.0-beta.2", 1],
    ["1.0.0+build", "1.0.0", 0],
  ])("semver %s vs %s", (a, b, want) => expect(compareSemver(a, b)).toBe(want));
  it("semver rejects non-semver", () => expect(compareSemver("1.0", "1.0.0")).toBeUndefined());
  it.each([
    ["1.0", "1.0.0", 0],
    ["1.0a1", "1.0", -1],
    ["1.0.dev1", "1.0a1", -1],
    ["1.0", "1.0.post1", -1],
    ["1.0rc1", "1.0b2", 1],
    ["2025.1.14", "2025.9.25", -1],
    ["1!0.1", "2.0", 1],
  ])("pep440 %s vs %s", (a, b, want) => expect(comparePep440(a, b)).toBe(want));
  it("pep440 rejects junk", () => expect(comparePep440("not-a-version", "1.0")).toBeUndefined());
});

describe("OSV matching", () => {
  const rec = (events: object[], type = "SEMVER") => ({
    id: "OSV-TEST-1",
    aliases: [],
    summary: "",
    malicious: false,
    ranges: [{ type, events }],
  });
  it("introduced/fixed", () => {
    const r = rec([{ introduced: "1.0.0" }, { fixed: "1.2.0" }]);
    expect(isAffected("npm", r, "0.9.0")).toBe(false);
    expect(isAffected("npm", r, "1.0.0")).toBe(true);
    expect(isAffected("npm", r, "1.1.9")).toBe(true);
    expect(isAffected("npm", r, "1.2.0")).toBe(false);
  });
  it("last_affected and multiple windows", () => {
    expect(isAffected("npm", rec([{ introduced: "0" }, { last_affected: "0.6.2" }]), "0.6.2")).toBe(
      true,
    );
    expect(isAffected("npm", rec([{ introduced: "0" }, { last_affected: "0.6.2" }]), "0.6.3")).toBe(
      false,
    );
    const two = rec([
      { introduced: "1.0.0" },
      { fixed: "1.5.0" },
      { introduced: "2.0.0" },
      { fixed: "2.1.0" },
    ]);
    expect(isAffected("npm", two, "1.7.0")).toBe(false);
    expect(isAffected("npm", two, "2.0.5")).toBe(true);
  });
  it("explicit versions and unknown ranges", () => {
    expect(isAffected("pypi", { ...rec([]), versions: ["1.0"] }, "1.0")).toBe(true);
    expect(
      isAffected("npm", rec([{ introduced: "0" }, { fixed: "weird" }]), "1.0.0"),
    ).toBeUndefined();
  });
  it("writes a sharded cache and looks up exact versions", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "vouchmcp-osv-"));
    try {
      const docs = [
        {
          id: "OSV-TEST-1",
          aliases: ["CVE-0000-0001"],
          summary: "s",
          affected: [
            {
              package: { ecosystem: "PyPI", name: "Demo_Pkg" },
              ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.1" }] }],
            },
          ],
        },
        {
          id: "MAL-TEST-1",
          affected: [{ package: { ecosystem: "PyPI", name: "evil" }, versions: ["0.1"] }],
        },
        {
          id: "OSV-TEST-W",
          withdrawn: "2026-01-01",
          affected: [{ package: { ecosystem: "PyPI", name: "evil" }, versions: ["0.1"] }],
        },
        {
          id: "OSV-NPM",
          affected: [{ package: { ecosystem: "npm", name: "demo-pkg" }, versions: ["1.0"] }],
        },
      ];
      const meta = await writeOsvIndex("pypi", docs, dir, "test", TODAY);
      expect(meta).toMatchObject({ records: 2, packages: 2 });
      expect((await lookupOsv(dir, "pypi", "demo-pkg", "1.0"))?.hits.map((h) => h.id)).toEqual([
        "OSV-TEST-1",
      ]);
      expect((await lookupOsv(dir, "pypi", "demo-pkg", "1.1"))?.hits).toEqual([]);
      expect((await lookupOsv(dir, "pypi", "EVIL", "0.1"))?.hits[0]?.malicious).toBe(true);
      expect(await lookupOsv(dir, "npm", "demo-pkg", "1.0")).toBeUndefined();
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });
  it("cache dir per OS", () => {
    expect(defaultCacheDir({ VOUCHMCP_CACHE_DIR: "/x" }, "linux")).toBe("/x");
    expect(defaultCacheDir({ HOME: "/h" }, "linux")).toBe(path.join("/h", ".cache", "vouchmcp"));
    expect(defaultCacheDir({ USERPROFILE: "C:\\Users\\a", LOCALAPPDATA: "C:\\L" }, "win32")).toBe(
      path.join("C:\\L", "vouchmcp", "cache"),
    );
  });
});

describe("typosquat distance", () => {
  it("edit distance with swaps", () => {
    expect(editDistance("abcd", "abdc")).toBe(1);
    expect(editDistance("kitten", "sitting")).toBe(3);
    expect(editDistance("a", "abcdefgh", 2)).toBe(3);
  });
  const known = ["@modelcontextprotocol/server-filesystem", "mcp-remote", "mcp"];
  it.each([
    ["@modelcontextprotocol/server-filesytem", "@modelcontextprotocol/server-filesystem"],
    ["@modelcontextprotoco1/server-filesystem", "@modelcontextprotocol/server-filesystem"],
    ["@evil/server-filesystem", "@modelcontextprotocol/server-filesystem"],
    ["mcp-remot", "mcp-remote"],
  ])("flags %s", (name, want) => expect(nearKnown("npm", name, known)).toBe(want));
  it.each(["mcp-remote", "mcpx", "my-own-server", "mcp-remote-plus"])("ignores %s", (name) =>
    expect(nearKnown("npm", name, known)).toBeUndefined(),
  );
});
