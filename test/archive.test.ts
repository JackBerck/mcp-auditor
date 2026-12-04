import zlib from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  ArchiveError,
  readTar,
  readTarGz,
  readZip,
  safeEntryPath,
  stripRoot,
  type ArchiveLimits,
} from "../src/sources/archive.js";

/** Minimal tar writer for tests: one 512-byte header per entry, no checksum. */
function tarEntry(name: string, data: string | Buffer, type = "0"): Buffer {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const h = Buffer.alloc(512);
  h.write(name.slice(0, 100), 0, "utf8");
  h.write(body.length.toString(8).padStart(11, "0"), 124, "ascii");
  h.write(type, 156, "ascii");
  h.write("ustar", 257, "ascii");
  const pad = Buffer.alloc((512 - (body.length % 512)) % 512);
  return Buffer.concat([h, body, pad]);
}
const tar = (...entries: Buffer[]) => Buffer.concat([...entries, Buffer.alloc(1024)]);

function pax(path: string): Buffer {
  const rec = (len: number) => `${len} path=${path}\n`;
  let len = rec(0).length;
  while (rec(len).length !== len) len = rec(len).length;
  return tarEntry("PaxHeader", rec(len), "x");
}

/** Minimal zip writer (stored or deflated), for tests only. */
function zip(
  files: { name: string; data: string; deflate?: boolean; symlink?: boolean }[],
): Buffer {
  const locals: Buffer[] = [];
  const cens: Buffer[] = [];
  let off = 0;
  for (const f of files) {
    const raw = Buffer.from(f.data);
    const body = f.deflate ? zlib.deflateRawSync(raw) : raw;
    const name = Buffer.from(f.name);
    const loc = Buffer.alloc(30);
    loc.writeUInt32LE(0x04034b50, 0);
    loc.writeUInt16LE(f.deflate ? 8 : 0, 8);
    loc.writeUInt32LE(body.length, 18);
    loc.writeUInt32LE(raw.length, 22);
    loc.writeUInt16LE(name.length, 26);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0);
    cen.writeUInt16LE(f.deflate ? 8 : 0, 10);
    cen.writeUInt32LE(body.length, 20);
    cen.writeUInt32LE(raw.length, 24);
    cen.writeUInt16LE(name.length, 28);
    cen.writeUInt32LE(f.symlink ? (0o120777 << 16) >>> 0 : 0, 38);
    cen.writeUInt32LE(off, 42);
    locals.push(loc, name, body);
    cens.push(cen, name);
    off += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(cens);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

const small: ArchiveLimits = {
  maxUnpackedBytes: 4096,
  maxEntries: 5,
  maxKeepBytes: 1024,
  maxRatio: 200,
};

describe("safeEntryPath", () => {
  it.each([
    ["package/index.js", "package/index.js"],
    ["./a/./b.txt", "a/b.txt"],
    ["a\\b.txt", "a/b.txt"],
  ])("keeps %s", (raw, want) => expect(safeEntryPath(raw)).toBe(want));
  it.each(["../x", "a/../../x", "/etc/passwd", "C:\\Windows\\x", "c:x", "a\0b", ""])(
    "rejects %j",
    (raw) => expect(safeEntryPath(raw)).toBeUndefined(),
  );
});

describe("tar", () => {
  it("reads files and strips the root folder", () => {
    const r = stripRoot(
      readTar(tar(tarEntry("package/package.json", "{}"), tarEntry("package/a.js", "x"))),
    );
    expect(r.entries.map((e) => e.path)).toEqual(["package.json", "a.js"]);
    expect(r.entries[0]?.data?.toString()).toBe("{}");
  });
  it("skips traversal and links, with warnings", () => {
    const r = readTar(
      tar(tarEntry("../../evil.sh", "x"), tarEntry("link", "", "2"), tarEntry("ok.txt", "y")),
    );
    expect(r.entries.map((e) => e.path)).toEqual(["ok.txt"]);
    expect(r.warnings.join("\n")).toMatch(/unsafe path[\s\S]*type 2/);
  });
  it("applies PAX path overrides, including hostile ones", () => {
    const r = readTar(
      tar(pax("package/long/name.js"), tarEntry("short", "z"), pax("/abs"), tarEntry("x", "q")),
    );
    expect(r.entries.map((e) => e.path)).toEqual(["package/long/name.js"]);
    expect(r.warnings.some((w) => w.includes("/abs"))).toBe(true);
  });
  it("lists but does not keep large files", () => {
    const r = readTar(tar(tarEntry("big.bin", Buffer.alloc(2000))), small);
    expect(r.entries[0]).toMatchObject({ path: "big.bin", size: 2000 });
    expect(r.entries[0]?.data).toBeUndefined();
  });
  it("stops at the entry limit and the size limit", () => {
    const many = tar(...Array.from({ length: 8 }, (_, i) => tarEntry(`f${i}`, "x")));
    expect(readTar(many, small).warnings).toContain("stopped after 5 entries");
    expect(() =>
      readTar(tar(tarEntry("a", Buffer.alloc(3000)), tarEntry("b", Buffer.alloc(3000))), small),
    ).toThrow(ArchiveError);
  });
  it("refuses a gzip bomb", () => {
    const bomb = zlib.gzipSync(Buffer.alloc(10 * 1024 * 1024));
    expect(bomb.length).toBeLessThan(20_000);
    expect(() => readTarGz(bomb, small)).toThrow(/expands beyond/);
  });
  it("rejects truncated archives and bad numbers", () => {
    const t = tarEntry("a", "hello");
    expect(() => readTar(t.subarray(0, 512))).toThrow(ArchiveError);
    const bad = Buffer.from(t);
    bad.write("zzzzzzzzzzz", 124, "ascii");
    expect(() => readTar(bad)).toThrow(/bad tar number/);
  });
});

describe("zip", () => {
  it("reads stored and deflated entries", () => {
    const r = readZip(
      zip([
        { name: "a.txt", data: "hello" },
        { name: "b/c.py", data: "print(1)\n".repeat(50), deflate: true },
      ]),
    );
    expect(r.entries.map((e) => [e.path, e.data?.toString().length])).toEqual([
      ["a.txt", 5],
      ["b/c.py", 450],
    ]);
  });
  it("skips traversal and symlinks", () => {
    const r = readZip(
      zip([
        { name: "../../x.py", data: "x" },
        { name: "l", data: "/etc", symlink: true },
        { name: "ok", data: "y" },
      ]),
    );
    expect(r.entries.map((e) => e.path)).toEqual(["ok"]);
    expect(r.warnings).toHaveLength(2);
  });
  it("skips entries with a bomb-like ratio", () => {
    const r = readZip(zip([{ name: "z", data: "\0".repeat(2 * 1024 * 1024), deflate: true }]));
    expect(r.entries[0]?.data).toBeUndefined();
    expect(r.warnings[0]).toMatch(/compression ratio/);
  });
  it("rejects non-zip input and too many entries", () => {
    expect(() => readZip(Buffer.from("not a zip at all, definitely not"))).toThrow(ArchiveError);
    const six = zip(Array.from({ length: 6 }, (_, i) => ({ name: `f${i}`, data: "x" })));
    expect(() => readZip(six, small)).toThrow(/more than 5 entries/);
  });
});
