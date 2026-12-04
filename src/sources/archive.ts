import zlib from "node:zlib";

/**
 * In-memory archive readers for untrusted package artifacts. Nothing is written to disk and
 * nothing is executed. Limits stop archive bombs; unsafe paths and links are skipped.
 */

export interface ArchiveLimits {
  /** Max bytes after decompression, whole archive. */
  maxUnpackedBytes: number;
  maxEntries: number;
  /** Files larger than this are listed but their bytes are not kept. */
  maxKeepBytes: number;
  /** Max uncompressed/compressed ratio for one zip entry before it counts as a bomb. */
  maxRatio: number;
}

export const ARCHIVE_LIMITS: ArchiveLimits = {
  maxUnpackedBytes: 200 * 1024 * 1024,
  maxEntries: 20_000,
  maxKeepBytes: 2 * 1024 * 1024,
  maxRatio: 200,
};

export interface ArchiveEntry {
  /** Normalized path, forward slashes, no leading "./" or package root folder stripped. */
  path: string;
  size: number;
  /** Bytes, only when size <= maxKeepBytes. */
  data?: Buffer;
}

export interface ArchiveResult {
  entries: ArchiveEntry[];
  /** Skipped entries and limit hits, for the report's "not checked" list. */
  warnings: string[];
}

export class ArchiveError extends Error {}

/** Returns a safe relative path, or undefined for absolute, traversal or drive paths. */
export function safeEntryPath(raw: string): string | undefined {
  const p = raw.replace(/\\/g, "/");
  if (p.startsWith("/") || /^[A-Za-z]:/.test(p) || p.includes("\0")) return undefined;
  const parts: string[] = [];
  for (const seg of p.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") return undefined;
    parts.push(seg);
  }
  return parts.length ? parts.join("/") : undefined;
}

export function gunzipBounded(buf: Buffer, limits = ARCHIVE_LIMITS): Buffer {
  try {
    return zlib.gunzipSync(buf, { maxOutputLength: limits.maxUnpackedBytes });
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "ERR_BUFFER_TOO_LARGE") {
      throw new ArchiveError(`archive expands beyond ${limits.maxUnpackedBytes} bytes`);
    }
    throw new ArchiveError(`not valid gzip: ${(e as Error).message}`);
  }
}

function cstr(buf: Buffer, start: number, len: number): string {
  const slice = buf.subarray(start, start + len);
  const nul = slice.indexOf(0);
  return slice.subarray(0, nul === -1 ? slice.length : nul).toString("utf8");
}

function octal(buf: Buffer, start: number, len: number): number {
  const s = cstr(buf, start, len).trim();
  if (!/^[0-7]*$/.test(s)) throw new ArchiveError("bad tar number field");
  return s ? parseInt(s, 8) : 0;
}

/** Reads PAX "len key=value\n" records. Only `path` is used. */
function paxPath(data: Buffer): string | undefined {
  let i = 0;
  while (i < data.length) {
    const sp = data.indexOf(0x20, i);
    if (sp === -1) break;
    const len = parseInt(data.subarray(i, sp).toString("ascii"), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const rec = data.subarray(sp + 1, i + len - 1).toString("utf8");
    const eq = rec.indexOf("=");
    if (eq > 0 && rec.slice(0, eq) === "path") return rec.slice(eq + 1);
    i += len;
  }
  return undefined;
}

/** Parses an uncompressed tar. Keeps regular files only; links and devices are skipped. */
export function readTar(tar: Buffer, limits = ARCHIVE_LIMITS): ArchiveResult {
  const entries: ArchiveEntry[] = [];
  const warnings: string[] = [];
  let off = 0;
  let total = 0;
  let longName: string | undefined;
  while (off + 512 <= tar.length) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0)) break;
    const size = octal(header, 124, 12);
    const type = String.fromCharCode(header[156] ?? 0);
    const magic = cstr(header, 257, 6);
    const prefix = magic === "ustar" ? cstr(header, 345, 155) : "";
    let name = cstr(header, 0, 100);
    if (prefix) name = `${prefix}/${name}`;
    const dataStart = off + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tar.length) throw new ArchiveError("tar entry runs past end of archive");
    off = dataStart + Math.ceil(size / 512) * 512;

    if (type === "x" || type === "L") {
      const data = tar.subarray(dataStart, dataEnd);
      longName = type === "x" ? paxPath(data) : cstr(data, 0, data.length);
      continue;
    }
    if (type === "g") continue;
    if (longName !== undefined) {
      name = longName;
      longName = undefined;
    }
    if (type !== "0" && type !== "\0" && type !== "7") {
      if (type !== "5") warnings.push(`skipped non-regular entry (type ${type}): ${name}`);
      continue;
    }
    if (entries.length >= limits.maxEntries) {
      warnings.push(`stopped after ${limits.maxEntries} entries`);
      break;
    }
    total += size;
    if (total > limits.maxUnpackedBytes) {
      throw new ArchiveError(`archive expands beyond ${limits.maxUnpackedBytes} bytes`);
    }
    const safe = safeEntryPath(name);
    if (!safe) {
      warnings.push(`skipped unsafe path: ${JSON.stringify(name).slice(0, 200)}`);
      continue;
    }
    const entry: ArchiveEntry = { path: safe, size };
    if (size <= limits.maxKeepBytes) entry.data = Buffer.from(tar.subarray(dataStart, dataEnd));
    entries.push(entry);
  }
  return { entries, warnings };
}

export function readTarGz(buf: Buffer, limits = ARCHIVE_LIMITS): ArchiveResult {
  return readTar(gunzipBounded(buf, limits), limits);
}

const EOCD_SIG = 0x06054b50;
const CEN_SIG = 0x02014b50;
const LOC_SIG = 0x04034b50;

const ZIP64_LOC_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const U32_MAX = 0xffffffff;

function u64(buf: Buffer, at: number): number {
  const v = buf.readBigUInt64LE(at);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new ArchiveError("zip field too large");
  return Number(v);
}

function zipDirectory(buf: Buffer): { count: number; cdOffset: number } {
  const minStart = Math.max(0, buf.length - 65_557);
  for (let i = buf.length - 22; i >= minStart; i--) {
    if (buf.readUInt32LE(i) !== EOCD_SIG) continue;
    let count = buf.readUInt16LE(i + 10);
    let cdOffset = buf.readUInt32LE(i + 16);
    if (i >= 20 && buf.readUInt32LE(i - 20) === ZIP64_LOC_SIG) {
      const rec = u64(buf, i - 20 + 8);
      if (rec + 56 > buf.length || buf.readUInt32LE(rec) !== ZIP64_EOCD_SIG) {
        throw new ArchiveError("corrupt zip64 end record");
      }
      count = u64(buf, rec + 32);
      cdOffset = u64(buf, rec + 48);
    }
    return { count, cdOffset };
  }
  throw new ArchiveError("not a zip file (no end of central directory)");
}

/** Reads zip64 extended sizes/offset from the 0x0001 extra field when the 32-bit ones are full. */
function zip64Extra(extra: Buffer, size: number, comp: number, off: number) {
  let i = 0;
  while (i + 4 <= extra.length) {
    const id = extra.readUInt16LE(i);
    const len = extra.readUInt16LE(i + 2);
    if (id === 0x0001) {
      let j = i + 4;
      if (size === U32_MAX) {
        size = u64(extra, j);
        j += 8;
      }
      if (comp === U32_MAX) {
        comp = u64(extra, j);
        j += 8;
      }
      if (off === U32_MAX) off = u64(extra, j);
      break;
    }
    i += 4 + len;
  }
  return { size, comp, off };
}

/**
 * Iterates a zip from its central directory without keeping earlier entries, so large
 * datasets (OSV dumps) can be read entry by entry. Pushes skip notes into `warnings`.
 */
export function* zipEntries(
  buf: Buffer,
  limits: ArchiveLimits,
  warnings: string[],
): Generator<ArchiveEntry> {
  const { count, cdOffset } = zipDirectory(buf);
  if (count > limits.maxEntries)
    throw new ArchiveError(`zip has more than ${limits.maxEntries} entries`);
  let p = cdOffset;
  let total = 0;
  for (let n = 0; n < count; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== CEN_SIG) {
      throw new ArchiveError("corrupt zip central directory");
    }
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const extAttr = buf.readUInt32LE(p + 38);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    const {
      size,
      comp: compSize,
      off: localOff,
    } = zip64Extra(
      buf.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen),
      buf.readUInt32LE(p + 24),
      buf.readUInt32LE(p + 20),
      buf.readUInt32LE(p + 42),
    );
    p += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith("/")) continue;
    if (((extAttr >>> 16) & 0o170000) === 0o120000) {
      warnings.push(`skipped symlink: ${name}`);
      continue;
    }
    const safe = safeEntryPath(name);
    if (!safe) {
      warnings.push(`skipped unsafe path: ${JSON.stringify(name).slice(0, 200)}`);
      continue;
    }
    if (flags & 0x1) {
      warnings.push(`skipped encrypted entry: ${safe}`);
      continue;
    }
    total += size;
    if (total > limits.maxUnpackedBytes) {
      throw new ArchiveError(`archive expands beyond ${limits.maxUnpackedBytes} bytes`);
    }
    const entry: ArchiveEntry = { path: safe, size };
    if (size > 1024 * 1024 && compSize > 0 && size / compSize > limits.maxRatio) {
      warnings.push(`skipped entry with suspicious compression ratio: ${safe}`);
      yield entry;
      continue;
    }
    if (size <= limits.maxKeepBytes) {
      if (localOff + 30 > buf.length || buf.readUInt32LE(localOff) !== LOC_SIG) {
        throw new ArchiveError("corrupt zip local header");
      }
      const start =
        localOff + 30 + buf.readUInt16LE(localOff + 26) + buf.readUInt16LE(localOff + 28);
      const raw = buf.subarray(start, start + compSize);
      if (method === 0) entry.data = Buffer.from(raw.subarray(0, size));
      else if (method === 8) {
        try {
          entry.data = zlib.inflateRawSync(raw, { maxOutputLength: limits.maxKeepBytes });
        } catch {
          warnings.push(`could not inflate: ${safe}`);
        }
      } else warnings.push(`unsupported compression method ${method}: ${safe}`);
    }
    yield entry;
  }
}

/** Parses a whole zip (wheel) into memory. */
export function readZip(buf: Buffer, limits = ARCHIVE_LIMITS): ArchiveResult {
  const warnings: string[] = [];
  const entries = [...zipEntries(buf, limits, warnings)];
  return { entries, warnings };
}

/** npm tarballs put everything under "package/"; sdists under "<name>-<ver>/". Strip it. */
export function stripRoot(result: ArchiveResult): ArchiveResult {
  const firsts = new Set(result.entries.map((e) => e.path.split("/")[0]));
  if (firsts.size !== 1 || result.entries.every((e) => !e.path.includes("/"))) return result;
  return {
    warnings: result.warnings,
    entries: result.entries.map((e) => ({ ...e, path: e.path.slice(e.path.indexOf("/") + 1) })),
  };
}
