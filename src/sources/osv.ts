import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Ecosystem } from "../core/model.js";
import { ArchiveError, zipEntries } from "./archive.js";
import type { Fetcher } from "./http.js";
import { normalizePypiName } from "./packages.js";

/**
 * Offline OSV cache. `vouchmcp osv sync` downloads the public per-ecosystem dump once
 * (osv-vulnerabilities.storage.googleapis.com) and shards a compact index on disk.
 * Lookups never use the network, so package names are never sent anywhere.
 */

export const OSV_DUMP: Record<Ecosystem, string> = {
  npm: "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
  pypi: "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
};

export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}

export interface OsvRecord {
  id: string;
  aliases: string[];
  summary: string;
  malicious: boolean;
  versions?: string[];
  ranges?: { type: string; events: OsvEvent[] }[];
}

export interface OsvHit {
  id: string;
  aliases: string[];
  summary: string;
  malicious: boolean;
}

export interface OsvMeta {
  ecosystem: Ecosystem;
  source: string;
  syncedAt: string;
  records: number;
  packages: number;
}

export function defaultCacheDir(env = process.env, platform = process.platform): string {
  if (env.VOUCHMCP_CACHE_DIR) return env.VOUCHMCP_CACHE_DIR;
  const home = env.HOME ?? env.USERPROFILE ?? os.homedir();
  if (platform === "win32") {
    const base = env.LOCALAPPDATA ?? path.join(home, "AppData", "Local");
    return path.join(base, "vouchmcp", "cache");
  }
  if (platform === "darwin") return path.join(home, "Library", "Caches", "vouchmcp");
  return path.join(env.XDG_CACHE_HOME ?? path.join(home, ".cache"), "vouchmcp");
}

const keyName = (eco: Ecosystem, name: string) =>
  eco === "pypi" ? normalizePypiName(name) : name.toLowerCase();
const shard = (name: string) => createHash("sha1").update(name).digest("hex").slice(0, 2);
const ecoDir = (cacheDir: string, eco: Ecosystem) => path.join(cacheDir, "osv", eco);

const OSV_ECOSYSTEM: Record<Ecosystem, string> = { npm: "npm", pypi: "PyPI" };

/** Turns one OSV JSON document into compact per-package records. */
export function compactOsv(eco: Ecosystem, doc: unknown): { name: string; rec: OsvRecord }[] {
  if (typeof doc !== "object" || doc === null) return [];
  const d = doc as Record<string, unknown>;
  if (typeof d.id !== "string" || d.withdrawn) return [];
  const aliases = Array.isArray(d.aliases)
    ? d.aliases.filter((a): a is string => typeof a === "string")
    : [];
  const summary = (typeof d.summary === "string" ? d.summary : "").slice(0, 200);
  const out: { name: string; rec: OsvRecord }[] = [];
  for (const a of Array.isArray(d.affected) ? d.affected : []) {
    const pkg = (a as { package?: { ecosystem?: string; name?: string } }).package;
    if (!pkg?.name || pkg.ecosystem !== OSV_ECOSYSTEM[eco]) continue;
    const af = a as { versions?: unknown; ranges?: unknown };
    const rec: OsvRecord = { id: d.id, aliases, summary, malicious: d.id.startsWith("MAL-") };
    if (Array.isArray(af.versions)) {
      rec.versions = af.versions.filter((v): v is string => typeof v === "string");
    }
    if (Array.isArray(af.ranges)) {
      rec.ranges = af.ranges
        .filter((r) => r && typeof r === "object")
        .map((r) => ({
          type: String((r as { type?: unknown }).type ?? ""),
          events: (Array.isArray((r as { events?: unknown }).events)
            ? ((r as { events: unknown[] }).events as OsvEvent[])
            : []
          ).map((e) => ({
            ...(e.introduced !== undefined && { introduced: String(e.introduced) }),
            ...(e.fixed !== undefined && { fixed: String(e.fixed) }),
            ...(e.last_affected !== undefined && { last_affected: String(e.last_affected) }),
          })),
        }))
        .filter((r) => r.type !== "GIT");
    }
    out.push({ name: keyName(eco, pkg.name), rec });
  }
  return out;
}

/** Builds the sharded index from a dump zip. */
export async function buildOsvIndex(
  eco: Ecosystem,
  zip: Buffer,
  cacheDir: string,
  source: string,
  now = new Date(),
): Promise<OsvMeta> {
  const warnings: string[] = [];
  const limits = {
    maxUnpackedBytes: 8 * 1024 * 1024 * 1024,
    maxEntries: 2_000_000,
    maxKeepBytes: 4 * 1024 * 1024,
    maxRatio: 1000,
  };
  function* docs(): Generator<unknown> {
    for (const entry of zipEntries(zip, limits, warnings)) {
      if (!entry.data || !entry.path.endsWith(".json")) continue;
      try {
        yield JSON.parse(entry.data.toString("utf8"));
      } catch {
        // skip malformed record
      }
    }
  }
  return writeOsvIndex(eco, docs(), cacheDir, source, now);
}

/** Writes the sharded index from OSV documents. Writes to a temp dir, then swaps it in. */
export async function writeOsvIndex(
  eco: Ecosystem,
  docs: Iterable<unknown>,
  cacheDir: string,
  source: string,
  now = new Date(),
): Promise<OsvMeta> {
  const shards = new Map<string, Record<string, OsvRecord[]>>();
  let records = 0;
  const names = new Set<string>();
  for (const doc of docs) {
    for (const { name, rec } of compactOsv(eco, doc)) {
      const s = shard(name);
      const bucket = shards.get(s) ?? {};
      (bucket[name] ??= []).push(rec);
      shards.set(s, bucket);
      names.add(name);
      records++;
    }
  }
  if (records === 0) throw new ArchiveError("OSV data contained no usable records");
  const final = ecoDir(cacheDir, eco);
  const tmp = `${final}.tmp-${process.pid}`;
  await fs.rm(tmp, { recursive: true, force: true });
  await fs.mkdir(tmp, { recursive: true });
  for (const [s, bucket] of shards) {
    await fs.writeFile(path.join(tmp, `${s}.json`), JSON.stringify(bucket));
  }
  const meta: OsvMeta = {
    ecosystem: eco,
    source,
    syncedAt: now.toISOString(),
    records,
    packages: names.size,
  };
  await fs.writeFile(path.join(tmp, "meta.json"), JSON.stringify(meta, null, 2));
  await fs.rm(final, { recursive: true, force: true });
  await fs.rename(tmp, final);
  return meta;
}

export async function syncOsv(
  fetcher: Fetcher,
  eco: Ecosystem,
  cacheDir: string,
  now = new Date(),
): Promise<OsvMeta> {
  const zip = await fetcher(OSV_DUMP[eco], { maxBytes: 1024 * 1024 * 1024, timeoutMs: 600_000 });
  return buildOsvIndex(eco, zip, cacheDir, OSV_DUMP[eco], now);
}

export async function readOsvMeta(cacheDir: string, eco: Ecosystem): Promise<OsvMeta | undefined> {
  try {
    return JSON.parse(
      await fs.readFile(path.join(ecoDir(cacheDir, eco), "meta.json"), "utf8"),
    ) as OsvMeta;
  } catch {
    return undefined;
  }
}

/** Returns hits for an exact version, or undefined if the cache for this ecosystem is missing. */
export async function lookupOsv(
  cacheDir: string,
  eco: Ecosystem,
  name: string,
  version: string,
): Promise<{ meta: OsvMeta; hits: OsvHit[]; unknownRanges: number } | undefined> {
  const meta = await readOsvMeta(cacheDir, eco);
  if (!meta) return undefined;
  const key = keyName(eco, name);
  let bucket: Record<string, OsvRecord[]> = {};
  try {
    bucket = JSON.parse(
      await fs.readFile(path.join(ecoDir(cacheDir, eco), `${shard(key)}.json`), "utf8"),
    ) as Record<string, OsvRecord[]>;
  } catch {
    // no shard file: no records for any name in it
  }
  const hits: OsvHit[] = [];
  let unknownRanges = 0;
  for (const rec of bucket[key] ?? []) {
    const r = isAffected(eco, rec, version);
    if (r === undefined) unknownRanges++;
    if (r && !hits.some((h) => h.id === rec.id)) {
      hits.push({
        id: rec.id,
        aliases: rec.aliases,
        summary: rec.summary,
        malicious: rec.malicious,
      });
    }
  }
  return { meta, hits, unknownRanges };
}

/** true / false, or undefined when a range could not be evaluated. */
export function isAffected(eco: Ecosystem, rec: OsvRecord, version: string): boolean | undefined {
  if (rec.versions?.includes(version)) return true;
  const cmp = eco === "npm" ? compareSemver : comparePep440;
  let unknown = false;
  for (const range of rec.ranges ?? []) {
    if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") continue;
    const r = inRange(range.events, version, cmp);
    if (r === true) return true;
    if (r === undefined) unknown = true;
  }
  if (unknown) return undefined;
  return false;
}

type Cmp = (a: string, b: string) => number | undefined;

function inRange(events: OsvEvent[], v: string, cmp: Cmp): boolean | undefined {
  // OSV: affected if some introduced <= v and v < the next fixed (or <= last_affected).
  const points: { at: string; kind: keyof OsvEvent }[] = [];
  for (const e of events) {
    for (const kind of ["introduced", "fixed", "last_affected"] as const) {
      const at = e[kind];
      if (at !== undefined) points.push({ at, kind });
    }
  }
  const order = (a: string, b: string) => (a === "0" ? -1 : b === "0" ? 1 : cmp(a, b));
  if (points.some((p) => p.at !== "0" && cmp(p.at, p.at) === undefined)) return undefined;
  if (cmp(v, v) === undefined) return undefined;
  points.sort((a, b) => order(a.at, b.at) ?? 0);
  let affected = false;
  for (const p of points) {
    const c = p.at === "0" ? 1 : (cmp(v, p.at) ?? 0);
    if (p.kind === "introduced" && c >= 0) affected = true;
    else if (p.kind === "fixed" && c >= 0) affected = false;
    else if (p.kind === "last_affected" && c > 0) affected = false;
  }
  return affected;
}

const SEMVER_RE =
  /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/;

export function compareSemver(a: string, b: string): number | undefined {
  const x = SEMVER_RE.exec(a);
  const y = SEMVER_RE.exec(b);
  if (!x || !y) return undefined;
  for (let i = 1; i <= 3; i++) {
    const d = Number(x[i]) - Number(y[i]);
    if (d) return Math.sign(d);
  }
  const pa = x[4];
  const pb = y[4];
  if (pa === undefined || pb === undefined) return pa === pb ? 0 : pa === undefined ? 1 : -1;
  const ia = pa.split(".");
  const ib = pb.split(".");
  for (let i = 0; i < Math.max(ia.length, ib.length); i++) {
    const s = ia[i];
    const t = ib[i];
    if (s === undefined) return -1;
    if (t === undefined) return 1;
    const ns = /^\d+$/.test(s);
    const nt = /^\d+$/.test(t);
    if (ns && nt) {
      const d = Number(s) - Number(t);
      if (d) return Math.sign(d);
    } else if (ns !== nt) return ns ? -1 : 1;
    else if (s !== t) return s < t ? -1 : 1;
  }
  return 0;
}

const PEP440_RE =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(?:post|rev|r)[-_.]?(\d*)))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+[a-z0-9.]+)?$/i;

/** PEP 440 ordering for public versions. Returns undefined for unparseable input. */
export function comparePep440(a: string, b: string): number | undefined {
  const ka = pep440Key(a);
  const kb = pep440Key(b);
  if (!ka || !kb) return undefined;
  for (let i = 0; i < Math.max(ka.length, kb.length); i++) {
    const d = (ka[i] ?? 0) - (kb[i] ?? 0);
    if (d) return Math.sign(d);
  }
  return 0;
}

function pep440Key(v: string): number[] | undefined {
  const m = PEP440_RE.exec(v.trim());
  if (!m) return undefined;
  const release = (m[2] ?? "").split(".").map(Number);
  while (release.length > 1 && release.at(-1) === 0) release.pop();
  const preKind = m[3]?.toLowerCase();
  const preRank = preKind
    ? preKind.startsWith("a")
      ? 1
      : preKind.startsWith("b")
        ? 2
        : 3
    : undefined;
  const post = m[5] ?? m[6];
  const dev = m[7];
  // Key: epoch, release padded to 10, pre (dev-only < pre < none), post, dev.
  const padded = [...release, ...Array<number>(Math.max(0, 10 - release.length)).fill(0)];
  const pre =
    preRank !== undefined
      ? [preRank, Number(m[4] || 0)]
      : dev !== undefined && post === undefined
        ? [0, 0]
        : [4, 0];
  const postKey = post !== undefined ? [1, Number(post || 0)] : [0, 0];
  const devKey = dev !== undefined ? [0, Number(dev || 0)] : [1, 0];
  return [Number(m[1] ?? 0), ...padded.slice(0, 10), ...pre, ...postKey, ...devKey];
}
