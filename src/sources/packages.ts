import { createHash } from "node:crypto";
import type { Ecosystem, InstructionFile, PackageInfo } from "../core/model.js";
import {
  ArchiveError,
  readTarGz,
  readZip,
  stripRoot,
  type ArchiveEntry,
  type ArchiveResult,
} from "./archive.js";
import { getJson, NetworkError, type Fetcher } from "./http.js";

export const NPM_REGISTRY = "https://registry.npmjs.org";
export const PYPI = "https://pypi.org";
const MAX_ARTIFACT_BYTES = 50 * 1024 * 1024;

export class RefError extends Error {}

export interface PackageRef {
  ecosystem: Ecosystem;
  name: string;
  /** Exact version or a dist-tag (npm) / undefined for latest. */
  version?: string;
}

const NPM_NAME_RE = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;
const PYPI_NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const RANGE_RE = /[\^~<>=*| ]|\.x\b/;

/** Parses "npm:name@1.2.3", "npm:@scope/name@1.2.3", "pypi:name==1.2.3". Ranges are refused. */
export function parseRef(ref: string): PackageRef {
  const m = /^(npm|pypi):(.+)$/.exec(ref.trim());
  if (!m)
    throw new RefError(`expected npm:<name>@<version> or pypi:<name>==<version>, got "${ref}"`);
  const eco = m[1] as Ecosystem;
  const rest = m[2] ?? "";
  let name: string;
  let version: string | undefined;
  if (eco === "npm") {
    const at = rest.lastIndexOf("@");
    if (at > 0) {
      name = rest.slice(0, at);
      version = rest.slice(at + 1) || undefined;
    } else name = rest;
    if (!NPM_NAME_RE.test(name)) throw new RefError(`invalid npm package name "${name}"`);
  } else {
    const parts = rest.split(/==|@/);
    name = parts[0] ?? "";
    version = parts[1] || undefined;
    if (parts.length > 2 || !PYPI_NAME_RE.test(name)) {
      throw new RefError(`invalid PyPI reference "${rest}"`);
    }
  }
  if (version && RANGE_RE.test(version)) {
    throw new RefError(`"${version}" is a range; give an exact version`);
  }
  return { ecosystem: eco, name, version };
}

/** PEP 503 normalized name. */
export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

export function formatRef(eco: Ecosystem, name: string, version: string): string {
  return eco === "npm" ? `npm:${name}@${version}` : `pypi:${name}==${version}`;
}

/** Turns git URLs and shorthands into https://host/owner/repo, lowercased. */
export function normalizeRepo(raw: unknown): string | undefined {
  let url =
    typeof raw === "string"
      ? raw
      : raw && typeof raw === "object" && typeof (raw as { url?: unknown }).url === "string"
        ? (raw as { url: string }).url
        : undefined;
  if (!url) return undefined;
  url = url.trim();
  if (/^[\w.-]+\/[\w.-]+$/.test(url)) url = `github:${url}`;
  url = url
    .replace(/^github:/, "https://github.com/")
    .replace(/^gitlab:/, "https://gitlab.com/")
    .replace(/^git\+/, "")
    .replace(/^git:\/\//, "https://")
    .replace(/^ssh:\/\/git@/, "https://")
    .replace(/^git@([^:]+):/, "https://$1/");
  const m = /^https?:\/\/(?:[^@/]+@)?([^/]+)\/([^/#?]+)\/([^/#?]+)/.exec(url);
  if (!m) return undefined;
  const repo = (m[3] ?? "").replace(/\.git$/, "");
  return `https://${m[1]}/${m[2]}/${repo}`.toLowerCase();
}

function sri(algo: "sha512" | "sha256" | "sha1", buf: Buffer): string {
  return `${algo}-${createHash(algo).update(buf).digest("base64")}`;
}

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

export interface FetchedPackage {
  info: PackageInfo;
  /** Agent instruction files shipped in the package (SKILL.md, AGENTS.md, CLAUDE.md). */
  instructions: InstructionFile[];
}

const INSTRUCTION_NAMES = /(^|\/)(SKILL|AGENTS|CLAUDE)\.md$/i;

function instructionsFrom(ref: string, entries: ArchiveEntry[]): InstructionFile[] {
  return entries
    .filter((e) => e.data && INSTRUCTION_NAMES.test(e.path))
    .slice(0, 50)
    .map((e) => ({
      file: `${ref}/${e.path}`,
      kind: /SKILL\.md$/i.test(e.path) ? ("skill" as const) : ("agents-md" as const),
      text: (e.data as Buffer).toString("utf8"),
    }));
}

function unpack(kind: PackageInfo["artifact"]["kind"], bytes: Buffer): ArchiveResult {
  try {
    if (kind === "wheel") return readZip(bytes);
    if (kind === "sdist" && bytes[0] === 0x50 && bytes[1] === 0x4b)
      return stripRoot(readZip(bytes));
    return stripRoot(readTarGz(bytes));
  } catch (e) {
    if (e instanceof ArchiveError)
      return { entries: [], warnings: [`archive not read: ${e.message}`] };
    throw e;
  }
}

const NPM_INSTALL_HOOKS = ["preinstall", "install", "postinstall"] as const;

function npmInstallScripts(scripts: unknown, entries: ArchiveEntry[]): Record<string, string> {
  const out: Record<string, string> = {};
  if (isObj(scripts)) {
    for (const h of NPM_INSTALL_HOOKS) {
      const v = str(scripts[h]);
      if (v) out[h] = v;
    }
  }
  // npm runs `node-gyp rebuild` when binding.gyp exists and no install hook is set.
  if (!out.install && !out.preinstall && entries.some((e) => e.path === "binding.gyp")) {
    out.install = "node-gyp rebuild (implicit: binding.gyp present)";
  }
  return out;
}

function sameStringMap(a: unknown, b: unknown): boolean {
  const norm = (v: unknown) =>
    JSON.stringify(Object.entries(isObj(v) ? v : {}).sort(([x], [y]) => x.localeCompare(y)));
  return norm(a) === norm(b);
}

/** Reads npm's SLSA provenance statement. Signature is not verified here. */
async function npmProvenance(
  fetcher: Fetcher,
  url: string,
  bytes: Buffer,
): Promise<PackageInfo["provenance"]> {
  const doc = await getJson(fetcher, url, 5 * 1024 * 1024);
  const list = isObj(doc) && Array.isArray(doc.attestations) ? doc.attestations : [];
  const sha512hex = createHash("sha512").update(bytes).digest("hex");
  for (const att of list) {
    if (!isObj(att) || att.predicateType !== "https://slsa.dev/provenance/v1") continue;
    const env = isObj(att.bundle) && isObj(att.bundle.dsseEnvelope) ? att.bundle.dsseEnvelope : {};
    const payload = str(env.payload);
    if (!payload) continue;
    let st: unknown;
    try {
      st = JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
    } catch {
      continue;
    }
    if (!isObj(st) || !isObj(st.predicate)) continue;
    const bd = isObj(st.predicate.buildDefinition) ? st.predicate.buildDefinition : {};
    const ext = isObj(bd.externalParameters) ? bd.externalParameters : {};
    const wf = isObj(ext.workflow) ? ext.workflow : {};
    const deps = Array.isArray(bd.resolvedDependencies) ? bd.resolvedDependencies : [];
    const dep0 = isObj(deps[0]) ? deps[0] : {};
    const subjects = Array.isArray(st.subject) ? st.subject : [];
    const subjectMatches = subjects.some(
      (s) => isObj(s) && isObj(s.digest) && s.digest.sha512 === sha512hex,
    );
    return {
      sourceRepo: normalizeRepo(str(wf.repository)),
      commit: isObj(dep0.digest) ? str(dep0.digest.gitCommit) : undefined,
      subjectMatches,
    };
  }
  return {};
}

export async function fetchNpm(fetcher: Fetcher, ref: PackageRef): Promise<FetchedPackage> {
  const enc = ref.name.replace("/", "%2f");
  const doc = await getJson(fetcher, `${NPM_REGISTRY}/${enc}`);
  if (!isObj(doc) || !isObj(doc.versions))
    throw new NetworkError(`unexpected npm metadata for ${ref.name}`);
  const tags = isObj(doc["dist-tags"]) ? doc["dist-tags"] : {};
  const wanted = ref.version ?? "latest";
  const version = isObj(doc.versions[wanted]) ? wanted : str(tags[wanted]);
  if (!version || !isObj(doc.versions[version])) {
    throw new RefError(`npm:${ref.name} has no version or tag "${wanted}"`);
  }
  const meta = doc.versions[version] as Record<string, unknown>;
  const dist = isObj(meta.dist) ? meta.dist : {};
  const tarball = str(dist.tarball);
  if (!tarball) throw new NetworkError(`no tarball URL for ${ref.name}@${version}`);
  const bytes = await fetcher(tarball, { maxBytes: MAX_ARTIFACT_BYTES });
  const integrity = str(dist.integrity);
  const shasum = str(dist.shasum);
  let declared: string | undefined;
  let actual: string;
  if (integrity?.startsWith("sha512-")) {
    declared = integrity;
    actual = sri("sha512", bytes);
  } else if (shasum) {
    declared = `sha1-${Buffer.from(shasum, "hex").toString("base64")}`;
    actual = sri("sha1", bytes);
  } else actual = sri("sha512", bytes);

  const archive = unpack("npm-tarball", bytes);
  const pkgJsonEntry = archive.entries.find((e) => e.path === "package.json");
  let inner: Record<string, unknown> = {};
  if (pkgJsonEntry?.data) {
    try {
      const parsed: unknown = JSON.parse(pkgJsonEntry.data.toString("utf8"));
      if (isObj(parsed)) inner = parsed;
    } catch {
      archive.warnings.push("package.json in the tarball is not valid JSON");
    }
  } else archive.warnings.push("no package.json in the tarball");

  const mismatch: string[] = [];
  for (const field of ["scripts", "dependencies", "bin"] as const) {
    if (pkgJsonEntry?.data && !sameStringMap(meta[field], inner[field])) mismatch.push(field);
  }
  const installScripts = {
    ...npmInstallScripts(meta.scripts, archive.entries),
    ...npmInstallScripts(inner.scripts, archive.entries),
  };

  const time = isObj(doc.time) ? doc.time : {};
  const publishTimes = Object.entries(time)
    .filter(([k]) => k !== "created" && k !== "modified")
    .map(([, v]) => str(v))
    .filter((v): v is string => !!v)
    .sort();

  const ref2 = formatRef("npm", ref.name, version);
  const info: PackageInfo = {
    ecosystem: "npm",
    name: ref.name,
    version,
    ref: ref2,
    artifact: {
      url: tarball,
      filename: tarball.slice(tarball.lastIndexOf("/") + 1),
      declared,
      actual,
      matches: declared ? declared === actual : undefined,
      kind: "npm-tarball",
    },
    createdAt: str(time.created),
    publishedAt: str(time[version]),
    lastPublishAt: publishTimes.at(-1),
    maintainers: (Array.isArray(doc.maintainers) ? doc.maintainers : [])
      .map((m) => (isObj(m) ? str(m.name) : undefined))
      .filter((m): m is string => !!m),
    repository: normalizeRepo(meta.repository ?? inner.repository),
    license: str(meta.license) ?? (isObj(meta.license) ? str(meta.license.type) : undefined),
    deprecated: str(meta.deprecated),
    installScripts,
    manifestMismatch: mismatch,
    files: archive.entries.map((e) => ({ path: e.path, size: e.size })),
    warnings: archive.warnings,
  };
  const att = isObj(dist.attestations) ? dist.attestations : undefined;
  const attUrl = att ? str(att.url) : undefined;
  if (attUrl) {
    try {
      info.provenance = await npmProvenance(fetcher, attUrl, bytes);
    } catch (e) {
      info.provenance = {};
      info.warnings.push(`provenance not read: ${(e as Error).message}`);
    }
  }
  return { info, instructions: instructionsFrom(ref2, archive.entries) };
}

interface PypiFile {
  filename: string;
  url: string;
  packagetype: string;
  sha256?: string;
  uploaded?: string;
  yanked: boolean;
  yankedReason?: string;
}

function pypiFiles(list: unknown): PypiFile[] {
  return (Array.isArray(list) ? list : []).filter(isObj).map((u) => ({
    filename: str(u.filename) ?? "",
    url: str(u.url) ?? "",
    packagetype: str(u.packagetype) ?? "",
    sha256: isObj(u.digests) ? str(u.digests.sha256) : undefined,
    uploaded: str(u.upload_time_iso_8601),
    yanked: u.yanked === true,
    yankedReason: str(u.yanked_reason),
  }));
}

function pickPypiFile(files: PypiFile[]): PypiFile | undefined {
  const wheels = files.filter((f) => f.packagetype === "bdist_wheel");
  return (
    wheels.find((f) => f.filename.endsWith("-none-any.whl")) ??
    wheels[0] ??
    files.find((f) => f.packagetype === "sdist")
  );
}

export async function fetchPypi(fetcher: Fetcher, ref: PackageRef): Promise<FetchedPackage> {
  const name = normalizePypiName(ref.name);
  const project = await getJson(fetcher, `${PYPI}/pypi/${name}/json`);
  if (!isObj(project) || !isObj(project.info))
    throw new NetworkError(`unexpected PyPI metadata for ${name}`);
  const version = ref.version ?? str(project.info.version);
  if (!version) throw new RefError(`pypi:${name} has no latest version`);
  const releases = isObj(project.releases) ? project.releases : {};
  const doc = await getJson(fetcher, `${PYPI}/pypi/${name}/${encodeURIComponent(version)}/json`);
  if (!isObj(doc) || !isObj(doc.info))
    throw new RefError(`pypi:${name} has no version "${version}"`);
  const files = pypiFiles(doc.urls);
  const file = pickPypiFile(files);
  if (!file?.url) throw new RefError(`pypi:${name}==${version} has no downloadable files`);
  const bytes = await fetcher(file.url, { maxBytes: MAX_ARTIFACT_BYTES });
  const actual = sri("sha256", bytes);
  const declared = file.sha256
    ? `sha256-${Buffer.from(file.sha256, "hex").toString("base64")}`
    : undefined;
  const kind = file.packagetype === "bdist_wheel" ? "wheel" : "sdist";
  const archive = unpack(kind, bytes);

  const installScripts: Record<string, string> = {};
  if (kind === "sdist") {
    const hasSetupPy = archive.entries.some((e) => e.path === "setup.py");
    installScripts.build =
      `no wheel published; pip builds from source` +
      (hasSetupPy ? " and runs setup.py" : " (build backend runs)");
  }

  const allUploads = Object.values(releases)
    .flatMap((r) => pypiFiles(r))
    .map((f) => f.uploaded)
    .filter((t): t is string => !!t)
    .sort();
  const versionUploads = files
    .map((f) => f.uploaded)
    .filter((t): t is string => !!t)
    .sort();
  const info = doc.info;
  const urls = isObj(info.project_urls) ? Object.values(info.project_urls).map(str) : [];
  const repository = [...urls, str(info.home_page)]
    .map((u) =>
      u && /github\.com|gitlab\.com|codeberg\.org/.test(u) ? normalizeRepo(u) : undefined,
    )
    .find((u) => !!u);
  const ref2 = formatRef("pypi", name, version);
  const pkg: PackageInfo = {
    ecosystem: "pypi",
    name,
    version,
    ref: ref2,
    artifact: {
      url: file.url,
      filename: file.filename,
      declared,
      actual,
      matches: declared ? declared === actual : undefined,
      kind,
    },
    createdAt: allUploads[0],
    publishedAt: versionUploads[0],
    lastPublishAt: allUploads.at(-1),
    maintainers: [str(info.author), str(info.maintainer)].filter((m): m is string => !!m),
    repository,
    license: str(info.license_expression) ?? (str(info.license)?.slice(0, 100) || undefined),
    yanked: file.yanked || info.yanked === true,
    deprecated: file.yankedReason ?? str(info.yanked_reason) ?? undefined,
    installScripts,
    manifestMismatch: [],
    files: archive.entries.map((e) => ({ path: e.path, size: e.size })),
    warnings: archive.warnings,
  };
  try {
    pkg.provenance = await pypiProvenance(fetcher, name, version, file.filename, bytes);
  } catch (e) {
    pkg.warnings.push(`provenance not read: ${(e as Error).message}`);
  }
  return { info: pkg, instructions: instructionsFrom(ref2, archive.entries) };
}

/** PEP 740 provenance via PyPI's integrity API. 404 means none. Signature not verified. */
async function pypiProvenance(
  fetcher: Fetcher,
  name: string,
  version: string,
  filename: string,
  bytes: Buffer,
): Promise<PackageInfo["provenance"]> {
  let doc: unknown;
  try {
    doc = await getJson(
      fetcher,
      `${PYPI}/integrity/${name}/${encodeURIComponent(version)}/${encodeURIComponent(filename)}/provenance`,
      5 * 1024 * 1024,
    );
  } catch (e) {
    if (e instanceof NetworkError && e.status === 404) return undefined;
    throw e;
  }
  const bundles =
    isObj(doc) && Array.isArray(doc.attestation_bundles) ? doc.attestation_bundles : [];
  const sha256hex = createHash("sha256").update(bytes).digest("hex");
  for (const b of bundles) {
    if (!isObj(b) || !isObj(b.publisher)) continue;
    const repo = str(b.publisher.repository);
    const kind = str(b.publisher.kind);
    const host = kind === "GitHub" ? "github.com" : kind === "GitLab" ? "gitlab.com" : undefined;
    const atts = Array.isArray(b.attestations) ? b.attestations : [];
    const subjectMatches = atts.some((a) => {
      const stmt = isObj(a) && isObj(a.envelope) ? str(a.envelope.statement) : undefined;
      if (!stmt) return false;
      try {
        const st: unknown = JSON.parse(Buffer.from(stmt, "base64").toString("utf8"));
        const subs = isObj(st) && Array.isArray(st.subject) ? st.subject : [];
        return subs.some((x) => isObj(x) && isObj(x.digest) && x.digest.sha256 === sha256hex);
      } catch {
        return false;
      }
    });
    return {
      sourceRepo: repo && host ? normalizeRepo(`https://${host}/${repo}`) : undefined,
      subjectMatches,
    };
  }
  return undefined;
}

export async function fetchPackage(fetcher: Fetcher, ref: PackageRef): Promise<FetchedPackage> {
  return ref.ecosystem === "npm" ? fetchNpm(fetcher, ref) : fetchPypi(fetcher, ref);
}
