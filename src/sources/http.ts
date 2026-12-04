import { TOOL_VERSION } from "../version.js";

/**
 * The only module that touches the network. Every request is a GET to a public registry or
 * dataset; nothing about the user's machine or configs is sent. Tests inject a fake fetcher.
 */

export interface GetOptions {
  maxBytes: number;
  timeoutMs?: number;
  accept?: string;
}

export type Fetcher = (url: string, opts: GetOptions) => Promise<Buffer>;

export class NetworkError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

export class OfflineError extends Error {}

const USER_AGENT = `vouchmcp/${TOOL_VERSION}`;

/** HTTPS GET with a byte cap and timeout. Redirects must stay on HTTPS. */
export const httpGet: Fetcher = async (url, opts) => {
  if (!url.startsWith("https://")) throw new NetworkError(`refusing non-HTTPS URL: ${url}`);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 30_000);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: "follow",
      headers: { "user-agent": USER_AGENT, accept: opts.accept ?? "*/*" },
    });
    if (!res.url.startsWith("https://")) throw new NetworkError(`redirected off HTTPS: ${url}`);
    if (!res.ok) throw new NetworkError(`HTTP ${res.status} for ${url}`, res.status);
    const declared = Number(res.headers.get("content-length") ?? "0");
    if (declared > opts.maxBytes) {
      throw new NetworkError(
        `response too large (${declared} bytes, limit ${opts.maxBytes}): ${url}`,
      );
    }
    if (!res.body) return Buffer.alloc(0);
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of res.body) {
      total += (chunk as Uint8Array).length;
      if (total > opts.maxBytes) {
        ctrl.abort();
        throw new NetworkError(`response exceeded ${opts.maxBytes} bytes: ${url}`);
      }
      chunks.push(Buffer.from(chunk as Uint8Array));
    }
    return Buffer.concat(chunks);
  } catch (e) {
    if (e instanceof NetworkError) throw e;
    if (ctrl.signal.aborted) throw new NetworkError(`timed out: ${url}`);
    const cause = (e as { cause?: { code?: string } }).cause?.code;
    throw new NetworkError(`request failed (${cause ?? (e as Error).message}): ${url}`);
  } finally {
    clearTimeout(timer);
  }
};

export const offlineFetcher: Fetcher = (url) =>
  Promise.reject(new OfflineError(`network disabled (--offline); needed ${url}`));

export async function getJson(fetcher: Fetcher, url: string, maxBytes = 50 * 1024 * 1024) {
  const buf = await fetcher(url, { maxBytes, accept: "application/json" });
  try {
    return JSON.parse(buf.toString("utf8")) as unknown;
  } catch {
    throw new NetworkError(`invalid JSON from ${url}`);
  }
}
