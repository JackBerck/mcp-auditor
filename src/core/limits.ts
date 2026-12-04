import { promises as fs } from "node:fs";

export const LIMITS = {
  /** Largest config or tools-list file we read. */
  maxFileBytes: 5 * 1024 * 1024,
  /** Largest single string we run text rules on. */
  maxTextChars: 100_000,
  /** Max files walked in a directory scan. */
  maxWalkFiles: 5_000,
  /** Max directory depth in a directory scan. */
  maxWalkDepth: 12,
  /** Max JSON nesting walked in tool schemas. */
  maxSchemaDepth: 32,
} as const;

export class LimitError extends Error {}

export async function readTextBounded(
  file: string,
  maxBytes = LIMITS.maxFileBytes,
): Promise<string> {
  const stat = await fs.stat(file);
  if (!stat.isFile()) throw new LimitError(`not a regular file: ${file}`);
  if (stat.size > maxBytes) {
    throw new LimitError(`file too large (${stat.size} bytes, limit ${maxBytes}): ${file}`);
  }
  const text = await fs.readFile(file, "utf8");
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

export function clampText(text: string): string {
  return text.length > LIMITS.maxTextChars ? text.slice(0, LIMITS.maxTextChars) : text;
}
