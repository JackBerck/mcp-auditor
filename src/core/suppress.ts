import { parse as parseYaml } from "yaml";
import type { Finding, RawFinding } from "./types.js";

export const IGNORE_FILE = ".vouchmcp-ignore.yml";
/** Suppressions may not run longer than this from today. */
export const MAX_SUPPRESSION_DAYS = 366;

export interface Suppression {
  rule: string;
  /** Optional: only findings with this subject. */
  subject?: string;
  /** Optional: only the finding with this stable id. */
  id?: string;
  reason: string;
  /** YYYY-MM-DD, inclusive. */
  expires: string;
  index: number;
}

export class SuppressionError extends Error {}

export function parseSuppressions(text: string, today: Date): Suppression[] {
  const doc = parseYaml(text) as { suppressions?: unknown } | null;
  const list = doc?.suppressions ?? [];
  if (!Array.isArray(list))
    throw new SuppressionError(`${IGNORE_FILE}: "suppressions" must be a list`);
  return list.map((raw, index) => {
    const o = (raw ?? {}) as Record<string, unknown>;
    const where = `${IGNORE_FILE}: suppressions[${index}]`;
    if (typeof o.rule !== "string") throw new SuppressionError(`${where}: "rule" is required`);
    if (typeof o.reason !== "string" || o.reason.trim().length < 10) {
      throw new SuppressionError(`${where}: "reason" is required (at least 10 characters)`);
    }
    const expires = o.expires instanceof Date ? o.expires.toISOString().slice(0, 10) : o.expires;
    if (typeof expires !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(expires)) {
      throw new SuppressionError(`${where}: "expires" is required as YYYY-MM-DD`);
    }
    const max = new Date(today.getTime() + MAX_SUPPRESSION_DAYS * 86_400_000)
      .toISOString()
      .slice(0, 10);
    if (expires > max)
      throw new SuppressionError(
        `${where}: "expires" is more than ${MAX_SUPPRESSION_DAYS} days away`,
      );
    return {
      rule: o.rule,
      ...(typeof o.subject === "string" ? { subject: o.subject } : {}),
      ...(typeof o.id === "string" ? { id: o.id } : {}),
      reason: o.reason.trim(),
      expires,
      index,
    };
  });
}

export function isExpired(s: Suppression, today: Date): boolean {
  return s.expires < today.toISOString().slice(0, 10);
}

/**
 * Marks matching findings as suppressed. Expired suppressions do not suppress;
 * each one yields a VMCP-SYS-001 finding so CI fails until someone renews or removes it.
 */
export function applySuppressions(
  findings: Finding[],
  suppressions: Suppression[],
  today: Date,
): RawFinding[] {
  const extra: RawFinding[] = [];
  for (const s of suppressions) {
    if (isExpired(s, today)) {
      extra.push({
        ruleId: "VMCP-SYS-001",
        message: `Suppression for ${s.rule} expired on ${s.expires}. Reason given: ${s.reason}`,
        evidence: { location: { file: IGNORE_FILE, pointer: `suppressions[${s.index}]` } },
        subject: IGNORE_FILE,
        discriminator: String(s.index),
      });
      continue;
    }
    for (const f of findings) {
      if (f.ruleId !== s.rule) continue;
      if (s.subject && f.subject !== s.subject) continue;
      if (s.id && f.id !== s.id) continue;
      f.suppressed = { reason: s.reason, expires: s.expires };
    }
  }
  return extra;
}
