/**
 * Secret redaction. Shows at most the first 4 and last 2 characters.
 * Short values are fully masked.
 */
export function redactValue(value: string): string {
  if (value.length <= 10) return "*".repeat(Math.max(4, value.length));
  return `${value.slice(0, 4)}${"*".repeat(Math.min(12, value.length - 6))}${value.slice(-2)}`;
}

interface SecretPattern {
  name: string;
  re: RegExp;
}

/**
 * Bounded patterns only: fixed prefixes plus bounded character classes. No nested quantifiers,
 * so matching stays linear on hostile input.
 */
export const SECRET_PATTERNS: readonly SecretPattern[] = [
  { name: "GitHub token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/g },
  { name: "GitHub fine-grained token", re: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g },
  { name: "AWS access key id", re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { name: "Slack token", re: /\bxox[abposr]-[A-Za-z0-9-]{10,200}\b/g },
  { name: "Stripe secret key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,200}\b/g },
  { name: "OpenAI API key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,200}\b/g },
  { name: "Anthropic API key", re: /\bsk-ant-[A-Za-z0-9_-]{20,200}\b/g },
  { name: "Google API key", re: /\bAIza[A-Za-z0-9_-]{35}\b/g },
  { name: "npm token", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: "Private key block", re: /-----BEGIN (?:[A-Z]{1,20} )?PRIVATE KEY-----/g },
  { name: "Bearer token", re: /\bBearer [A-Za-z0-9._~+/-]{20,500}=*/g },
];

export interface SecretMatch {
  kind: string;
  value: string;
  index: number;
}

export function findSecrets(text: string): SecretMatch[] {
  const out: SecretMatch[] = [];
  const input = text.length > 200_000 ? text.slice(0, 200_000) : text;
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0;
    for (const m of input.matchAll(p.re)) {
      out.push({ kind: p.name, value: m[0], index: m.index ?? 0 });
    }
  }
  return out;
}

/** Redact every known secret pattern inside free text. */
export function redactText(text: string): string {
  let result = text;
  for (const s of findSecrets(text)) {
    result = result.split(s.value).join(redactValue(s.value));
  }
  return result;
}

/** Make a snippet safe to print: redact, strip control chars, cap length. */
export function safeSnippet(text: string, max = 160): string {
  const visible = redactText(text)
    .replace(
      /[\u0000-\u0008\u000b-\u001f\u007f]/g,
      (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`,
    )
    .replace(
      /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g,
      (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`,
    )
    .replace(/[\u{e0000}-\u{e007f}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
  return visible.length > max ? `${visible.slice(0, max - 1)}…` : visible;
}
