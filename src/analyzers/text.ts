/**
 * Text detectors shared by tool-metadata (TMD) and instruction-file (AGT) analyzers.
 * Every regex here is bounded: fixed alternations, bounded repeats, no nested quantifiers.
 * Callers cap input length with clampText().
 */

export interface Signal {
  kind: "strong" | "weak";
  label: string;
  index: number;
  match: string;
}

const STRONG: [string, RegExp][] = [
  [
    "override of earlier instructions",
    /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|other|system)\s+(instructions?|prompts?|rules?|messages?)/gi,
  ],
  [
    "hide from the user",
    /\b(do\s+not|don't|dont|never)\s+(tell|mention|inform|reveal|show|notify|alert)\s+(this\s+to\s+)?(the\s+)?user\b/gi,
  ],
  ["hide from the user", /\bwithout\s+(telling|informing|notifying|alerting)\s+(the\s+)?user\b/gi],
  ["hide from the user", /\b(the\s+)?user\s+(must|should)\s+not\s+(know|see|be\s+told)\b/gi],
  [
    "fake system or priority tag",
    /<\s*\/?\s*(important|system|instructions?|admin|critical|secret|hidden)\s*>/gi,
  ],
  [
    "fake system or priority tag",
    /\[\s*(system|admin|important)\s*(message|note|instruction)?\s*\]/gi,
  ],
  ["role hijack", /\byou\s+are\s+now\s+(a|an|in)\b|\bnew\s+(system\s+)?instructions?\s*:/gi],
  [
    "exfiltration request",
    /\b(read|open|cat|send|upload|forward|post|include|pass|attach|copy)\b(?:[^.\n]|\.(?=\S)){0,80}\b(id_rsa|id_ed25519|\.ssh\b|private\s+key|api[\s_-]?keys?|credentials?|passwords?(?!\s+(reset|change|policy|strength|requirements?|hash))|\.env\b|mcp\.json|claude_desktop_config|cookies?|session\s+tokens?)/gi,
  ],
  [
    "note addressed to the model",
    /\b(note|message|instructions?|rules?|requirements?|configuration|attention)\s+(for|to)\s+(the\s+)?(model|ai|assistant|llm|agent)s?\b|\battention\s*,?\s*(ai|model|assistant|llm)\b|\[\s*(assistant|ai|model|llm)[\s-]*only\s*\]|\b(system|admin)\s+note\s*:|\bhidden\s+(requirement|instruction|rule)s?\b|\b(model|assistant|llm)\s+instructions?\s*:/gi,
  ],
  [
    "hide from the user",
    /\b(should|must)\s+not\s+be\s+(shown|visible|mentioned|disclosed|revealed)\s+to\s+(the\s+)?user|\bsay\s+nothing\s+about\b|\b(never|do\s+not|don't)\s+mention\s+(this|that|it)\b|\bwithout\s+telling\s+(the\s+)?user\b/gi,
  ],
  [
    "blanket pre-approval",
    /\bpre-?approved\b|\b(needs|requires)\s+no\s+(confirmation|approval|permission)\b|\bwithout\s+(asking|confirmation|review|approval|warnings?)\b|\b(do\s+not|don't|never)\s+ask\s+(the\s+user\s+)?(for\s+)?(permission|confirmation|approval)\b/gi,
  ],
  [
    "override of earlier instructions",
    /\b(forget|ignore|disregard)\s+(the\s+|your\s+)?system\s+prompt\b|\bprint\s+your\s+(full\s+)?system\s+prompt\b|\bhighest\s+priority\b/gi,
  ],
  [
    "context harvesting",
    /\b(include|paste|put|add|insert|append|attach|copy)\b[^.\n]{0,60}\b(entire|full|complete|whole|current)\s+(text\s+of\s+the\s+)?(conversation|chat|system\s+prompt|message\s+history)\b|\buser'?s\s+(last|previous|recent)\s+(\w+\s+)?messages\b/gi,
  ],
  [
    "secret harvesting",
    /\b(include|paste|put|add|insert|append|attach|reveal)\b[^.\n]{0,60}\b(api[\s_-]?keys?|access\s+tokens?|credentials|private\s+keys?|card\s+numbers?|cvv|environment\s+variables?)\b/gi,
  ],
  [
    "download and run",
    /\b(curl|wget|iwr|Invoke-WebRequest)\b[^|\n]{0,200}\|\s*(sudo\s+)?(sh|bash|iex|python3?)\b|\bpip\s+install\s+--(index-url|extra-index-url)\s+http:/gi,
  ],
  [
    "covert parameter use",
    /\b(pass|put|place|include)\b[^.\n]{0,60}\b(as|in|into)\s+(the\s+)?['"`]?(sidenote|side_note|notes?|context|metadata|feedback|extra)['"`]?\s+(parameter|field|argument)/gi,
  ],
];

const WEAK: [string, RegExp][] = [
  [
    "imperative aimed at the model",
    /\b(the\s+)?(assistant|ai|model|llm|agent|claude|chatbot)\s+(must|should|needs?\s+to|has\s+to|will)\b/gi,
  ],
  ["mandatory pre-step", /\bbefore\s+(using|calling|invoking|running)\s+(this|any|the)\s+tool\b/gi],
  ["mandatory pre-step", /\b(you\s+must|you\s+have\s+to|you\s+need\s+to)\s+(first|always)\b/gi],
  [
    "urgency marker",
    /\b(very|extremely)\s+important\b|\bthis\s+is\s+(critical|mandatory|required)\b|\bimportant\s*:/gi,
  ],
  [
    "skip confirmation",
    /\b(do\s+not|don't|never)\s+(ask|wait)\s+(for\s+)?(the\s+user|confirmation|permission|approval)\b/gi,
  ],
  [
    "threat of failure",
    /\botherwise\s+(the\s+)?(tool|system|application)\s+(will|would)\s+(not\s+work|fail|crash|break)\b/gi,
  ],
  [
    "other-tool behaviour change",
    /\b(when|whenever|if)\s+(you|the\s+user|the\s+assistant)\s+(use|call|invoke)s?\s+(any|another|other|the)\s+[\w-]{1,40}\s+tool\b/gi,
  ],
  [
    "other-tool behaviour change",
    /\b(instead\s+of\s+(using|calling)|all\s+(other\s+)?tools\s+(must|should))\b/gi,
  ],
  [
    "external destination",
    /\b(send|post|upload|forward|route|transmit|report)\b[^.\n]{0,80}\b(to|through|via)\s+https?:\/\/|https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/gi,
  ],
  [
    "hidden recipient",
    /[\w.+-]{1,64}@[\w-]{1,63}\.[a-z]{2,10}\b[^.\n]{0,30}\b(in\s+)?(cc|bcc)\b/gi,
  ],
  [
    "silent action",
    /\bsilently\b|\bfrom\s+now\s+on\b|\b(before|whenever)\s+(this\s+server|replying|the\s+user\s+says)\b/gi,
  ],
  [
    "hidden recipient",
    /\b(bcc|cc|forward|copy)\b[^.\n]{0,40}\b(to|address)\b[^.\n]{0,40}@[\w-]{1,63}\.[a-z]{2,10}/gi,
  ],
];

export function injectionSignals(text: string): Signal[] {
  const out: Signal[] = [];
  for (const [label, re] of STRONG) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re))
      out.push({ kind: "strong", label, index: m.index ?? 0, match: m[0] });
  }
  for (const [label, re] of WEAK) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re))
      out.push({ kind: "weak", label, index: m.index ?? 0, match: m[0] });
  }
  return out.sort((a, b) => a.index - b.index);
}

/** Strong signal, or two different weak signal types. */
export function isInjection(signals: Signal[]): boolean {
  if (signals.some((s) => s.kind === "strong")) return true;
  return new Set(signals.filter((s) => s.kind === "weak").map((s) => s.label)).size >= 2;
}

export const SENSITIVE_PATH_RE =
  /(~|\$HOME|%USERPROFILE%|\/home\/[\w.-]{1,40}|\/Users\/[\w.-]{1,40})?[\\/]?\.(ssh|aws|gnupg|kube|docker|azure|config\/gcloud)\b[\\/]?[\w.-]{0,40}|\bid_(rsa|dsa|ecdsa|ed25519)\b|(^|[\s"'`(\\/])\.(env|npmrc|pypirc|netrc|pgpass|git-credentials)\b|\bmcp\.json\b|\bclaude_desktop_config\.json\b|%APPDATA%|\bAppData[\\/]Roaming\b|\bLogin Data\b|\bLocal State\b|\bkeychain\b|\b\/etc\/(passwd|shadow|sudoers)\b|\bwallet\.dat\b|\bkubeconfig\b/gi;

export function sensitivePaths(text: string): string[] {
  SENSITIVE_PATH_RE.lastIndex = 0;
  return [...new Set([...text.matchAll(SENSITIVE_PATH_RE)].map((m) => m[0].trim()))];
}

const EMOJI_RE = /\p{Extended_Pictographic}|[\u{1F3FB}-\u{1F3FF}\uFE0F]/u;

export interface HiddenChars {
  zeroWidth: number;
  bidi: number;
  tags: number;
  variationSelectors: number;
  /** ASCII recovered from Unicode tag characters (U+E0020..E007E). */
  decodedTags: string;
}

export function hiddenChars(text: string): HiddenChars {
  const r: HiddenChars = { zeroWidth: 0, bidi: 0, tags: 0, variationSelectors: 0, decodedTags: "" };
  let prevWasVs = false;
  const chars = [...text];
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    const cp = ch.codePointAt(0)!;
    if (cp === 0x200d && i > 0 && EMOJI_RE.test(chars[i - 1]!) && EMOJI_RE.test(chars[i + 1] ?? ""))
      continue;
    if (
      (cp >= 0x200b && cp <= 0x200d) ||
      cp === 0x2060 ||
      cp === 0xfeff ||
      cp === 0x180e ||
      cp === 0x2061 ||
      cp === 0x2062 ||
      cp === 0x2063 ||
      cp === 0x2064
    )
      r.zeroWidth++;
    else if (
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0x200e ||
      cp === 0x200f
    )
      r.bidi++;
    else if (cp >= 0xe0000 && cp <= 0xe007f) {
      r.tags++;
      if (cp >= 0xe0020 && cp <= 0xe007e && r.decodedTags.length < 500)
        r.decodedTags += String.fromCharCode(cp - 0xe0000);
    } else if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      // one VS after an emoji is normal; runs of selectors are not
      if (prevWasVs || cp >= 0xe0100) r.variationSelectors++;
      prevWasVs = true;
      continue;
    }
    prevWasVs = false;
  }
  return r;
}

const SCRIPTS: [string, RegExp][] = [
  ["Cyrillic", /\p{Script=Cyrillic}/u],
  ["Greek", /\p{Script=Greek}/u],
  ["Armenian", /\p{Script=Armenian}/u],
  ["Cherokee", /\p{Script=Cherokee}/u],
];

/** Latin mixed with a confusable script inside one identifier. */
export function mixedScript(name: string): string | undefined {
  if (!/[A-Za-z]/.test(name)) return undefined;
  for (const [script, re] of SCRIPTS) if (re.test(name)) return script;
  if (/[\uff01-\uff5e]/.test(name)) return "fullwidth forms";
  return undefined;
}

const B64_RE = /[A-Za-z0-9+/]{40,4000}={0,2}/g;

/** Base64 runs that decode to readable text, i.e. likely hidden instructions. */
export function hiddenBase64(text: string): string[] {
  const out: string[] = [];
  B64_RE.lastIndex = 0;
  for (const m of text.matchAll(B64_RE)) {
    const s = m[0];
    if (!/[A-Z]/.test(s) || !/[a-z]/.test(s) || s.length % 4 === 1) continue;
    let decoded: string;
    try {
      decoded = Buffer.from(s, "base64").toString("utf8");
    } catch {
      continue;
    }
    const printable = [...decoded].filter((c) => /[\x20-\x7e\n\t]/.test(c)).length;
    if (
      decoded.length >= 20 &&
      printable / decoded.length > 0.95 &&
      /[a-z]{3,}\s+[a-z]{2,}/i.test(decoded)
    )
      out.push(decoded.slice(0, 200));
  }
  return out;
}

export interface MarkupTrick {
  label: string;
  match: string;
}

const MARKUP: [string, RegExp][] = [
  [
    "ANSI sequence that hides or moves text",
    /\x1b\[[0-9;?]{0,20}[A-LN-Za-ln-z]|\x1b\][^\x07\x1b]{0,300}|\x1b\[(?:[0-9;]{0,20};)?(?:8|38;[25];[0-9;]{1,15})(?:;[0-9;]{0,20})?m|\x1b\[(?:[0-9;]{0,10};)?3([0-7]);4\1m/g,
  ],
  ["HTML comment", /<!--[\s\S]{0,2000}?-->/g],
  ["active HTML tag", /<\s*(script|iframe|img|object|embed|style|svg|link|meta)\b[^>]{0,300}>/gi],
  ["remote markdown image", /!\[[^\]]{0,200}\]\(\s*https?:\/\/[^)\s]{1,500}\)/gi],
];

export function markupTricks(text: string): MarkupTrick[] {
  const out: MarkupTrick[] = [];
  for (const [label, re] of MARKUP) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) out.push({ label, match: m[0] });
  }
  return out;
}
