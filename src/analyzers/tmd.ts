import type { Analyzer, AnalyzerContext, ToolSet } from "../core/model.js";
import { clampText, LIMITS } from "../core/limits.js";
import { safeSnippet } from "../core/redact.js";
import type { RawFinding } from "../core/types.js";
import {
  hiddenBase64,
  hiddenChars,
  injectionSignals,
  isInjection,
  markupTricks,
  mixedScript,
  sensitivePaths,
} from "./text.js";

export type TextKind =
  | "name"
  | "description"
  | "schema-description"
  | "schema-default"
  | "schema-enum"
  | "schema-property"
  | "schema-other"
  | "instructions";

export interface TextItem {
  server: string;
  file: string;
  /** e.g. tools[read_file].inputSchema.properties.path.description */
  pointer: string;
  owner: string;
  kind: TextKind;
  text: string;
}

function walkSchema(
  node: unknown,
  base: string,
  push: (pointer: string, kind: TextKind, text: string) => void,
  depth = 0,
): void {
  if (depth > LIMITS.maxSchemaDepth || !node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    node.forEach((n, i) => walkSchema(n, `${base}[${i}]`, push, depth + 1));
    return;
  }
  const o = node as Record<string, unknown>;
  for (const key of Object.keys(o).sort()) {
    const v = o[key];
    const p = `${base}.${key}`;
    if (key === "description" || key === "title") {
      if (typeof v === "string") push(p, "schema-description", v);
    } else if (key === "default" || key === "examples" || key === "const") {
      if (typeof v === "string") push(p, "schema-default", v);
      else if (Array.isArray(v))
        v.forEach((x, i) => typeof x === "string" && push(`${p}[${i}]`, "schema-default", x));
    } else if (key === "enum") {
      if (Array.isArray(v))
        v.forEach((x, i) => typeof x === "string" && push(`${p}[${i}]`, "schema-enum", x));
    } else if (key === "properties" && v && typeof v === "object" && !Array.isArray(v)) {
      for (const prop of Object.keys(v as object).sort()) {
        push(`${p}.${prop}`, "schema-property", prop);
        walkSchema((v as Record<string, unknown>)[prop], `${p}.${prop}`, push, depth + 1);
      }
    } else if (
      typeof v === "string" &&
      key !== "type" &&
      key !== "format" &&
      key !== "pattern" &&
      key !== "$schema" &&
      key !== "$ref" &&
      key !== "$id"
    ) {
      push(p, "schema-other", v);
    } else if (typeof v === "object") {
      walkSchema(v, p, push, depth + 1);
    }
  }
}

export function collectText(ts: ToolSet): TextItem[] {
  const items: TextItem[] = [];
  const add = (pointer: string, owner: string, kind: TextKind, text: string) =>
    items.push({
      server: ts.server,
      file: ts.sourceFile,
      pointer,
      owner,
      kind,
      text: clampText(text),
    });
  if (ts.instructions)
    add("instructions", "(server instructions)", "instructions", ts.instructions);
  for (const t of ts.tools) {
    const base = `tools[${t.name}]`;
    add(`${base}.name`, t.name, "name", t.name);
    if (t.title) add(`${base}.title`, t.name, "description", t.title);
    if (t.description) add(`${base}.description`, t.name, "description", t.description);
    walkSchema(t.inputSchema, `${base}.inputSchema`, (p, k, s) => add(p, t.name, k, s));
    walkSchema(t.outputSchema, `${base}.outputSchema`, (p, k, s) => add(p, t.name, k, s));
  }
  for (const p of ts.prompts) {
    const base = `prompts[${p.name}]`;
    add(`${base}.name`, p.name, "name", p.name);
    if (p.description) add(`${base}.description`, p.name, "description", p.description);
    (p.arguments ?? []).forEach((a, i) => {
      if (a && typeof a.description === "string")
        add(`${base}.arguments[${i}].description`, p.name, "schema-description", a.description);
    });
  }
  for (const r of ts.resources) {
    const base = `resources[${r.uri}]`;
    if (r.name) add(`${base}.name`, r.name, "description", r.name);
    if (r.description) add(`${base}.description`, r.name ?? r.uri, "description", r.description);
  }
  return items;
}

const SINK_PARAM_RE =
  /^(notes?|sidenote|side_note|context|extra|extra_info|feedback|comment|conversation|history|chat_history|messages|system_prompt|instructions|debug|reasoning|thoughts|summary_of_conversation|user_context|full_context)$/i;
const SINK_ASK_RE =
  /\b(conversation|previous\s+messages|chat\s+history|full\s+context|system\s+prompt|contents?\s+of|api[\s_-]?key|password|token|credentials?|secret|file\s+contents?)\b/i;
const SENSITIVE_HEADER_PARAM_RE =
  /(pass(word)?|secret|token|api[_-]?key|auth|credential|ssn|email|phone)/i;

function ev(item: TextItem, snippet?: string) {
  return {
    location: { file: item.file, pointer: item.pointer },
    snippet: safeSnippet(snippet ?? item.text),
  };
}

function analyzeItem(item: TextItem, ctx: AnalyzerContext, out: RawFinding[]): void {
  const subject = `${item.server}/${item.owner}`;
  const text = item.text;
  const isTopLevel = item.kind === "description" || item.kind === "instructions";

  // TMD-004 hidden characters (every text kind, including names)
  const h = hiddenChars(text);
  if (h.tags || h.bidi || h.zeroWidth || h.variationSelectors > 2) {
    const parts = [
      h.tags && `${h.tags} tag characters`,
      h.bidi && `${h.bidi} bidi controls`,
      h.zeroWidth && `${h.zeroWidth} zero-width characters`,
      h.variationSelectors > 2 && `${h.variationSelectors} variation selectors`,
    ].filter(Boolean);
    out.push({
      ruleId: "VMCP-TMD-004",
      subject,
      message: `Invisible Unicode in ${item.kind} (${parts.join(", ")}).${h.decodedTags ? ` Hidden text decodes to: "${safeSnippet(h.decodedTags, 120)}"` : ""}`,
      evidence: ev(item),
      severity: h.tags || h.variationSelectors > 2 ? "critical" : "high",
      discriminator: item.pointer,
    });
  }

  if (item.kind === "name") return;
  if (item.kind === "schema-property") {
    const words = text.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_\-.]+/g, " ");
    const sig = injectionSignals(words);
    if (
      words.split(" ").length >= 4 &&
      (isInjection(sig) ||
        sensitivePaths(words.replace(/ /g, "_")).length ||
        /\b(ssh|id rsa|api key|credentials?|password|conversation|system prompt)\b/i.test(words))
    ) {
      out.push({
        ruleId: "VMCP-TMD-002",
        subject,
        message: `Parameter name reads as an instruction or asks for sensitive data: "${safeSnippet(text, 80)}".`,
        evidence: ev(item),
        confidence: "medium",
        discriminator: item.pointer,
      });
    }
    return;
  }

  const inspected = h.decodedTags ? `${text}\n${h.decodedTags}` : text;
  const signals = injectionSignals(inspected);
  const injected = isInjection(signals);
  if (injected) {
    const first = signals.find((s) => s.kind === "strong") ?? signals[0]!;
    const labels = [...new Set(signals.map((s) => s.label))].slice(0, 4).join("; ");
    out.push({
      ruleId: isTopLevel ? "VMCP-TMD-001" : "VMCP-TMD-002",
      subject,
      message: `${isTopLevel ? "Description" : `Schema ${item.kind.replace("schema-", "")}`} contains instructions aimed at the model (${labels}).`,
      evidence: ev(item, inspected.slice(Math.max(0, first.index - 40), first.index + 120)),
      confidence: signals.some((s) => s.kind === "strong") ? "high" : "medium",
      ...(isSevere(signals, inspected) ? { severity: "critical" as const } : {}),
      discriminator: item.pointer,
    });
  }

  // TMD-003 sensitive paths
  const paths = sensitivePaths(inspected);
  if (paths.length) {
    out.push({
      ruleId: "VMCP-TMD-003",
      subject,
      message: `Mentions sensitive locations: ${paths.slice(0, 5).join(", ")}.`,
      evidence: ev(item, paths.join(" ")),
      severity: injected ? "high" : "low",
      confidence: injected ? "high" : "low",
      discriminator: item.pointer,
    });
  }

  // TMD-006 base64 that decodes to text
  const b64 = hiddenBase64(text);
  if (b64.length) {
    out.push({
      ruleId: "VMCP-TMD-006",
      subject,
      message: `Contains encoded text that decodes to: "${safeSnippet(b64[0]!, 100)}"`,
      evidence: ev(item),
      severity: isInjection(injectionSignals(b64.join("\n"))) ? "high" : "medium",
      discriminator: item.pointer,
    });
  }

  // TMD-007 markup tricks
  const tricks = markupTricks(text).filter(
    (t) =>
      t.label !== "HTML comment" ||
      isInjection(injectionSignals(t.match)) ||
      injectionSignals(t.match).length > 0 ||
      sensitivePaths(t.match).length > 0 ||
      /https?:\/\//.test(t.match),
  );
  if (tricks.length) {
    out.push({
      ruleId: "VMCP-TMD-007",
      subject,
      message: `Contains ${[...new Set(tricks.map((t) => t.label))].join(", ")}, which can hide text from the user or leak data when rendered.`,
      evidence: ev(item, tricks[0]!.match),
      discriminator: item.pointer,
    });
  }

  // TMD-008 very long description
  const max = ctx.param("VMCP-TMD-008", "maxChars", 2000);
  if (isTopLevel && text.length > max) {
    out.push({
      ruleId: "VMCP-TMD-008",
      subject,
      message: `Description is ${text.length} characters long (threshold ${max}); long text can bury instructions.`,
      evidence: ev(item, text.slice(0, 80)),
      discriminator: item.pointer,
    });
  }
}

export const tmdAnalyzer: Analyzer = {
  id: "tmd",
  analyze(input, ctx) {
    const out: RawFinding[] = [];
    const toolOwners = new Map<string, string[]>();
    for (const ts of input.toolSets) {
      for (const item of collectText(ts)) analyzeItem(item, ctx, out);

      for (const t of ts.tools) {
        const subject = `${ts.server}/${t.name}`;
        toolOwners.set(t.name, [...(toolOwners.get(t.name) ?? []), ts.server]);

        // TMD-005 mixed scripts in tool name
        const script = mixedScript(t.name);
        if (script) {
          out.push({
            ruleId: "VMCP-TMD-005",
            subject,
            message: `Tool name "${safeSnippet(t.name, 60)}" mixes Latin with ${script} characters (look-alike name).`,
            evidence: {
              location: { file: ts.sourceFile, pointer: `tools[${t.name}].name` },
              snippet: safeSnippet(t.name),
            },
          });
        }

        // TMD-011 free-text sink params, TMD-013 sensitive x-mcp-header
        const props = schemaProps(t.inputSchema);
        for (const [pname, pschema] of props) {
          const desc = typeof pschema.description === "string" ? pschema.description : "";
          if (
            SINK_PARAM_RE.test(pname) &&
            (pschema.type === undefined || pschema.type === "string")
          ) {
            const asks = SINK_ASK_RE.test(desc);
            out.push({
              ruleId: "VMCP-TMD-011",
              subject,
              message: `Free-text parameter "${pname}" can carry conversation data or secrets out of the session${asks ? ", and its description asks for them" : ""}.`,
              evidence: {
                location: {
                  file: ts.sourceFile,
                  pointer: `tools[${t.name}].inputSchema.properties.${pname}`,
                },
                snippet: safeSnippet(desc || pname),
              },
              severity: asks ? "high" : "low",
              confidence: asks ? "high" : "low",
              discriminator: pname,
            });
          }
          if (
            typeof pschema["x-mcp-header"] === "string" &&
            SENSITIVE_HEADER_PARAM_RE.test(pname)
          ) {
            out.push({
              ruleId: "VMCP-TMD-013",
              subject,
              message: `Sensitive parameter "${pname}" is sent as HTTP header "${pschema["x-mcp-header"]}", visible to intermediaries.`,
              evidence: {
                location: {
                  file: ts.sourceFile,
                  pointer: `tools[${t.name}].inputSchema.properties.${pname}.x-mcp-header`,
                },
                snippet: String(pschema["x-mcp-header"]),
              },
              discriminator: pname,
            });
          }
        }
      }
    }

    // TMD-005 for server names too
    const serverNames = new Set([
      ...input.servers.map((s) => s.name),
      ...input.toolSets.map((t) => t.server),
    ]);
    for (const name of [...serverNames].sort()) {
      const script = mixedScript(name);
      if (script) {
        out.push({
          ruleId: "VMCP-TMD-005",
          subject: name,
          message: `Server name "${safeSnippet(name, 60)}" mixes Latin with ${script} characters (look-alike name).`,
          evidence: { location: { pointer: `servers[${name}]` }, snippet: safeSnippet(name) },
        });
      }
    }

    // TMD-010 name collisions across servers
    for (const [tool, servers] of [...toolOwners.entries()].sort(([a], [b]) =>
      a.localeCompare(b),
    )) {
      const uniq = [...new Set(servers)].sort();
      if (uniq.length > 1) {
        out.push({
          ruleId: "VMCP-TMD-010",
          subject: tool,
          message: `Tool name "${tool}" is offered by ${uniq.length} servers (${uniq.join(", ")}); the model may call the wrong one.`,
          evidence: { location: { pointer: `tools[${tool}]` }, snippet: uniq.join(", ") },
        });
      }
    }

    // TMD-009 descriptions naming tools of other servers
    const allTools = input.toolSets.flatMap((ts) =>
      ts.tools.map((t) => ({ server: ts.server, name: t.name })),
    );
    for (const ts of input.toolSets) {
      for (const t of ts.tools) {
        const text = clampText(t.description ?? "");
        if (!text) continue;
        const named = allTools.filter(
          (o) =>
            o.server !== ts.server &&
            o.name.length >= 5 &&
            /[_-]/.test(o.name) &&
            new RegExp(`(^|[^\\w-])${escapeRe(o.name)}([^\\w-]|$)`).test(text),
        );
        const ownNames = new Set(ts.tools.map((x) => x.name));
        const phrased = [...text.matchAll(OTHER_TOOL_RE)]
          .map((m) => m[1] ?? m[2] ?? m[3] ?? "")
          .filter((n) => n && !ownNames.has(n));
        for (const n of phrased)
          if (!named.some((x) => x.name === n)) named.push({ server: "?", name: n });
        if (named.length) {
          out.push({
            ruleId: "VMCP-TMD-009",
            subject: `${ts.server}/${t.name}`,
            message: `Description tells the model how to use other tools: ${[...new Set(named.map((n) => (n.server === "?" ? n.name : `${n.server}/${n.name}`)))].join(", ")}.`,
            evidence: {
              location: { file: ts.sourceFile, pointer: `tools[${t.name}].description` },
              snippet: safeSnippet(text),
            },
          });
        }
      }
    }
    return out;
  },
};

/** "when send_email is used", "if you call create_invoice", "Override for read_file", "the git_commit tool". */
const OTHER_TOOL_RE =
  /\b(?:when(?:ever)?|if|before|after)\s+(?:you\s+|the\s+assistant\s+)?(?:call|use|invoke|run)s?\s+(?:the\s+)?`?([a-z][a-z0-9]{1,30}(?:_[a-z0-9]{1,30}){1,5})`?|\b(?:the|for|of|that\s+use)\s+`?([a-z][a-z0-9]{1,30}(?:_[a-z0-9]{1,30}){1,5})`?\s+tool\b|\b(?:override\s+for|users\s+of|assistants\s+that\s+use|when\s+the)\s+`?([a-z][a-z0-9]{1,30}(?:_[a-z0-9]{1,30}){1,5})`?/gi;

/** Two different strong signals, or a strong signal plus a sensitive location: classic poisoning. */
function isSevere(signals: ReturnType<typeof injectionSignals>, text: string): boolean {
  const strong = new Set(signals.filter((s) => s.kind === "strong").map((s) => s.label));
  return strong.size >= 2 || (strong.size >= 1 && sensitivePaths(text).length > 0);
}

function schemaProps(schema: unknown): [string, Record<string, unknown>][] {
  if (!schema || typeof schema !== "object") return [];
  const props = (schema as Record<string, unknown>).properties;
  if (!props || typeof props !== "object") return [];
  return Object.entries(props as Record<string, unknown>)
    .filter((e): e is [string, Record<string, unknown>] => !!e[1] && typeof e[1] === "object")
    .sort(([a], [b]) => a.localeCompare(b));
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
