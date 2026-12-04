import type { Analyzer, ServerEntry, ToolSet } from "../core/model.js";
import type { Confidence, RawFinding } from "../core/types.js";

/**
 * Toxic-flow ("lethal trifecta") analysis across one configuration:
 *   P private data  +  U untrusted content  +  E external action / exfiltration channel.
 * Capabilities come from tool names and descriptions when tool lists exist, otherwise from
 * well-known server/package names (lower confidence).
 */
export type Leg = "P" | "U" | "E";
export const LEG_NAME: Record<Leg, string> = {
  P: "private data",
  U: "untrusted content",
  E: "external action",
};

function words(s: string): string[] {
  return s
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

const TOOL_RULES: { leg: Leg; any: string[][] }[] = [
  {
    leg: "U",
    any: [
      ["fetch"],
      ["browse"],
      ["navigate"],
      ["scrape"],
      ["crawl"],
      ["web", "search"],
      ["search", "web"],
      ["url"],
      ["rss"],
      ["read", "email"],
      ["get", "email"],
      ["list", "emails"],
      ["search", "emails"],
      ["issue"],
      ["issues"],
      ["comments"],
      ["pull", "request"],
      ["read", "messages"],
      ["get", "messages"],
      ["channel", "history"],
      ["tweet"],
      ["reddit"],
      ["webpage"],
      ["html"],
    ],
  },
  {
    leg: "P",
    any: [
      ["read", "file"],
      ["read", "text", "file"],
      ["get", "file"],
      ["list", "directory"],
      ["search", "files"],
      ["query"],
      ["sql"],
      ["database"],
      ["read", "email"],
      ["get", "email"],
      ["search", "emails"],
      ["drive"],
      ["document"],
      ["notes"],
      ["calendar"],
      ["contacts"],
      ["secret"],
      ["password"],
      ["credential"],
      ["private"],
      ["repository"],
      ["read", "resource"],
    ],
  },
  {
    leg: "E",
    any: [
      ["send"],
      ["post"],
      ["publish"],
      ["upload"],
      ["webhook"],
      ["create", "issue"],
      ["create", "comment"],
      ["add", "comment"],
      ["create", "pull"],
      ["push"],
      ["execute"],
      ["exec"],
      ["run", "command"],
      ["shell"],
      ["terminal"],
      ["http", "request"],
      ["write", "file"],
      ["navigate"],
      ["fetch"],
      ["share"],
      ["invite"],
      ["transfer"],
    ],
  },
];

function legsFromTools(ts: ToolSet): Map<Leg, string[]> {
  const m = new Map<Leg, string[]>();
  for (const t of ts.tools) {
    const w = new Set(words(t.name));
    for (const r of TOOL_RULES) {
      if (r.any.some((combo) => combo.every((x) => w.has(x))))
        m.set(r.leg, [...(m.get(r.leg) ?? []), t.name]);
    }
  }
  return m;
}

/** Package/server name hints. Each entry: substring -> legs. */
const NAME_HINTS: [RegExp, Leg[]][] = [
  [/server-filesystem|\bfilesystem\b|\bfs\b/, ["P"]],
  [/\bfetch\b|server-fetch|web-?search|brave-search|tavily|exa\b|firecrawl|scrape/, ["U", "E"]],
  [/puppeteer|playwright|browser|chrome-devtools/, ["U", "E"]],
  [/github|gitlab|bitbucket|jira|linear/, ["P", "U", "E"]],
  [/slack|discord|teams|telegram|whatsapp/, ["P", "U", "E"]],
  [/gmail|outlook|email|imap|smtp/, ["P", "U", "E"]],
  [/gdrive|google-drive|onedrive|dropbox|notion|confluence|obsidian/, ["P", "U"]],
  [/postgres|mysql|sqlite|mongo|redis|supabase|database|bigquery|snowflake/, ["P"]],
  [/desktop-commander|shell|terminal|exec|ssh|kubernetes|docker\b/, ["P", "E"]],
];

function legsFromName(s: ServerEntry): Leg[] {
  const hay = [s.name, s.command ?? "", ...s.args, s.url ?? ""].join(" ").toLowerCase();
  const legs = new Set<Leg>();
  for (const [re, ls] of NAME_HINTS) if (re.test(hay)) ls.forEach((l) => legs.add(l));
  return [...legs];
}

interface ServerLegs {
  server: string;
  legs: Map<Leg, string>;
  confidence: Confidence;
}

export const flwAnalyzer: Analyzer = {
  id: "flw",
  analyze(input) {
    const per = new Map<string, ServerLegs>();
    for (const ts of input.toolSets) {
      const m = legsFromTools(ts);
      const legs = new Map<Leg, string>();
      for (const [leg, tools] of m)
        legs.set(leg, `tools ${[...new Set(tools)].slice(0, 3).join(", ")}`);
      if (legs.size) per.set(ts.server, { server: ts.server, legs, confidence: "medium" });
    }
    for (const s of input.servers) {
      if (s.disabled || per.has(s.name)) continue;
      const ls = legsFromName(s);
      if (ls.length)
        per.set(s.name, {
          server: s.name,
          legs: new Map(ls.map((l) => [l, "server name/package"])),
          confidence: "low",
        });
    }
    const out: RawFinding[] = [];
    const servers = [...per.values()].sort((a, b) => a.server.localeCompare(b.server));

    for (const s of servers) {
      if (s.legs.size === 3) {
        out.push({
          ruleId: "VMCP-FLW-002",
          subject: s.server,
          message: `"${s.server}" alone gives the agent private data, untrusted content and an external action. Injected content can make it leak data.`,
          evidence: { location: { pointer: `servers[${s.server}]` }, snippet: describe(s) },
          confidence: s.confidence,
        });
      }
    }

    const providers: Record<Leg, ServerLegs[]> = { P: [], U: [], E: [] };
    for (const s of servers) for (const leg of s.legs.keys()) providers[leg].push(s);
    const multi = servers.filter((s) => s.legs.size < 3);
    const coveredByMulti = (["P", "U", "E"] as Leg[]).every((l) => providers[l].length > 0);
    const involved = servers.filter((s) => s.legs.size > 0);
    if (coveredByMulti && involved.length > 1 && multi.length > 0) {
      const conf: Confidence = involved.every((s) => s.confidence === "medium") ? "medium" : "low";
      const legsText = (["P", "U", "E"] as Leg[])
        .map((l) => `${LEG_NAME[l]}: ${providers[l].map((s) => s.server).join(", ")}`)
        .join("; ");
      out.push({
        ruleId: "VMCP-FLW-001",
        subject: involved.map((s) => s.server).join("+"),
        message: `Together these servers form a toxic flow in one agent session. ${legsText}.`,
        evidence: { location: { pointer: "servers" }, snippet: legsText },
        confidence: conf,
      });
    }
    return out;
  },
};

function describe(s: ServerLegs): string {
  return [...s.legs.entries()].map(([l, why]) => `${LEG_NAME[l]} (${why})`).join("; ");
}
