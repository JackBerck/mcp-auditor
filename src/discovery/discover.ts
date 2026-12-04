import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ScanInput } from "../core/model.js";
import { emptyInput } from "../core/model.js";
import { displayPath, isFile, loadFile } from "../sources/local.js";
import { candidates, type Candidate, type DiscoveryEnv, type Platform } from "./locations.js";

export async function detectWslWindowsHomes(): Promise<string[]> {
  if (process.platform !== "linux" || !/microsoft/i.test(os.release())) return [];
  const users = "/mnt/c/Users";
  const names = await fs.readdir(users).catch(() => [] as string[]);
  return names
    .filter(
      (n) =>
        !["Public", "Default", "Default User", "All Users"].includes(n) &&
        !n.startsWith("desktop.ini"),
    )
    .slice(0, 20)
    .map((n) => path.posix.join(users, n));
}

export async function currentEnv(cwd = process.cwd()): Promise<DiscoveryEnv> {
  const env: DiscoveryEnv = {
    platform: (["win32", "darwin"].includes(process.platform)
      ? process.platform
      : "linux") as Platform,
    home: os.homedir(),
    cwd,
  };
  if (process.env.APPDATA) env.appData = process.env.APPDATA;
  if (process.env.ProgramFiles) env.programFiles = process.env.ProgramFiles;
  if (process.env.ProgramData) env.programData = process.env.ProgramData;
  if (process.env.XDG_CONFIG_HOME) env.xdgConfig = process.env.XDG_CONFIG_HOME;
  if (process.env.CLAUDE_CONFIG_DIR) env.claudeConfigDir = process.env.CLAUDE_CONFIG_DIR;
  const wsl = await detectWslWindowsHomes();
  if (wsl.length) env.wslWindowsHomes = wsl;
  return env;
}

export interface Found extends Candidate {
  display: string;
}

export async function findExisting(env: DiscoveryEnv): Promise<Found[]> {
  const out: Found[] = [];
  for (const c of candidates(env)) {
    if (await isFile(c.path)) out.push({ ...c, display: displayPath(c.path) });
  }
  return out;
}

/** Load every discovered config into one scan input. Reads files only; connects to nothing. */
export async function loadDiscovered(found: Found[]): Promise<ScanInput> {
  const input = emptyInput("this machine (discovered configs)");
  for (const f of found) await loadFile(f.path, input, undefined, f.client);
  if (!found.length)
    input.gaps.push({ subject: "discovery", reason: "no known MCP client config files found" });
  for (const ts of input.servers) {
    if (ts.transport === "stdio" || ts.transport === "http" || ts.transport === "sse") {
      input.gaps.push({
        subject: ts.name,
        reason:
          "tool metadata not fetched (config-only scan); use a saved tools list or `vouchmcp lock`",
      });
    }
  }
  return input;
}
