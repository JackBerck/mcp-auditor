import path from "node:path";

/**
 * Known config locations per client and OS. Pure data + a pure function, so tests can
 * run every OS on any OS. `verified` records whether a primary source was read; see
 * docs/DISCOVERY.md for the sources.
 */
export type Platform = "win32" | "darwin" | "linux";

export interface DiscoveryEnv {
  platform: Platform;
  home: string;
  cwd: string;
  /** %APPDATA% on Windows. */
  appData?: string;
  /** %ProgramFiles% on Windows. */
  programFiles?: string;
  /** %ProgramData% on Windows. */
  programData?: string;
  /** XDG_CONFIG_HOME on Linux. */
  xdgConfig?: string;
  /** CLAUDE_CONFIG_DIR override for Claude Code. */
  claudeConfigDir?: string;
  /** Windows user profile dirs visible from WSL, e.g. /mnt/c/Users/alice. */
  wslWindowsHomes?: string[];
}

export type Kind = "mcp" | "settings";

export interface Candidate {
  client: string;
  scope: "user" | "project" | "local" | "managed";
  kind: Kind;
  path: string;
  verified: boolean;
}

function pathApi(platform: Platform): path.PlatformPath {
  return platform === "win32" ? path.win32 : path.posix;
}

function vscodeUserDirs(env: DiscoveryEnv): string[] {
  const p = pathApi(env.platform);
  const names = ["Code", "Code - Insiders", "VSCodium", "Cursor"];
  if (env.platform === "win32") {
    const base = env.appData ?? p.join(env.home, "AppData", "Roaming");
    return names.map((n) => p.join(base, n, "User"));
  }
  if (env.platform === "darwin")
    return names.map((n) => p.join(env.home, "Library", "Application Support", n, "User"));
  const base = env.xdgConfig ?? p.join(env.home, ".config");
  return names.map((n) => p.join(base, n, "User"));
}

export function candidates(env: DiscoveryEnv): Candidate[] {
  const p = pathApi(env.platform);
  const out: Candidate[] = [];
  const add = (
    client: string,
    scope: Candidate["scope"],
    kind: Kind,
    file: string,
    verified: boolean,
  ) => out.push({ client, scope, kind, path: file, verified });

  // Claude Desktop
  if (env.platform === "win32") {
    add(
      "claude-desktop",
      "user",
      "mcp",
      p.join(
        env.appData ?? p.join(env.home, "AppData", "Roaming"),
        "Claude",
        "claude_desktop_config.json",
      ),
      false,
    );
  } else if (env.platform === "darwin") {
    add(
      "claude-desktop",
      "user",
      "mcp",
      p.join(env.home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      false,
    );
  } else {
    add(
      "claude-desktop",
      "user",
      "mcp",
      p.join(env.xdgConfig ?? p.join(env.home, ".config"), "Claude", "claude_desktop_config.json"),
      false,
    );
  }

  // Claude Code (https://code.claude.com/docs/en/mcp, /settings, /managed-mcp)
  const claudeHome = env.claudeConfigDir ?? p.join(env.home, ".claude");
  add(
    "claude-code",
    "user",
    "mcp",
    env.claudeConfigDir
      ? p.join(env.claudeConfigDir, ".claude.json")
      : p.join(env.home, ".claude.json"),
    true,
  );
  add("claude-code", "user", "settings", p.join(claudeHome, "settings.json"), true);
  add("claude-code", "project", "mcp", p.join(env.cwd, ".mcp.json"), true);
  add("claude-code", "project", "settings", p.join(env.cwd, ".claude", "settings.json"), true);
  add("claude-code", "local", "settings", p.join(env.cwd, ".claude", "settings.local.json"), true);
  if (env.platform === "win32") {
    const pf = env.programFiles ?? "C:\\Program Files";
    add("claude-code", "managed", "mcp", p.join(pf, "ClaudeCode", "managed-mcp.json"), true);
    add(
      "claude-code",
      "managed",
      "settings",
      p.join(pf, "ClaudeCode", "managed-settings.json"),
      true,
    );
    add(
      "claude-code",
      "managed",
      "settings",
      p.join(env.programData ?? "C:\\ProgramData", "ClaudeCode", "managed-settings.json"),
      true,
    );
  } else if (env.platform === "darwin") {
    add(
      "claude-code",
      "managed",
      "mcp",
      "/Library/Application Support/ClaudeCode/managed-mcp.json",
      true,
    );
    add(
      "claude-code",
      "managed",
      "settings",
      "/Library/Application Support/ClaudeCode/managed-settings.json",
      true,
    );
  } else {
    add("claude-code", "managed", "mcp", "/etc/claude-code/managed-mcp.json", true);
    add("claude-code", "managed", "settings", "/etc/claude-code/managed-settings.json", true);
  }

  // Cursor
  add("cursor", "user", "mcp", p.join(env.home, ".cursor", "mcp.json"), false);
  add("cursor", "project", "mcp", p.join(env.cwd, ".cursor", "mcp.json"), false);

  // VS Code family (user mcp.json, user settings.json "mcp" key, workspace .vscode/mcp.json) and Cline
  for (const dir of vscodeUserDirs(env)) {
    const client = dir.includes("Cursor") ? "cursor" : "vscode";
    add(client, "user", "mcp", p.join(dir, "mcp.json"), false);
    add(client, "user", "mcp", p.join(dir, "settings.json"), false);
    add(
      "cline",
      "user",
      "mcp",
      p.join(dir, "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
      false,
    );
  }
  add("vscode", "project", "mcp", p.join(env.cwd, ".vscode", "mcp.json"), false);

  // Windsurf (path also shown in the cisco-ai-defense/mcp-scanner README)
  add(
    "windsurf",
    "user",
    "mcp",
    p.join(env.home, ".codeium", "windsurf", "mcp_config.json"),
    false,
  );

  // Gemini CLI (settings.json "mcpServers", per google-gemini/gemini-cli docs/tools/mcp-server.md)
  add("gemini-cli", "user", "mcp", p.join(env.home, ".gemini", "settings.json"), true);
  add("gemini-cli", "project", "mcp", p.join(env.cwd, ".gemini", "settings.json"), true);

  // Windows-side configs seen from inside WSL2
  for (const winHome of env.wslWindowsHomes ?? []) {
    const pp = path.posix;
    add(
      "claude-desktop",
      "user",
      "mcp",
      pp.join(winHome, "AppData", "Roaming", "Claude", "claude_desktop_config.json"),
      false,
    );
    add("claude-code", "user", "mcp", pp.join(winHome, ".claude.json"), true);
    add("cursor", "user", "mcp", pp.join(winHome, ".cursor", "mcp.json"), false);
    add(
      "vscode",
      "user",
      "mcp",
      pp.join(winHome, "AppData", "Roaming", "Code", "User", "mcp.json"),
      false,
    );
  }

  // de-duplicate, keep first
  const seen = new Set<string>();
  return out.filter((c) => {
    const key = `${c.path}|${c.kind}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
