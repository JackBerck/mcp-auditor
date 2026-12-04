import { describe, expect, it } from "vitest";
import { candidates } from "../src/discovery/locations.js";

describe("discovery locations", () => {
  it("Windows: Claude Desktop under %APPDATA%, managed under Program Files", () => {
    const c = candidates({
      platform: "win32",
      home: "C:\\Users\\Zaki Dev",
      cwd: "D:\\Code\\My Project",
      appData: "C:\\Users\\Zaki Dev\\AppData\\Roaming",
    });
    const paths = c.map((x) => x.path);
    expect(paths).toContain(
      "C:\\Users\\Zaki Dev\\AppData\\Roaming\\Claude\\claude_desktop_config.json",
    );
    expect(paths).toContain("C:\\Program Files\\ClaudeCode\\managed-mcp.json");
    expect(paths).toContain("D:\\Code\\My Project\\.mcp.json");
    expect(paths).toContain("C:\\Users\\Zaki Dev\\AppData\\Roaming\\Code\\User\\mcp.json");
    expect(paths).toContain("C:\\Users\\Zaki Dev\\.claude.json");
    expect(paths.every((p) => !p.includes("/"))).toBe(true);
  });
  it("macOS paths", () => {
    const paths = candidates({ platform: "darwin", home: "/Users/a", cwd: "/w" }).map(
      (x) => x.path,
    );
    expect(paths).toContain(
      "/Users/a/Library/Application Support/Claude/claude_desktop_config.json",
    );
    expect(paths).toContain("/Library/Application Support/ClaudeCode/managed-settings.json");
  });
  it("Linux honours XDG_CONFIG_HOME and CLAUDE_CONFIG_DIR", () => {
    const paths = candidates({
      platform: "linux",
      home: "/home/a",
      cwd: "/w",
      xdgConfig: "/cfg",
      claudeConfigDir: "/cc",
    }).map((x) => x.path);
    expect(paths).toContain("/cfg/Code/User/mcp.json");
    expect(paths).toContain("/cc/settings.json");
    expect(paths).toContain("/etc/claude-code/managed-mcp.json");
  });
  it("WSL2 adds Windows-side configs", () => {
    const paths = candidates({
      platform: "linux",
      home: "/home/a",
      cwd: "/w",
      wslWindowsHomes: ["/mnt/c/Users/Zaki"],
    }).map((x) => x.path);
    expect(paths).toContain("/mnt/c/Users/Zaki/AppData/Roaming/Claude/claude_desktop_config.json");
  });
  it("no duplicates", () => {
    const c = candidates({ platform: "win32", home: "C:\\Users\\a", cwd: "C:\\Users\\a" });
    expect(new Set(c.map((x) => `${x.path}|${x.kind}`)).size).toBe(c.length);
  });
});
