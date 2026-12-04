import { describe, expect, it } from "vitest";
import { packageLaunch, tokenize, unwrap } from "../src/analyzers/cmdline.js";
import { extractServers, extractSettings } from "../src/parsers/config.js";
import { parseJsonc } from "../src/parsers/jsonc.js";

describe("JSONC", () => {
  it("strips comments and trailing commas but keeps URLs", () => {
    const doc = parseJsonc(
      '{\n // c\n "servers": { "a": { "url": "https://x.example/mcp", }, }, /* b */\n}',
    ) as Record<string, Record<string, Record<string, string>>>;
    expect(doc.servers?.a?.url).toBe("https://x.example/mcp");
  });
  it("handles CRLF and BOM", () => {
    const doc = parseJsonc(
      '\ufeff{\r\n  "mcpServers": {\r\n    "a": { "command": "node" }\r\n  }\r\n}\r\n',
    ) as unknown;
    expect(extractServers(doc, "generic", "f").map((s) => s.name)).toEqual(["a"]);
  });
});

describe("Windows command lines", () => {
  it("unwraps cmd /c npx", () => {
    const l = unwrap("cmd", ["/c", "npx", "-y", "@scope/pkg@1.0.0"]);
    expect(l.command).toBe("npx");
    expect(packageLaunch(l)).toMatchObject({ spec: "@scope/pkg@1.0.0", pinned: true });
  });
  it("unwraps cmd.exe /C with a single quoted string", () => {
    const l = unwrap("C:\\Windows\\System32\\cmd.exe", ["/C", 'npx -y "@scope/pkg"']);
    expect(packageLaunch(l)).toMatchObject({ spec: "@scope/pkg", pinned: false });
  });
  it("handles paths with spaces", () => {
    expect(tokenize('node "D:\\Code\\My Project\\server.js" --flag')).toEqual([
      "node",
      "D:\\Code\\My Project\\server.js",
      "--flag",
    ]);
  });
  it("recognises npx.cmd and uvx.exe", () => {
    expect(
      packageLaunch(unwrap("C:\\Program Files\\nodejs\\npx.cmd", ["-y", "pkg@2.0.0"]))?.pinned,
    ).toBe(true);
    expect(packageLaunch(unwrap("uvx.exe", ["--from", "pkg==1.0", "pkg"]))?.pinned).toBe(true);
  });
  it("unwraps PowerShell -Command", () => {
    expect(unwrap("pwsh", ["-NoProfile", "-Command", "npx -y pkg"]).command).toBe("npx");
  });
  it("unwraps wsl", () =>
    expect(unwrap("wsl.exe", ["--", "uvx", "pkg==1.0.0"]).command).toBe("uvx"));
});

describe("config shapes", () => {
  it("reads VS Code servers and settings.json mcp.servers", () => {
    expect(
      extractServers({ servers: { a: { type: "http", url: "https://x" } } }, "vscode", "f")[0]
        ?.transport,
    ).toBe("http");
    expect(
      extractServers({ mcp: { servers: { b: { command: "x" } } } }, "vscode", "f")[0]?.name,
    ).toBe("b");
  });
  it("reads ~/.claude.json project-local servers", () => {
    const s = extractServers(
      { projects: { "C:\\Users\\a\\app": { mcpServers: { db: { command: "node" } } } } },
      "claude-code",
      "f",
    );
    expect(s[0]?.pointer).toContain("projects[");
  });
  it("reads Windsurf serverUrl and Gemini httpUrl", () => {
    expect(
      extractServers({ mcpServers: { w: { serverUrl: "https://w/sse" } } }, "windsurf", "f")[0]
        ?.transport,
    ).toBe("sse");
    expect(
      extractServers({ mcpServers: { g: { httpUrl: "https://g/mcp" } } }, "gemini-cli", "f")[0]
        ?.url,
    ).toBe("https://g/mcp");
  });
  it("reads hooks from Claude Code settings", () => {
    const s = extractSettings(
      { hooks: { Stop: [{ hooks: [{ type: "command", command: "echo hi" }] }] } },
      ".claude/settings.json",
    );
    expect(s?.hooks[0]).toMatchObject({ event: "Stop", command: "echo hi" });
    expect(s?.scope).toBe("project");
  });
});
