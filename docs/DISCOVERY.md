# Discovery: where vouchmcp looks

Code: `src/discovery/locations.ts`. `vouchmcp discover` only checks whether these files exist. `--scan` reads them. Nothing is executed or contacted.

"Verified" means a primary source was read on 2026-12-04 and is linked here. "Unverified" means the path is common knowledge but the vendor docs host was blocked from the build environment. Unverified paths must be confirmed on a real machine before 0.1.0.

| Client | Scope | Windows | macOS | Linux | Verified |
|---|---|---|---|---|---|
| Claude Desktop | user | `%APPDATA%\Claude\claude_desktop_config.json` | `~/Library/Application Support/Claude/claude_desktop_config.json` | `~/.config/Claude/claude_desktop_config.json` | Unverified. The file name is confirmed by https://code.claude.com/docs/en/desktop; the folders are not. |
| Claude Code | user and local MCP | `%USERPROFILE%\.claude.json` | `~/.claude.json` | same | Verified: https://code.claude.com/docs/en/mcp |
| Claude Code | project MCP | `<project>\.mcp.json` | same | same | Verified (same page) |
| Claude Code | settings | `%USERPROFILE%\.claude\settings.json`, `<project>\.claude\settings.json`, `<project>\.claude\settings.local.json` | same | same | Verified: https://code.claude.com/docs/en/settings (on Windows `~/.claude` is `%USERPROFILE%\.claude`) |
| Claude Code | managed | `C:\Program Files\ClaudeCode\managed-mcp.json`, `C:\Program Files\ClaudeCode\managed-settings.json`, `C:\ProgramData\ClaudeCode\managed-settings.json` | `/Library/Application Support/ClaudeCode/…` | `/etc/claude-code/…` | Verified: https://code.claude.com/docs/en/managed-mcp, https://code.claude.com/docs/en/managed-settings |
| Claude Code | override | `CLAUDE_CONFIG_DIR` | same | same | Verified (settings page) |
| Cursor | user, project | `~\.cursor\mcp.json`, `<project>\.cursor\mcp.json` | same | same | Unverified |
| VS Code (+ Insiders, VSCodium) | user | `%APPDATA%\Code\User\mcp.json`, `settings.json` (`mcp.servers`) | `~/Library/Application Support/Code/User/…` | `~/.config/Code/User/…` | Unverified |
| VS Code | workspace | `<project>\.vscode\mcp.json` (`servers`, `inputs`) | same | same | Unverified |
| Cline | user | `<VS Code user dir>\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json` | same | same | Unverified |
| Windsurf | user | `~\.codeium\windsurf\mcp_config.json` | same | same | Partly: the path appears in the cisco-ai-defense/mcp-scanner README |
| Gemini CLI | user, project | `~\.gemini\settings.json`, `<project>\.gemini\settings.json` (`mcpServers`) | same | same | Verified: google-gemini/gemini-cli `docs/tools/mcp-server.md` |

## WSL2

When vouchmcp runs inside WSL2 (kernel release contains "microsoft"), it also checks the Windows-side files under `/mnt/c/Users/<name>/` for Claude Desktop, Claude Code, Cursor and VS Code. This lists at most 20 user folders. From native Windows, WSL home folders are not scanned yet.

## Windows command lines

`cmd /c npx …`, `cmd.exe /C "npx …"`, `powershell -Command …`, `pwsh -Command …` and `wsl -- …` are unwrapped one level before rules run. `npx.cmd` and `uvx.exe` are recognised. Paths with spaces in quotes are handled. Tests: `test/parsing.test.ts`, `test/discovery.test.ts`.

## Testing

Windows behaviour is covered by unit tests using `path.win32`. The full test suite passes in CI on `windows-latest`, `macos-latest` and `ubuntu-latest` with Node 20 and 22. Discovery has not yet been checked against real client installs on a real machine; reports are welcome.
