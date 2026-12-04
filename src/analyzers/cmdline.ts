/** Helpers to understand launch commands across Windows, macOS and Linux. */

export function baseCommand(cmd: string): string {
  const last = cmd.replace(/\\/g, "/").split("/").pop() ?? cmd;
  return last.toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, "");
}

/** Shell-like split. Handles "double" and 'single' quotes. Bounded by input length. */
export function tokenize(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: '"' | "'" | null = null;
  let has = false;
  const s = line.length > 10_000 ? line.slice(0, 10_000) : line;
  for (const ch of s) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      has = true;
    } else if (/\s/.test(ch)) {
      if (cur || has) out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += ch;
    }
  }
  if (cur || has) out.push(cur);
  return out;
}

export const SHELLS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "cmd",
  "powershell",
  "pwsh",
  "wsl",
]);

export interface Launch {
  /** Command after unwrapping shell wrappers. */
  command: string;
  args: string[];
  /** Set when a shell wrapper was removed. */
  shell?: string;
  /** Raw script string passed to the shell (for -c / /c forms). */
  script?: string;
}

/** Unwrap `cmd /c x`, `sh -c "x"`, `powershell -Command x`, `wsl x`. One level only. */
export function unwrap(command: string, args: string[]): Launch {
  const base = baseCommand(command);
  if (base === "cmd") {
    const i = args.findIndex((a) => /^\/[ck]$/i.test(a));
    if (i >= 0) {
      const rest = args.slice(i + 1);
      const script = rest.join(" ");
      const toks = rest.length === 1 ? tokenize(rest[0]!) : rest;
      return { command: toks[0] ?? "", args: toks.slice(1), shell: "cmd", script };
    }
  }
  if (["sh", "bash", "zsh", "dash"].includes(base)) {
    const i = args.findIndex((a) => a === "-c" || a === "-lc" || a === "-ic");
    if (i >= 0 && args[i + 1] !== undefined) {
      const script = args[i + 1]!;
      const toks = tokenize(script);
      return { command: toks[0] ?? "", args: toks.slice(1), shell: base, script };
    }
  }
  if (base === "powershell" || base === "pwsh") {
    const i = args.findIndex((a) => /^-(c|command)$/i.test(a));
    if (i >= 0) {
      const script = args.slice(i + 1).join(" ");
      const toks = tokenize(script);
      return { command: toks[0] ?? "", args: toks.slice(1), shell: base, script };
    }
  }
  if (base === "wsl" && args.length) {
    const rest = args[0] === "--" || args[0] === "-e" ? args.slice(1) : args;
    return { command: rest[0] ?? "", args: rest.slice(1), shell: "wsl" };
  }
  return { command, args };
}

/** Characters that make a shell script more than a single plain command. */
export const SHELL_META_RE = /[|;&`<>]|\$\(/;

export interface PackageLaunch {
  ecosystem: "npm" | "pypi";
  runner: string;
  spec: string;
  /** Exact version when pinned. */
  version?: string;
  pinned: boolean;
}

const NPM_RUNNERS = new Set(["npx", "bunx", "pnpx"]);

/** Find the package a runner like npx/uvx/pipx would download and execute. */
export function packageLaunch(l: Launch): PackageLaunch | undefined {
  const base = baseCommand(l.command);
  let args = l.args;
  let runner = base;
  if (
    (base === "pnpm" || base === "yarn" || base === "bun") &&
    (args[0] === "dlx" || args[0] === "x")
  ) {
    runner = `${base} ${args[0]}`;
    args = args.slice(1);
  } else if (base === "pipx" && args[0] === "run") {
    runner = "pipx run";
    args = args.slice(1);
  } else if (base === "npm" && (args[0] === "exec" || args[0] === "x")) {
    runner = "npm exec";
    args = args.slice(1);
  } else if (!NPM_RUNNERS.has(base) && base !== "uvx") {
    return undefined;
  }
  const ecosystem: PackageLaunch["ecosystem"] =
    runner === "uvx" || runner === "pipx run" ? "pypi" : "npm";
  let spec: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const eq = a.match(/^--(?:package|from|spec)=(.+)$/);
    if (eq) {
      spec = eq[1];
      break;
    }
    if (a === "-p" || a === "--package" || a === "--from" || a === "--spec") {
      spec = args[i + 1];
      break;
    }
    if (a === "--") continue;
    if (a.startsWith("-")) {
      // flags with a value we know about
      if (
        ["--python", "--with", "--index-url", "--registry", "--cache", "--userconfig"].includes(a)
      )
        i++;
      continue;
    }
    spec = a;
    break;
  }
  if (!spec || /^(\.|\/|[A-Za-z]:[\\/]|~)/.test(spec) || /^(https?|git\+|file:)/.test(spec))
    return undefined;
  return { ecosystem, runner, spec, ...parseVersion(spec, ecosystem) };
}

function parseVersion(
  spec: string,
  eco: PackageLaunch["ecosystem"],
): { version?: string; pinned: boolean } {
  if (eco === "npm") {
    const at = spec.lastIndexOf("@");
    if (at <= 0) return { pinned: false };
    const v = spec.slice(at + 1);
    return isExactVersion(v) ? { version: v, pinned: true } : { pinned: false };
  }
  const m = spec.match(/(?:==|@)([^\s,;<>=!~]+)$/);
  if (m && !/[<>~!*]/.test(spec.replace(/==|@/, "")) && isExactVersion(m[1]!))
    return { version: m[1]!, pinned: true };
  return { pinned: false };
}

export function isExactVersion(v: string): boolean {
  return /^v?\d+(\.\d+){0,3}([-.+][0-9A-Za-z.-]+)?$/.test(v);
}
