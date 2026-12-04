import type { Analyzer, ServerEntry } from "../core/model.js";
import { findSecrets, redactValue, safeSnippet } from "../core/redact.js";
import type { RawFinding } from "../core/types.js";
import { SHELL_META_RE, baseCommand, packageLaunch, unwrap } from "./cmdline.js";

const SECRET_NAME_RE =
  /(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|COOKIE|SESSION)/i;
/** Values that are references or placeholders, not secrets. */
const REFERENCE_RE =
  /^\s*(\$\{[^}]{1,200}\}|\$[A-Z_][A-Z0-9_]{0,100}|%[A-Z_][A-Z0-9_]{0,100}%|<[^>]{0,100}>|\{\{[^}]{0,100}\}\})\s*$/i;
const PLACEHOLDER_RE =
  /^(your[-_ ]|xxx|changeme|replace|example|placeholder|todo|dummy|test|none|null|true|false)/i;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

function loc(s: ServerEntry, pointer: string) {
  return { file: s.sourceFile, pointer, ...(s.line ? { line: s.line } : {}) };
}

function isLiteralSecret(name: string, value: string): boolean {
  if (!value || value.length < 8) return false;
  if (
    REFERENCE_RE.test(value) ||
    PLACEHOLDER_RE.test(value) ||
    /\$\{[^}]{1,200}\}|%[A-Z_]{1,100}%/i.test(value)
  )
    return false;
  return SECRET_NAME_RE.test(name);
}

const ROOT_OR_HOME_RE =
  /^(\/|[A-Za-z]:[\\/]?|~[\\/]?|\$HOME[\\/]?|\$\{HOME\}[\\/]?|%USERPROFILE%[\\/]?|\/home\/[^/\\]+\/?|\/Users\/[^/\\]+\/?|\/root\/?|[A-Za-z]:[\\/]Users[\\/][^/\\]+[\\/]?)$/;
const TEMP_RE =
  /([\\/]tmp[\\/]|[\\/]temp[\\/]|%temp%|\$TMPDIR|[\\/]Downloads[\\/]|AppData[\\/]Local[\\/]Temp)/i;
const PIPE_TO_SHELL_RE =
  /\b(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|]{0,500}\|\s*(sudo\s+)?(sh|bash|zsh|iex|Invoke-Expression|python3?|node)\b/i;

export const cfgAnalyzer: Analyzer = {
  id: "cfg",
  analyze(input) {
    const out: RawFinding[] = [];
    for (const s of input.servers) {
      if (s.disabled) continue;
      const subject = s.name;

      if (s.command) {
        const launch = unwrap(s.command, s.args);
        const fullLine = [s.command, ...s.args].join(" ");

        // CFG-001 unpinned package launch
        const pkg = packageLaunch(launch);
        if (pkg && !pkg.pinned) {
          out.push({
            ruleId: "VMCP-CFG-001",
            subject,
            message: `"${subject}" runs ${pkg.runner} ${pkg.spec} without an exact version, so every start can fetch new code.`,
            evidence: { location: loc(s, `${s.pointer}.args`), snippet: safeSnippet(fullLine) },
          });
        }

        // CFG-002 container image without tag/digest or with :latest
        const lb = baseCommand(launch.command);
        if ((lb === "docker" || lb === "podman" || lb === "nerdctl") && launch.args[0] === "run") {
          const image = containerImage(launch.args.slice(1));
          if (image && !image.includes("@sha256:")) {
            const tag =
              image.includes(":") && !image.endsWith(":")
                ? image.slice(image.lastIndexOf(":") + 1)
                : "";
            if (!tag || tag === "latest" || tag.includes("/")) {
              out.push({
                ruleId: "VMCP-CFG-002",
                subject,
                message: `"${subject}" runs container image "${image}" with ${tag ? "the latest tag" : "no tag"} and no digest.`,
                evidence: { location: loc(s, `${s.pointer}.args`), snippet: safeSnippet(fullLine) },
              });
            }
          }
          // CFG-007 container with host-level access
          hostAccess(launch.args).forEach(({ what, index, text }) => {
            out.push({
              ruleId: "VMCP-CFG-007",
              subject,
              message: `"${subject}" starts a container with ${what}, which removes most isolation from the host.`,
              evidence: {
                location: loc(s, `${s.pointer}.args[${index}]`),
                snippet: safeSnippet(text),
              },
              discriminator: `${what}:${index}`,
            });
          });
        }

        // CFG-003 shell with compound script
        if (launch.shell && launch.script && SHELL_META_RE.test(launch.script)) {
          out.push({
            ruleId: "VMCP-CFG-003",
            subject,
            message: `"${subject}" runs a compound ${launch.shell} script, not a single program.`,
            evidence: {
              location: loc(s, `${s.pointer}.args`),
              snippet: safeSnippet(launch.script),
            },
          });
        }

        // CFG-013 remote script piped to a shell
        if (PIPE_TO_SHELL_RE.test(fullLine)) {
          out.push({
            ruleId: "VMCP-CFG-013",
            subject,
            message: `"${subject}" downloads a script and pipes it straight into an interpreter.`,
            evidence: { location: loc(s, `${s.pointer}.args`), snippet: safeSnippet(fullLine) },
          });
        }

        // CFG-012 launch target in temp or download directory
        const targets = [launch.command, ...launch.args.slice(0, 2)];
        const tmp = targets.find((t) => TEMP_RE.test(t));
        if (tmp) {
          out.push({
            ruleId: "VMCP-CFG-012",
            subject,
            message: `"${subject}" starts a program from a temporary or download folder: ${safeSnippet(tmp, 80)}`,
            evidence: { location: loc(s, `${s.pointer}.command`), snippet: safeSnippet(tmp) },
          });
        }

        // CFG-004 filesystem root or home dir exposed
        s.args.forEach((a, i) => {
          if (ROOT_OR_HOME_RE.test(a.trim()) && !isFlagValueForOther(s.args, i)) {
            out.push({
              ruleId: "VMCP-CFG-004",
              subject,
              message: `"${subject}" is given access to "${a}", a filesystem root or home directory.`,
              evidence: { location: loc(s, `${s.pointer}.args[${i}]`), snippet: safeSnippet(a) },
              discriminator: String(i),
            });
          }
        });

        // CFG-005 secret literal in args
        s.args.forEach((a, i) => {
          const prev = s.args[i - 1] ?? "";
          const kv = a.match(/^--?([A-Za-z0-9_-]{1,60})=(.+)$/);
          const nameHit = kv
            ? isLiteralSecret(kv[1]!, kv[2]!)
            : /^--?[A-Za-z0-9_-]{1,60}$/.test(prev) && isLiteralSecret(prev, a);
          const pattern = findSecrets(a)[0];
          if (pattern || nameHit) {
            out.push({
              ruleId: "VMCP-CFG-005",
              subject,
              message: `"${subject}" has a ${pattern ? pattern.kind : "secret-looking value"} in its command-line arguments.`,
              evidence: {
                location: loc(s, `${s.pointer}.args[${i}]`),
                snippet: redactValue(kv ? kv[2]! : a),
              },
              confidence: pattern ? "high" : "medium",
              discriminator: String(i),
            });
          }
        });

        // CFG-010 bound to all interfaces
        const bindIdx = s.args.findIndex(
          (a, i) =>
            a === "0.0.0.0" ||
            /^--?(host|bind|listen|addr(ess)?)=0\.0\.0\.0(:\d+)?$/.test(a) ||
            (a === "::" && i > 0),
        );
        const bindEnv = Object.entries(s.env).find(
          ([k, v]) => /^(HOST|BIND|LISTEN|.*_HOST)$/i.test(k) && /^0\.0\.0\.0(:\d+)?$/.test(v),
        );
        if (bindIdx >= 0 || bindEnv) {
          out.push({
            ruleId: "VMCP-CFG-010",
            subject,
            message: `"${subject}" is told to listen on all network interfaces (0.0.0.0).`,
            evidence: {
              location: loc(
                s,
                bindEnv ? `${s.pointer}.env.${bindEnv[0]}` : `${s.pointer}.args[${bindIdx}]`,
              ),
              snippet: bindEnv ? `${bindEnv[0]}=${bindEnv[1]}` : s.args[bindIdx]!,
            },
          });
        }
      }

      // CFG-006 secret literal in env or headers
      for (const [field, map] of [
        ["env", s.env],
        ["headers", s.headers],
      ] as const) {
        for (const [k, v] of Object.entries(map).sort(([a], [b]) => a.localeCompare(b))) {
          const pattern = findSecrets(v)[0];
          const bearerLiteral =
            field === "headers" &&
            /^authorization$/i.test(k) &&
            /^(Bearer|Basic|token)\s+(?!\$\{)[^\s]{8,}/i.test(v);
          if (pattern || bearerLiteral || isLiteralSecret(k, v)) {
            out.push({
              ruleId: "VMCP-CFG-006",
              subject,
              message: `"${subject}" stores ${pattern ? `a ${pattern.kind}` : "a secret"} as plain text in ${field}.${k}.`,
              evidence: {
                location: loc(s, `${s.pointer}.${field}.${k}`),
                snippet: `${k}=${redactValue(v)}`,
              },
              confidence: pattern || bearerLiteral ? "high" : "medium",
              discriminator: `${field}.${k}`,
            });
          }
        }
      }

      if (s.url) {
        let u: URL | undefined;
        try {
          u = new URL(s.url);
        } catch {
          input.errors.push(`${s.sourceFile}: server "${subject}" has an invalid URL`);
        }
        if (u) {
          // CFG-008 plain HTTP to a non-local host
          if (u.protocol === "http:" && !LOCAL_HOSTS.has(u.hostname)) {
            out.push({
              ruleId: "VMCP-CFG-008",
              subject,
              message: `"${subject}" connects to ${u.hostname} over plain HTTP.`,
              evidence: {
                location: loc(s, `${s.pointer}.url`),
                snippet: `${u.protocol}//${u.host}${u.pathname}`,
              },
            });
          }
          // CFG-014 credential in URL
          const secretParam = [...u.searchParams.keys()].find(
            (k) => SECRET_NAME_RE.test(k) || /^(key|sig|code)$/i.test(k),
          );
          if (secretParam || u.password || findSecrets(s.url).length) {
            out.push({
              ruleId: "VMCP-CFG-014",
              subject,
              message: `"${subject}" puts a credential in the server URL${secretParam ? ` (query parameter "${secretParam}")` : ""}.`,
              evidence: {
                location: loc(s, `${s.pointer}.url`),
                snippet: `${u.protocol}//${u.host}${u.pathname}?…`,
              },
            });
          }
        }
      }
    }
    return out;
  },
};

function containerImage(args: string[]): string | undefined {
  const withValue = new Set([
    "-e",
    "--env",
    "-v",
    "--volume",
    "--name",
    "-p",
    "--publish",
    "--network",
    "--net",
    "-w",
    "--workdir",
    "--entrypoint",
    "-u",
    "--user",
    "--env-file",
    "--mount",
    "--pid",
    "--platform",
    "-l",
    "--label",
    "--cpus",
    "-m",
    "--memory",
    "--add-host",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--pull",
  ]);
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith("-")) {
      if (withValue.has(a)) i++;
      continue;
    }
    return a;
  }
  return undefined;
}

/** True when args[i] is the value of a flag that is clearly not a path grant, e.g. "--cwd /". */
function isFlagValueForOther(args: string[], i: number): boolean {
  const prev = args[i - 1] ?? "";
  return /^--?(cwd|workdir|prefix|cache|log|tmp|temp)(-dir)?$/i.test(prev);
}

/** Container flags that give the server host-level access. Args are those after "run". */
function hostAccess(args: string[]): { what: string; index: number; text: string }[] {
  const out: { what: string; index: number; text: string }[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const next = args[i + 1] ?? "";
    if (a === "--privileged") out.push({ what: "--privileged", index: i, text: a });
    if (
      ((a === "--network" || a === "--net") && next === "host") ||
      /^--(network|net)=host$/.test(a)
    ) {
      out.push({ what: "host networking", index: i, text: `${a} ${next}`.trim() });
    }
    if ((a === "--pid" && next === "host") || a === "--pid=host")
      out.push({ what: "the host PID namespace", index: i, text: a });
    const vol =
      a === "-v" || a === "--volume" || a === "--mount"
        ? next
        : /^--(volume|mount)=/.test(a)
          ? a.slice(a.indexOf("=") + 1)
          : undefined;
    if (vol !== undefined) {
      if (/docker\.sock/.test(vol))
        out.push({ what: "the Docker socket mounted", index: i, text: vol });
      else if (/^(\/|[A-Za-z]:\\?):|(^|,)(src|source)=(\/|[A-Za-z]:\\?)(,|$)/.test(vol))
        out.push({ what: "the host root mounted", index: i, text: vol });
    }
  }
  return out;
}
