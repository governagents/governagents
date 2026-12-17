import * as path from 'node:path';
import { parseCommand } from '@governagents/policy/commands';
import { fromGitBashForm, resolveWindowsProgram, toGitBashPath } from '../platform/windows-resolve';
import { MAX_SHIM_BYTES, parseCmdShim, parsePs1Shim, parseShShim, shimReaderFor } from '../platform/windows-shims';
import { MAX_PROGRAM_SCRIPT_BYTES, type EcdFs } from './ecd';

export interface WindowsPinnedLaunch {
  v: 'swp1';
  argv: string[];
  files: string[];
}

type Result = { ok: true; launch: WindowsPinnedLaunch } | { ok: false; reason: string };
const refused = (reason: string): Result => ({ ok: false, reason: `the Windows command cannot be pinned: ${reason}; run a literal external command on its own` });
const absolute = (s: string): boolean => /^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\)/.test(s) && !s.includes('\0');

export function parseWindowsPinnedLaunch(value: unknown): WindowsPinnedLaunch | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  if (v.v !== 'swp1' || !Array.isArray(v.argv) || !v.argv.length || v.argv.length > 4096 || !v.argv.every((s): s is string => typeof s === 'string' && !s.includes('\0')) || !absolute(v.argv[0]!)) return null;
  if (!Array.isArray(v.files) || !v.files.length || v.files.length > 16 || !v.files.every((s): s is string => typeof s === 'string' && absolute(s)) || !v.files.includes(v.argv[0])) return null;
  return { v: 'swp1', argv: [...v.argv], files: [...v.files] };
}

/** A deliberately literal PowerShell native invocation, not a second PowerShell parser. */
function powerShellWords(command: string): string[] | null {
  if (/^\s*['"]/.test(command) || command.includes('--%')) return null;
  const words: string[] = [];
  let i = 0;
  let callOperator = false;
  while (i < command.length) {
    while (/[ \t]/.test(command[i] ?? '') && i < command.length) i++;
    if (i === command.length) break;
    if (!words.length && !callOperator && command[i] === '&' && /[ \t]/.test(command[i + 1] ?? '')) { callOperator = true; i++; continue; }
    let word = '';
    let started = false;
    while (i < command.length && !/[ \t]/.test(command[i]!)) {
      started = true;
      const ch = command[i++]!;
      if (ch === "'" || ch === '"') {
        let closed = false;
        while (i < command.length) {
          const c = command[i++]!;
          if (c === ch) {
            if (ch === "'" && command[i] === "'") { word += "'"; i++; continue; }
            closed = true;
            break;
          }
          if (/[\0\r\n`‘’‚‛“”„]/.test(c) || (ch === '"' && c === '$')) return null;
          word += c;
        }
        if (!closed) return null;
      } else {
        if (/[$`;&|<>(){}\[\]@#*?,\0\r\n‘’‚‛“”„]/.test(ch)) return null;
        word += ch;
      }
    }
    if (started) words.push(word);
  }
  return words.length ? words : null;
}

function literalWords(command: string, shell: 'bash' | 'powershell'): string[] | null {
  if (command.length > 262144 || command.includes('\0')) return null;
  if (shell === 'powershell') return powerShellWords(command);
  const parsed = parseCommand(command);
  if (!parsed.ok || parsed.segments.length !== 1) return null;
  const s = parsed.segments[0]!;
  if (s.context !== 'top' || s.nesting || s.operator || s.background || s.negated || s.assignments.length || s.redirects.length || s.text.trim() !== command.trim()) return null;
  if (!s.words.length || s.words.some((w) => w.expansions.length || w.glob)) return null;
  return s.argv;
}

/** Resolve once without implicit cwd search; execution uses these argv, never the original shell text. */
export function pinWindowsLaunch(command: string, opts: { shell: 'bash' | 'powershell'; cwd: string; home: string | null; env: Readonly<Record<string, string | undefined>>; fs: EcdFs }): Result {
  const words = literalWords(command, opts.shell);
  if (!words || words.length > 4096) return refused('shell operators, expansions, assignments, redirects, excessive arguments or non-literal syntax need a separate pinning model');
  const cwd = toGitBashPath(opts.cwd);
  const fs = opts.fs;
  const found = resolveWindowsProgram(words[0]!, { shell: opts.shell, cwd, home: opts.home ? toGitBashPath(opts.home) : null, env: opts.env, fs: { kind: (p) => fs.stat(fromGitBashForm(p) ?? p)?.kind ?? null } });
  if (found.kind !== 'found') return refused(`the external program ${words[0]} does not resolve without current-directory search`);
  const real = (p: string): string | null => {
    const w = fromGitBashForm(p);
    const r = w ? fs.realpath(w) : null;
    return r && absolute(r) && fs.stat(r)?.kind === 'file' ? r : null;
  };
  const program = real(found.path);
  if (!program) return refused('the selected program has no absolute regular-file identity');
  const name = path.win32.basename(program).toLowerCase();
  if (/^(?:bash|sh|zsh|cmd|pwsh|powershell)(?:\.exe)?$/.test(name)) return refused('an explicitly invoked command interpreter would perform another unpinned program search');
  const reader = shimReaderFor(program);
  if (reader === 'cmd' || reader === 'ps1' || reader === 'sh') {
    const text = fs.readFile(program, MAX_SHIM_BYTES);
    const dir = path.posix.dirname(toGitBashPath(program)!);
    const shim = text === null ? null : reader === 'cmd' ? parseCmdShim(text, dir) : reader === 'ps1' ? parsePs1Shim(text, dir) : parseShShim(text, dir);
    if (!shim || shim.kind !== 'shim' || shim.targets.length !== 1 || !shim.interpreter) return refused('the script is not a supported single-target package shim');
    const target = real(shim.targets[0]!);
    if (target && (fs.stat(target)?.size ?? Infinity) > MAX_PROGRAM_SCRIPT_BYTES) return refused('the shim target exceeds the execution-context content-hash limit');
    const local = shim.localInterpreter ? real(shim.localInterpreter) : null;
    const interpreter = local ?? (() => {
      const r = resolveWindowsProgram(shim.interpreter!, { shell: opts.shell, cwd: null, env: opts.env, fs: { kind: (p) => fs.stat(fromGitBashForm(p) ?? p)?.kind ?? null } });
      return r.kind === 'found' ? real(r.path) : null;
    })();
    if (!target || !interpreter || !/\.exe$/i.test(interpreter)) return refused('the shim target or interpreter cannot be pinned');
    return { ok: true, launch: { v: 'swp1', argv: [interpreter, target, ...words.slice(1)], files: [...new Set([program, interpreter, target])] } };
  }
  // Bun's .exe/.bunx launcher internally looks up its runtime again.
  if (!/\.exe$/i.test(program) || fs.stat(program.replace(/\.exe$/i, '.bunx'))) return refused('the selected format has no direct pinned executable invocation');
  return { ok: true, launch: { v: 'swp1', argv: [program, ...words.slice(1)], files: [program] } };
}
