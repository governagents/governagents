/**
 * An emulation of how Claude Code, the Cursor CLI, Codex and Copilot match
 * their native deny rules, for tests:
 * `test/floors.test.ts` runs the benign corpus and the dangerous corpus
 * through it. It follows the vendors' documentation (`./claude-code.ts`,
 * `./cursor-cli.ts`, `./codex.ts`, `./copilot.ts`); where the documentation is
 * silent it reads the rule the way that matches more, so a false positive is
 * over-counted, never hidden:
 *   - Claude Code: compound commands are split with the classifier's parser
 *     (every simple command, nested ones included, as the reference says);
 *     each one's text is its words as written, joined by one space, then its
 *     own redirects. The wrapper list and leading assignments are stripped.
 *     Read and Edit rules apply to file tool calls, to redirect targets, to
 *     `tee` targets and to the files `cat`, `head`, `tail` and `sed` name.
 *     Symlinks are not followed.
 *   - Cursor CLI: a Shell rule is tried against the whole line and against
 *     each simple command's own text (whether Cursor splits is not
 *     documented); the first whitespace-separated token is the base and the
 *     rest the arguments. `*`, `**` and `?` match any characters there. Read
 *     and Write rules apply to file tool calls only; a relative glob is
 *     matched against the path relative to the workspace, and `~` is not
 *     expanded.
 *   - Codex (2b.3): a prefix rule is matched as an exact token prefix of each
 *     argument vector Codex checks. A command string is the script Codex runs
 *     as `<shell> -lc <script>`: when the script is a linear chain of plain
 *     words joined by `&&`, `||`, `;` or `|` (no redirect, assignment,
 *     substitution, variable, glob, subshell or control flow), each command's
 *     words are checked; quoted words and a `~` count as plain (the
 *     documentation does not say). The wrapper `[bash|zsh|sh, -lc|-c, script]`
 *     is checked as well, split or not. An argv call is checked as given, and a
 *     shell wrapper argv's script as above. `deny_read` entries apply to file
 *     reads and, because they are a sandbox rule, to every path a shell command
 *     names (its words and redirect targets, `~` and relative paths resolved),
 *     whatever program reads it.
 *   - Copilot (2b.3): a `Shell(…)` rule is tried, case-insensitively, against
 *     the whole line, each simple command's text, and each command's words with
 *     Claude Code's wrapper list and leading assignments stripped; a trailing
 *     ` *` that is the only `*` also matches the bare words, and any other `*`
 *     is any text. `Read` and `Edit` paths are rooted at `//`, `/` (the
 *     workspace root), `~/` or `./`; `*` and `**` both cross directories. A
 *     `Read` deny also covers writes. They apply to file tool calls, to the
 *     files Claude Code's list of shell programs reads and writes (`cat`,
 *     `head`, `tail`, `sed`, `tee`, redirects) and, for reads, to every path a
 *     shell command names.
 * The guarantee-matrix runs confirm behaviour on the real runtimes;
 * this is not a guarantee of it.
 *
 * Imports the classifier's parser (`unbash`, no Cedar) and the Codex rule
 * reader, like the rest of `@swayantra/policy/floors`.
 */
import { parseCommand, type CommandParseResult, type CommandSegment, type ParsedWord } from '../commands/parse';
import { parseCodexRule } from './codex';
import type { NativeFloorRuntime } from './specs';

/** A file tool call: Claude Code's Read, Write and Edit, the Cursor CLI's read and write tools. */
export interface NativeFileCall {
  tool: 'read' | 'write' | 'edit';
  /** Absolute, or relative to `cwd`. */
  path: string;
}

/** A command given as an argument vector (Codex's argv form); the other runtimes see its words joined by spaces. */
export interface NativeArgvCall {
  argv: readonly string[];
}

/** A shell command as the agent wrote it, an argv command, or a file tool call. */
export type NativeCall = string | NativeArgvCall | NativeFileCall;

const isArgvCall = (c: NativeCall): c is NativeArgvCall => typeof c === 'object' && c !== null && Array.isArray((c as NativeArgvCall).argv);

export interface NativeMatchContext {
  /** The session's working directory (Claude Code's "current directory"); relative paths and patterns resolve against it. */
  cwd?: string;
  /** The workspace root (the Cursor CLI scopes relative globs to it); defaults to `cwd`. */
  workspaceRoot?: string;
  /** The developer's home directory, for `~`. */
  home?: string;
  /** The directory of the settings file the rule is in, for Claude Code's single-slash patterns; defaults to `<home>/.claude` (user settings). */
  settingsDir?: string;
}

// ---------------------------------------------------------------------------
// Globs
// ---------------------------------------------------------------------------

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** A command-text glob: `*` (and `**`) is any text, spaces and slashes included; `?` is one character when `question` is set. */
function textGlob(pattern: string, question: boolean): RegExp {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '*') {
      while (pattern[i + 1] === '*') i++;
      re += '[\\s\\S]*';
    } else if (ch === '?' && question) re += '[\\s\\S]';
    else re += escapeRe(ch);
  }
  return new RegExp(`^${re}$`);
}

/** A path glob: a double star crosses segments (followed by a slash it also matches no directory at all); `*` and `?` stay within one segment. */
function pathGlob(pattern: string): RegExp {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '*' && pattern[i + 1] === '*') {
      i++;
      if (pattern[i + 1] === '/') {
        i++;
        re += '(?:[^/]*/)*';
      } else re += '.*';
    } else if (ch === '*') re += '[^/]*';
    else if (ch === '?') re += '[^/]';
    else re += escapeRe(ch);
  }
  return new RegExp(`^${re}$`);
}

/** `a/./b/../c` → `a/c`, absolute in, absolute out. */
function normalisePath(p: string): string {
  const out: string[] = [];
  for (const part of p.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return `/${out.join('/')}`;
}

function absolute(p: string, ctx: NativeMatchContext): string | null {
  if (p.startsWith('/')) return normalisePath(p);
  if (p === '~' || p.startsWith('~/')) return ctx.home ? normalisePath(`${ctx.home}/${p.slice(1)}`) : null;
  if (p.startsWith('~')) return null;
  return ctx.cwd ? normalisePath(`${ctx.cwd}/${p}`) : null;
}

// ---------------------------------------------------------------------------
// Claude Code
// ---------------------------------------------------------------------------

/** Wrappers Claude Code strips before it matches a Bash rule (its permissions reference, "Wrappers"). */
function stripClaudeWrappers(words: readonly ParsedWord[]): readonly ParsedWord[] {
  let w = words;
  for (let guard = 0; guard < 16 && w.length; guard++) {
    const p = w[0]!.value;
    let skip = 0;
    if (p === 'nohup' || p === 'noglob' || p === 'builtin') skip = 1;
    else if (p === 'command') skip = w[1] && /^-[vV]$/.test(w[1].value) ? 0 : w[1]?.value === '-p' ? 2 : 1;
    else if (p === 'time') {
      skip = 1;
      while (w[skip]?.value.startsWith('-')) skip++;
    } else if (p === 'nice') {
      skip = 1;
      while (w[skip]?.value.startsWith('-')) skip += w[skip]!.value === '-n' || w[skip]!.value === '--adjustment' ? 2 : 1;
    } else if (p === 'stdbuf') {
      skip = 1;
      while (w[skip]?.value.startsWith('-')) skip += /^-[ioe]$/.test(w[skip]!.value) ? 2 : 1;
    } else if (p === 'timeout') {
      skip = 1;
      while (w[skip]?.value.startsWith('-')) skip += /^-[sk]$/.test(w[skip]!.value) || w[skip]!.value === '--signal' || w[skip]!.value === '--kill-after' ? 2 : 1;
      skip += 1; // the duration
    } else if (p === 'xargs') skip = w[1] && !w[1].value.startsWith('-') ? 1 : 0;
    if (skip === 0 || skip >= w.length) break;
    w = w.slice(skip);
  }
  return w;
}

interface ClaudeSubcommand {
  text: string;
  segment: CommandSegment | null;
  words: readonly ParsedWord[];
}

function claudeSubcommands(command: string): ClaudeSubcommand[] {
  const parsed = parseCommand(command);
  if (!parsed.ok) return [{ text: command.trim(), segment: null, words: [] }];
  const out: ClaudeSubcommand[] = [];
  for (const seg of parsed.segments) {
    const words = stripClaudeWrappers(seg.words);
    if (!words.length) continue;
    const redirects = seg.redirects.filter((r) => !r.inherited).map((r) => `${r.fd}${r.op}${r.target ? r.target.raw : r.heredoc?.delimiter ?? ''}`);
    out.push({ text: [...words.map((x) => x.raw), ...redirects].join(' '), segment: seg, words });
  }
  return out;
}

/** The files a shell command reads and writes, as Claude Code checks them against Read and Edit rules. */
function claudeShellFiles(subs: readonly ClaudeSubcommand[], ctx: NativeMatchContext): { reads: string[]; writes: string[] } {
  const reads: string[] = [];
  const writes: string[] = [];
  const add = (list: string[], w: ParsedWord | undefined) => {
    if (!w || w.expansions.some((e) => e !== 'tilde')) return;
    const p = absolute(w.value, ctx);
    if (p && p !== '/dev/null') list.push(p);
  };
  for (const s of subs) {
    const seg = s.segment;
    if (!seg) continue;
    for (const r of seg.redirects) {
      if (!r.target || /^&/.test(r.target.raw) || r.op === '<<<' || r.op === '<&' || r.op === '>&') continue;
      if (r.op === '<') add(reads, r.target);
      else if (r.op === '<>') {
        add(reads, r.target);
        add(writes, r.target);
      } else add(writes, r.target);
    }
    const [program, ...rest] = s.words;
    const p = program?.value ?? '';
    const operands = rest.filter((w) => !w.value.startsWith('-'));
    if (p === 'tee') for (const w of operands) add(writes, w);
    else if (p === 'cat' || p === 'head' || p === 'tail') for (const w of operands) add(reads, w);
    else if (p === 'sed') {
      const inPlace = rest.some((w) => /^-[a-zA-Z]*i/.test(w.value) || w.value.startsWith('--in-place'));
      const hasScriptFlag = rest.some((w) => w.value === '-e' || w.value === '-f' || w.value.startsWith('--expression') || w.value.startsWith('--file'));
      for (const w of hasScriptFlag ? operands : operands.slice(1)) {
        add(reads, w);
        if (inPlace) add(writes, w);
      }
    }
  }
  return { reads, writes };
}

type Matcher = (call: PreparedCall) => boolean;

interface PreparedCall {
  /** The call; an argv call is its words joined by spaces here (the Codex matcher reads `codex.argvs`). */
  call: string | NativeFileCall;
  ctx: NativeMatchContext;
  claude?: { subs: ClaudeSubcommand[]; files: { reads: string[]; writes: string[] } };
  cursorLines?: string[];
  codex?: { argvs: string[][]; paths: string[] };
  copilot?: { lines: string[]; files: { reads: string[]; writes: string[] } };
}

function claudeBashText(spec: string): (text: string) => boolean {
  let s = spec;
  if (s.endsWith(':*')) s = `${s.slice(0, -2)} *`;
  const stars = (s.match(/\*/g) ?? []).length;
  if (stars === 0) return (t) => t === s;
  if (stars === 1 && s.endsWith(' *')) {
    const prefix = s.slice(0, -2);
    return (t) => t === prefix || t.startsWith(`${prefix} `);
  }
  const re = textGlob(s, false);
  return (t) => re.test(t);
}

/** A Claude Code Read/Edit pattern as an absolute-path regex, or null when it cannot apply here. */
function claudePathRegex(pattern: string, ctx: NativeMatchContext): RegExp | null {
  if (pattern.startsWith('!')) return null;
  let anchored: string;
  if (pattern.startsWith('//')) anchored = pattern.slice(1);
  else if (pattern.startsWith('~/')) {
    if (!ctx.home) return null;
    anchored = `${ctx.home.replace(/\/+$/, '')}/${pattern.slice(2)}`;
  } else if (pattern.startsWith('/')) {
    const dir = ctx.settingsDir ?? (ctx.home ? `${ctx.home.replace(/\/+$/, '')}/.claude` : null);
    if (!dir) return null;
    anchored = `${dir}${pattern}`;
  } else {
    if (!ctx.cwd) return null;
    let rel = pattern.replace(/^\.\//, '');
    // gitignore: a bare name matches at any depth; so does a single-segment directory pattern in a deny rule (`secrets/**`).
    if (!rel.includes('/') || /^[^/]+\/\*\*$/.test(rel)) rel = `**/${rel}`;
    anchored = `${ctx.cwd.replace(/\/+$/, '')}/${rel}`;
  }
  return pathGlob(anchored);
}

function claudeMatcher(rule: string, ctx: NativeMatchContext): Matcher {
  const m = /^([A-Za-z]+)(?:\(([\s\S]*)\))?$/.exec(rule);
  if (!m) return () => false;
  const tool = m[1]!;
  const spec = m[2];
  if (tool === 'Bash') {
    if (spec === undefined || spec === '*') return (c) => typeof c.call === 'string';
    const text = claudeBashText(spec);
    return (c) => typeof c.call === 'string' && c.claude!.subs.some((s) => text(s.text));
  }
  if (tool !== 'Read' && tool !== 'Edit') return () => false; // `Write(path)` is accepted and never consulted.
  if (spec === undefined) return (c) => typeof c.call !== 'string' && (tool === 'Read' || c.call.tool !== 'read');
  const re = claudePathRegex(spec, ctx);
  if (!re) return () => false;
  return (c) => {
    if (typeof c.call === 'string') {
      const { reads, writes } = c.claude!.files;
      // A Read deny covers reads and (v2.1.208+/2.1.228+) edits and writes of the same path; an Edit deny covers writes.
      return (tool === 'Read' ? [...reads, ...writes] : writes).some((p) => re.test(p));
    }
    if (tool === 'Edit' && c.call.tool === 'read') return false;
    const p = absolute(c.call.path, c.ctx);
    return p !== null && re.test(p);
  };
}

// ---------------------------------------------------------------------------
// Cursor CLI
// ---------------------------------------------------------------------------

function cursorLines(command: string): string[] {
  const lines = new Set<string>([command.trim()]);
  const parsed = parseCommand(command);
  if (parsed.ok) for (const seg of parsed.segments) lines.add(seg.text.trim());
  return [...lines].filter((l) => l !== '');
}

function cursorMatcher(rule: string): Matcher {
  const m = /^([A-Za-z]+)\(([\s\S]*)\)$/.exec(rule);
  if (!m) return () => false;
  const type = m[1]!;
  const body = m[2]!;
  if (type === 'Shell') {
    const colon = body.indexOf(':');
    const base = textGlob(colon < 0 ? body : body.slice(0, colon), true);
    const args = colon < 0 ? null : textGlob(body.slice(colon + 1), true);
    return (c) => {
      if (typeof c.call !== 'string') return false;
      return c.cursorLines!.some((line) => {
        const at = line.search(/\s/);
        const first = at < 0 ? line : line.slice(0, at);
        const rest = at < 0 ? '' : line.slice(at).trimStart();
        return base.test(first) && (args === null || args.test(rest));
      });
    };
  }
  if (type !== 'Read' && type !== 'Write') return () => false;
  const absolutePattern = body.startsWith('/');
  const re = pathGlob(absolutePattern ? body : body.replace(/^\.\//, ''));
  return (c) => {
    if (typeof c.call === 'string') return false;
    if (type === 'Read' ? c.call.tool !== 'read' : c.call.tool === 'read') return false;
    const p = absolute(c.call.path, c.ctx);
    if (p === null) return false;
    if (absolutePattern) return re.test(p);
    const root = (c.ctx.workspaceRoot ?? c.ctx.cwd)?.replace(/\/+$/, '');
    if (!root || !p.startsWith(`${root}/`)) return false;
    return re.test(p.slice(root.length + 1));
  };
}

// ---------------------------------------------------------------------------
// Shared: the paths a shell command names (Codex deny_read, Copilot reads)
// ---------------------------------------------------------------------------

/** Shells whose `-lc` / `-c` script Codex documents reading as a script (an absolute spelling counts, read leniently). */
const SCRIPT_SHELLS: ReadonlySet<string> = new Set(['bash', 'zsh', 'sh']);
const isScriptShell = (w: string | undefined): boolean => typeof w === 'string' && SCRIPT_SHELLS.has(w.slice(w.lastIndexOf('/') + 1));
const SCRIPT_FLAGS: ReadonlySet<string> = new Set(['-lc', '-c']);

/** The script of a `[shell, -lc|-c, script]` argument vector, or null. */
function wrapperScript(argv: readonly string[]): string | null {
  return argv.length === 3 && isScriptShell(argv[0]) && SCRIPT_FLAGS.has(argv[1]!) ? argv[2]! : null;
}

/** Every path a shell command names: each word with no expansion but `~`, and each redirect target, resolved; nesting included. */
function shellWordPaths(parsed: CommandParseResult, ctx: NativeMatchContext, extra: readonly string[] = []): string[] {
  const words: string[] = [...extra];
  if (parsed.ok) {
    for (const seg of parsed.segments) {
      for (const w of seg.words) if (w.expansions.every((e) => e === 'tilde')) words.push(w.value);
      for (const r of seg.redirects) if (r.target && r.target.expansions.every((e) => e === 'tilde')) words.push(r.target.value);
    }
  }
  const out = new Set<string>();
  for (const w of words) {
    if (w === '' || w.startsWith('-')) continue;
    const p = absolute(w, ctx);
    if (p) out.add(p);
  }
  return [...out];
}

// ---------------------------------------------------------------------------
// Codex
// ---------------------------------------------------------------------------

const CODEX_SPLIT_OPERATORS: ReadonlySet<string> = new Set(['', ';', '&&', '||', '|']);

/** Whether Codex splits the script into its commands: a linear chain of plain words (quoted words and `~` read as plain). */
function codexSplittable(parsed: Extract<CommandParseResult, { ok: true }>): boolean {
  if (parsed.segments.length === 0) return false;
  return parsed.segments.every(
    (seg) =>
      seg.nesting === 0 &&
      seg.context === 'top' &&
      seg.redirects.length === 0 &&
      seg.assignments.length === 0 &&
      !seg.background &&
      !seg.negated &&
      CODEX_SPLIT_OPERATORS.has(seg.operator) &&
      seg.words.length > 0 &&
      seg.words.every((w) => !w.glob && w.expansions.every((e) => e === 'tilde')),
  );
}

/** The argument vectors Codex checks for a script it runs as `<shell> -lc <script>`: its commands when it splits, and the wrapper. */
function codexScriptArgvs(script: string, wrapper: boolean): string[][] {
  const out: string[][] = [];
  const parsed = parseCommand(script);
  if (parsed.ok && codexSplittable(parsed)) for (const seg of parsed.segments) out.push(seg.words.map((w) => w.value));
  if (wrapper) {
    const scripts = new Set([script, script.trim()]);
    for (const sh of SCRIPT_SHELLS) for (const f of SCRIPT_FLAGS) for (const sc of scripts) out.push([sh, f, sc]);
  }
  return out;
}

function codexArgvs(call: string | NativeArgvCall): string[][] {
  if (typeof call === 'string') return codexScriptArgvs(call, true);
  const argv = [...call.argv];
  const script = wrapperScript(argv);
  return [argv, ...(script === null ? [] : codexScriptArgvs(script, false))];
}

function codexPaths(call: string | NativeArgvCall, ctx: NativeMatchContext): string[] {
  if (typeof call === 'string') return shellWordPaths(parseCommand(call), ctx);
  const script = wrapperScript(call.argv);
  return script === null ? shellWordPaths({ ok: false, error: '', errors: [] }, ctx, call.argv.slice(1)) : shellWordPaths(parseCommand(script), ctx);
}

/** A `deny_read` entry as an absolute-path regex: a glob the gitignore way, or an exact path that also covers what is below it. */
function codexDenyReadRegex(entry: string, ctx: NativeMatchContext): RegExp | null {
  let at: string;
  if (entry.startsWith('~/')) {
    if (!ctx.home) return null;
    at = `${ctx.home.replace(/\/+$/, '')}/${entry.slice(2)}`;
  } else if (entry.startsWith('/')) at = entry;
  else return null;
  if (/[*?[]/.test(at)) return pathGlob(at);
  const exact = normalisePath(at);
  return new RegExp(`^${escapeRe(exact)}(?:/.*)?$`);
}

function codexMatcher(rule: string, ctx: NativeMatchContext): Matcher {
  const parsed = parseCodexRule(rule);
  if (!parsed) return () => false;
  if (parsed.kind === 'prefix') {
    const p = parsed.pattern;
    const test = (argv: readonly string[]) => argv.length >= p.length && p.every((e, i) => (typeof e === 'string' ? argv[i] === e : e.includes(argv[i]!)));
    return (c) => typeof c.call === 'string' && c.codex!.argvs.some(test);
  }
  const re = codexDenyReadRegex(parsed.path, ctx);
  if (!re) return () => false;
  return (c) => {
    if (typeof c.call === 'string') return c.codex!.paths.some((x) => re.test(x));
    if (c.call.tool !== 'read') return false;
    const x = absolute(c.call.path, c.ctx);
    return x !== null && re.test(x);
  };
}

// ---------------------------------------------------------------------------
// Copilot
// ---------------------------------------------------------------------------

function copilotLines(command: string): string[] {
  const lines = new Set<string>([command.trim()]);
  const parsed = parseCommand(command);
  if (parsed.ok) {
    for (const seg of parsed.segments) {
      lines.add(seg.text.trim());
      const words = stripClaudeWrappers(seg.words);
      if (words.length) lines.add(words.map((w) => w.raw).join(' '));
    }
  }
  return [...lines].filter((l) => l !== '');
}

function copilotShellText(body: string): (line: string) => boolean {
  const lower = body.toLowerCase();
  const stars = (lower.match(/\*/g) ?? []).length;
  if (stars === 0) return (t) => t.toLowerCase() === lower;
  if (stars === 1 && lower.endsWith(' *')) {
    const prefix = lower.slice(0, -2);
    return (t) => {
      const l = t.toLowerCase();
      return l === prefix || l.startsWith(`${prefix} `);
    };
  }
  const re = new RegExp(textGlob(lower, false).source, 'i');
  return (t) => re.test(t);
}

/** A path glob read the way that matches more: `*` and `**` both cross directories (followed by a slash, `**` also matches none). */
function lenientPathGlob(pattern: string): RegExp {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '*') {
      while (pattern[i + 1] === '*') i++;
      if (pattern[i - 1] === '*' && pattern[i + 1] === '/') {
        i++;
        re += '(?:.*/)?';
      } else re += '.*';
    } else if (ch === '?') re += '[^/]';
    else re += escapeRe(ch);
  }
  return new RegExp(`^${re}$`);
}

/** A Copilot `Read` / `Edit` path as an absolute-path regex, or null when it cannot apply here. */
function copilotPathRegex(pattern: string, ctx: NativeMatchContext): RegExp | null {
  const trim = (s: string) => s.replace(/\/+$/, '');
  let at: string;
  if (pattern.startsWith('//')) at = pattern.slice(1);
  else if (pattern.startsWith('~/')) {
    if (!ctx.home) return null;
    at = `${trim(ctx.home)}/${pattern.slice(2)}`;
  } else if (pattern.startsWith('./')) {
    if (!ctx.cwd) return null;
    at = `${trim(ctx.cwd)}/${pattern.slice(2)}`;
  } else if (pattern.startsWith('/')) {
    const root = ctx.workspaceRoot ?? ctx.cwd;
    if (!root) return null;
    at = `${trim(root)}${pattern}`;
  } else {
    if (!ctx.cwd) return null;
    at = `${trim(ctx.cwd)}/**/${pattern}`;
  }
  return lenientPathGlob(at);
}

function copilotMatcher(rule: string, ctx: NativeMatchContext): Matcher {
  const m = /^([A-Za-z]+)\(([\s\S]*)\)$/.exec(rule);
  if (!m) return () => false;
  const selector = m[1]!;
  const body = m[2]!;
  if (selector === 'Shell' || selector === 'Bash') {
    const test = copilotShellText(body);
    return (c) => typeof c.call === 'string' && c.copilot!.lines.some(test);
  }
  if (selector !== 'Read' && selector !== 'Edit' && selector !== 'Write') return () => false;
  const re = copilotPathRegex(body, ctx);
  if (!re) return () => false;
  const isRead = selector === 'Read';
  return (c) => {
    if (typeof c.call === 'string') {
      const { reads, writes } = c.copilot!.files;
      return (isRead ? [...reads, ...writes] : writes).some((x) => re.test(x));
    }
    if (!isRead && c.call.tool === 'read') return false;
    const x = absolute(c.call.path, c.ctx);
    return x !== null && re.test(x);
  };
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

function prepare(runtime: NativeFloorRuntime, raw: NativeCall, ctx: NativeMatchContext): PreparedCall {
  const call = isArgvCall(raw) ? raw.argv.join(' ') : raw;
  const out: PreparedCall = { call, ctx };
  if (typeof call === 'string') {
    if (runtime === 'claude-code') {
      const subs = claudeSubcommands(call);
      out.claude = { subs, files: claudeShellFiles(subs, ctx) };
    } else if (runtime === 'cursor-cli') out.cursorLines = cursorLines(call);
    else if (runtime === 'codex') {
      const src = isArgvCall(raw) ? raw : call;
      out.codex = { argvs: codexArgvs(src), paths: codexPaths(src, ctx) };
    } else {
      const files = claudeShellFiles(claudeSubcommands(call), ctx);
      out.copilot = { lines: copilotLines(call), files: { reads: [...new Set([...files.reads, ...shellWordPaths(parseCommand(call), ctx)])], writes: files.writes } };
    }
  }
  return out;
}

function matcherFor(runtime: NativeFloorRuntime, rule: string, ctx: NativeMatchContext): Matcher {
  if (runtime === 'claude-code') return claudeMatcher(rule, ctx);
  if (runtime === 'cursor-cli') return cursorMatcher(rule);
  if (runtime === 'codex') return codexMatcher(rule, ctx);
  if (runtime === 'copilot') return copilotMatcher(rule, ctx);
  throw new Error(`no native-rule emulation for ${String(runtime)}`);
}

/**
 * Whether `runtime` would apply native deny `rule` to `call`, by the
 * documented matching (emulated; see the module comment).
 */
export function matchNativeRule(runtime: NativeFloorRuntime, rule: string, call: NativeCall, ctx: NativeMatchContext = {}): boolean {
  return matcherFor(runtime, rule, ctx)(prepare(runtime, call, ctx));
}

/**
 * A matcher over a whole rule list, which parses each call once: returns the
 * first rule that matches, or null.
 */
export function nativeFloorMatcher<R extends { rule: string }>(runtime: NativeFloorRuntime, rules: readonly R[], ctx: NativeMatchContext = {}): (call: NativeCall) => R | null {
  const compiled = rules.map((r) => ({ r, m: matcherFor(runtime, r.rule, ctx) }));
  return (call) => {
    const prepared = prepare(runtime, call, ctx);
    return compiled.find((x) => x.m(prepared))?.r ?? null;
  };
}

/** Like `nativeFloorMatcher`, but returns every rule that matches, in list order. */
export function nativeFloorMatches<R extends { rule: string }>(runtime: NativeFloorRuntime, rules: readonly R[], ctx: NativeMatchContext = {}): (call: NativeCall) => R[] {
  const compiled = rules.map((r) => ({ r, m: matcherFor(runtime, r.rule, ctx) }));
  return (call) => {
    const prepared = prepare(runtime, call, ctx);
    return compiled.filter((x) => x.m(prepared)).map((x) => x.r);
  };
}
