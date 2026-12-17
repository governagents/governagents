/**
 * Makefile and justfile readers for the indirection resolver ("Indirection is resolved, not trusted").
 *
 * `make deploy` and `just deploy` run what the Makefile's or justfile's
 * recipe says, so the resolver (`resolve.ts`) reads the file and the
 * classifier classifies the recipe. These are small, deliberately partial
 * readers. They read what decides which commands run (rules, prerequisites,
 * recipes, variables, the default goal) and fail closed on what they do not
 * model: a target they cannot find, a `--eval`, a custom recipe prefix or a
 * non-POSIX `SHELL`. An unresolvable target makes the call `shell.opaque`.
 *
 * Make variables are expanded before the shell sees a recipe, as make does:
 * `$(MAKE)` is `make`, `$@` the target, `$(VAR)` its value. `$(shell cmd)`
 * becomes the command substitution `$(cmd)`, so the classifier sees what it
 * runs. A function or variable whose value cannot be known becomes a shell
 * parameter (`${NAME}`), so in command position it is a computed program
 * (opaque) and elsewhere a plain argument. justfile interpolations
 * (`{{ name }}`) get the recipe's arguments and string variables, and the
 * same placeholder otherwise.
 *
 * What stays open: `include` files, `import`
 * and `mod` in justfiles, implicit and pattern rules, and conditionals (both
 * branches are read, which over-reports).
 *
 * Pure: imports only `./parse`.
 */
import { quoteArg } from './parse';

// ---------------------------------------------------------------------------
// make: the command line
// ---------------------------------------------------------------------------

export interface MakeCall {
  /** `-C dir` (the last one wins relative to the earlier ones, as make applies them in order). */
  dirs: string[];
  /** `-f file`; empty for the default lookup (`GNUmakefile`, `makefile`, `Makefile`). */
  files: string[];
  /** The goals as written; empty for the default goal. */
  targets: string[];
  /** `NAME=value` on the command line: they override the Makefile's own. */
  vars: Record<string, string>;
  /** `-n`, `-q`, `-t`, `--help`, `--version`: no recipe line runs except `+` lines and `$(MAKE)` lines. */
  dryRun: boolean;
  /** `--help` or `--version`: nothing runs at all. */
  informational: boolean;
  /** Why the call cannot be resolved (`--eval`), or `undefined`. */
  unresolvable?: string;
}

const MAKE_VALUE_LONG = new Set(['--directory', '--file', '--makefile', '--include-dir', '--old-file', '--assume-old', '--what-if', '--new-file', '--assume-new', '--eval']);
const MAKE_OPTIONAL_LONG = new Set(['--jobs', '--load-average', '--max-load', '--output-sync', '--debug', '--shuffle', '--jobserver-style', '--jobserver-auth']);
const MAKE_VALUE_SHORT = 'CfIoWE';
const MAKE_OPTIONAL_SHORT = 'jlO';
const MAKE_DRY_SHORT = 'nqt';
const MAKE_DRY_LONG = new Set(['--just-print', '--dry-run', '--recon', '--question', '--touch']);

/** Read `make`'s arguments (the words after the program). */
export function makeCall(args: readonly string[]): MakeCall {
  const call: MakeCall = { dirs: [], files: [], targets: [], vars: {}, dryRun: false, informational: false };
  const longValue = (name: string, value: string): void => {
    if (name === '--directory') call.dirs.push(value);
    else if (name === '--file' || name === '--makefile') call.files.push(value);
    else if (name === '--eval') call.unresolvable = 'make --eval adds makefile text';
  };
  let dd = false;
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!;
    if (!dd && w === '--') {
      dd = true;
      continue;
    }
    if (!dd && w.startsWith('--') && w.length > 2) {
      const eq = w.indexOf('=');
      const name = eq < 0 ? w : w.slice(0, eq);
      if (name === '--help' || name === '--version') call.informational = true;
      if (MAKE_DRY_LONG.has(name)) call.dryRun = true;
      if (MAKE_VALUE_LONG.has(name)) longValue(name, eq < 0 ? args[++i] ?? '' : w.slice(eq + 1));
      else if (MAKE_OPTIONAL_LONG.has(name) && eq < 0 && /^\d+(?:\.\d+)?$/.test(args[i + 1] ?? '')) i++;
      continue;
    }
    if (!dd && w.startsWith('-') && w.length > 1) {
      for (let j = 1; j < w.length; j++) {
        const c = w[j]!;
        if (c === 'h' || c === 'v') call.informational = true;
        if (MAKE_DRY_SHORT.includes(c)) call.dryRun = true;
        if (MAKE_VALUE_SHORT.includes(c)) {
          const value = w.slice(j + 1) || args[++i] || '';
          if (c === 'C') call.dirs.push(value);
          else if (c === 'f') call.files.push(value);
          else if (c === 'E') call.unresolvable = 'make --eval adds makefile text';
          break;
        }
        if (MAKE_OPTIONAL_SHORT.includes(c)) {
          if (w.slice(j + 1) === '' && /^\d+(?:\.\d+)?$/.test(args[i + 1] ?? '')) i++;
          break;
        }
      }
      continue;
    }
    const m = /^([^\s=:#]+)\s*(?::{1,3}|\?|\+|!)?=([\s\S]*)$/.exec(w);
    if (m) call.vars[m[1]!] = m[2]!;
    else call.targets.push(w);
  }
  return call;
}

/** The names make tries, in order, without `-f`. */
export const MAKEFILE_NAMES = ['GNUmakefile', 'makefile', 'Makefile'] as const;

// ---------------------------------------------------------------------------
// make: the Makefile
// ---------------------------------------------------------------------------

export interface MakeRule {
  targets: string[];
  prereqs: string[];
  /** Recipe lines as written, the recipe prefix (tab) removed, continuations kept. */
  recipe: string[];
}

export interface Makefile {
  rules: Map<string, MakeRule[]>;
  /** The first ordinary target, or `.DEFAULT_GOAL`. */
  defaultGoal: string;
  vars: Map<string, string>;
  /** `NAME != cmd` and `NAME := $(shell cmd)` run while make reads the file, on every invocation. */
  parseTimeCommands: string[];
  includes: string[];
  oneshell: boolean;
  /** Why recipes cannot be read (a custom `.RECIPEPREFIX`, a non-POSIX `SHELL`), or `""`. */
  unsupported: string;
}

const MAKE_DIRECTIVE = /^(?:ifeq|ifneq|ifdef|ifndef|else|endif|vpath|undefine|unexport)\b/;
const MAKE_INCLUDE = /^(?:-include|sinclude|include)\s+(.*)$/;
const MAKE_ASSIGN = /^(?:(?:export|override|private)\s+)*([^\s:#=]+)\s*(::?=|:::=|\?=|\+=|!=|=)\s*(.*)$/;
const POSIX_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'mksh', 'ash', 'yash', 'posh']);

/** Read a Makefile. Never throws. */
export function parseMakefile(text: string): Makefile {
  const mf: Makefile = { rules: new Map(), defaultGoal: '', vars: new Map(), parseTimeCommands: [], includes: [], oneshell: false, unsupported: '' };
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  let current: MakeRule[] | null = null;
  let explicitGoal = '';
  for (let i = 0; i < lines.length; ) {
    let line = lines[i]!;
    if (current && line.startsWith('\t')) {
      let r = line.slice(1);
      while (r.endsWith('\\') && i + 1 < lines.length) {
        i++;
        r += '\n' + lines[i]!.replace(/^\t/, '');
      }
      i++;
      for (const rule of current) rule.recipe.push(r);
      continue;
    }
    while (line.endsWith('\\') && i + 1 < lines.length) {
      i++;
      line = line.slice(0, -1) + ' ' + lines[i]!.trimStart();
    }
    i++;
    const stripped = stripMakeComment(line).trim();
    if (!stripped) continue;
    if (/^define\b/.test(stripped) || /^(?:export|override)\s+define\b/.test(stripped)) {
      while (i < lines.length && !/^\s*endef\b/.test(lines[i]!)) i++;
      i++;
      current = null;
      continue;
    }
    if (MAKE_DIRECTIVE.test(stripped)) continue;
    const inc = MAKE_INCLUDE.exec(stripped);
    if (inc) {
      mf.includes.push(...inc[1]!.split(/\s+/).filter(Boolean));
      current = null;
      continue;
    }
    if (/^export$|^export\s+[^=:]*$/.test(stripped)) continue;
    const a = MAKE_ASSIGN.exec(stripped);
    if (a) {
      const [, name, op, value] = a as unknown as [string, string, string, string];
      current = null;
      if (name === '.RECIPEPREFIX') mf.unsupported = 'the Makefile sets .RECIPEPREFIX';
      if (name === '.DEFAULT_GOAL') explicitGoal = value.trim();
      if (name === 'SHELL' && !POSIX_SHELLS.has(value.trim().split(/\s+/)[0]!.replace(/^.*\//, ''))) mf.unsupported = `the Makefile runs recipes with ${value.trim()}`;
      if (op === '!=') mf.parseTimeCommands.push(value);
      else if ((op === ':=' || op === '::=' || op === ':::=') && /\$[({]shell\s/.test(value)) mf.parseTimeCommands.push(...shellCalls(value));
      if (op === '+=') mf.vars.set(name, `${mf.vars.get(name) ?? ''} ${value}`.trim());
      else if (op === '?=') {
        if (!mf.vars.has(name)) mf.vars.set(name, value);
      } else mf.vars.set(name, op === '!=' ? '' : value);
      continue;
    }
    const colon = ruleColon(stripped);
    if (colon < 0) {
      current = null;
      continue;
    }
    const targets = stripped.slice(0, colon).trim().split(/\s+/).filter(Boolean);
    let after = stripped.slice(colon + 1);
    if (after.startsWith(':')) after = after.slice(1);
    // `target: VAR = value` is a target-specific variable, not a rule with a recipe.
    if (MAKE_ASSIGN.test(after.trim()) && !after.includes(';')) {
      current = null;
      continue;
    }
    const semi = after.indexOf(';');
    const prereqText = semi < 0 ? after : after.slice(0, semi);
    const prereqs = prereqText.replace('|', ' ').trim().split(/\s+/).filter(Boolean);
    current = [];
    for (const t of targets) {
      if (t === '.ONESHELL') mf.oneshell = true;
      const rule: MakeRule = { targets, prereqs, recipe: semi < 0 ? [] : [after.slice(semi + 1).trim()] };
      current.push(rule);
      if (!mf.rules.has(t)) mf.rules.set(t, []);
      mf.rules.get(t)!.push(rule);
      if (!mf.defaultGoal && !t.startsWith('.') && !t.includes('%') && !t.includes('$')) mf.defaultGoal = t;
    }
  }
  if (explicitGoal) mf.defaultGoal = explicitGoal;
  return mf;
}

function stripMakeComment(line: string): string {
  for (let i = 0; i < line.length; i++) if (line[i] === '#' && line[i - 1] !== '\\') return line.slice(0, i);
  return line;
}

/** The index of the colon that separates targets from prerequisites, or -1 (`:=` is an assignment, a `$(…)` is skipped). */
function ruleColon(line: string): number {
  let depth = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (c === '$' && (line[i + 1] === '(' || line[i + 1] === '{')) {
      depth++;
      i++;
      continue;
    }
    if ((c === ')' || c === '}') && depth > 0) {
      depth--;
      continue;
    }
    if (depth === 0 && c === ':' && line[i + 1] !== '=') return i;
  }
  return -1;
}

/** The commands in every `$(shell …)` of a value. */
function shellCalls(value: string): string[] {
  const out: string[] = [];
  const re = /\$([({])shell\s/g;
  for (let m = re.exec(value); m; m = re.exec(value)) {
    const end = matchClose(value, m.index + 1);
    if (end > 0) out.push(value.slice(m.index + 2 + 'shell '.length, end));
  }
  return out;
}

/** The index of the bracket that closes the one at `open`, or -1. */
function matchClose(s: string, open: number): number {
  const o = s[open]!;
  const c = o === '(' ? ')' : '}';
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === o) depth++;
    else if (s[i] === c && --depth === 0) return i;
  }
  return -1;
}

/** Variables make defines itself (GNU make's built-in rules database), as recipes use them. */
const MAKE_DEFAULTS: Readonly<Record<string, string>> = {
  MAKE: 'make', CC: 'cc', CXX: 'g++', CPP: '$(CC) -E', AR: 'ar', AS: 'as', LD: 'ld', RM: 'rm -f', LEX: 'lex', YACC: 'yacc',
  SHELL: '/bin/sh', MAKEFLAGS: '', MFLAGS: '', MAKEFILES: '', CFLAGS: '', CXXFLAGS: '', CPPFLAGS: '', LDFLAGS: '', LDLIBS: '',
};

const MAKE_TEXT_FUNCTIONS = new Set([
  'subst', 'patsubst', 'strip', 'findstring', 'filter', 'filter-out', 'sort', 'word', 'wordlist', 'words', 'firstword', 'lastword',
  'dir', 'notdir', 'suffix', 'basename', 'addsuffix', 'addprefix', 'join', 'wildcard', 'realpath', 'abspath', 'if', 'or', 'and',
  'intcmp', 'foreach', 'file', 'call', 'value', 'eval', 'origin', 'flavor', 'guile', 'let',
]);
const MAKE_SILENT_FUNCTIONS = new Set(['info', 'warning', 'error']);

export interface MakeExpandContext {
  vars: ReadonlyMap<string, string>;
  overrides: Readonly<Record<string, string>>;
  target: string;
  prereqs: readonly string[];
  dir: string;
}

/** Expand make variables and functions in recipe text, as make does before the shell runs it. */
export function expandMake(text: string, ctx: MakeExpandContext, depth = 0): string {
  if (depth > 16) return '${MAKE_VALUE}';
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch !== '$') {
      out += ch;
      continue;
    }
    const next = text[i + 1];
    if (next === undefined) {
      out += '$';
      continue;
    }
    if (next === '$') {
      out += '$';
      i++;
      continue;
    }
    if (next === '(' || next === '{') {
      const end = matchClose(text, i + 1);
      if (end < 0) {
        out += text.slice(i);
        break;
      }
      out += expandReference(text.slice(i + 2, end), ctx, depth);
      i = end;
      continue;
    }
    out += expandReference(next, ctx, depth);
    i++;
  }
  return out;
}

function expandReference(ref: string, ctx: MakeExpandContext, depth: number): string {
  const fn = /^([a-z-]+)[ \t]+([\s\S]*)$/.exec(ref);
  if (fn) {
    const name = fn[1]!;
    if (name === 'shell') return `$(${expandMake(fn[2]!, ctx, depth + 1)})`;
    if (MAKE_SILENT_FUNCTIONS.has(name)) return '';
    if (MAKE_TEXT_FUNCTIONS.has(name)) return '${MAKE_VALUE}';
  }
  const colon = ref.indexOf(':');
  const name = colon > 0 ? ref.slice(0, colon) : ref;
  switch (name) {
    case '@':
      return ctx.target;
    case '<':
      return ctx.prereqs[0] ?? '';
    case '^':
    case '+':
    case '?':
      return ctx.prereqs.join(' ');
    case '*':
    case '|':
    case '%':
      return '';
    case '@D':
      return ctx.target.includes('/') ? ctx.target.replace(/\/[^/]*$/, '') : '.';
    case '@F':
      return ctx.target.replace(/^.*\//, '');
    case 'CURDIR':
      return ctx.dir;
    case 'MAKECMDGOALS':
      return ctx.target;
  }
  const own = Object.prototype.hasOwnProperty.call(ctx.overrides, name) ? ctx.overrides[name] : ctx.vars.get(name) ?? (Object.prototype.hasOwnProperty.call(MAKE_DEFAULTS, name) ? MAKE_DEFAULTS[name] : undefined);
  if (own !== undefined) return expandMake(own, ctx, depth + 1);
  // An environment variable or one from an included file: unknown here.
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ? `\${${name}}` : '${MAKE_VALUE}';
}

export interface MakeRecipe {
  target: string;
  /** The recipe's shell text, expanded, prefixes (`@`, `-`, `+`) removed, one line per recipe line. */
  text: string;
}

/**
 * The recipes `make <targets>` runs, prerequisites first, each once. Under
 * `dryRun` only `+` lines and `$(MAKE)` lines run. A goal with no rule is
 * unresolvable (make's implicit rules are not modelled); a prerequisite with
 * no rule is taken to be a file.
 */
export function makeRecipes(mf: Makefile, goals: readonly string[], call: Pick<MakeCall, 'vars' | 'dryRun'>, dir: string, maxRecipes = 256): { recipes: MakeRecipe[]; unresolvable: string[] } {
  const recipes: MakeRecipe[] = [];
  const unresolvable: string[] = [];
  if (mf.unsupported) return { recipes, unresolvable: [mf.unsupported] };
  const done = new Set<string>();
  const visit = (target: string, top: boolean, depth: number): void => {
    if (done.has(target)) return;
    done.add(target);
    const rules = mf.rules.get(target);
    if (!rules) {
      if (top) unresolvable.push(`no rule for make target ${target}${mf.includes.length ? ' (it may be in an included file)' : ''}`);
      return;
    }
    if (depth > 32 || recipes.length >= maxRecipes) {
      unresolvable.push('the make targets nest too deeply');
      return;
    }
    for (const rule of rules) {
      for (const p of rule.prereqs) visit(p, false, depth + 1);
      const ctx: MakeExpandContext = { vars: mf.vars, overrides: call.vars, target, prereqs: rule.prereqs, dir };
      const lines: string[] = [];
      for (const raw of rule.recipe) {
        const m = /^[\s@+-]*/.exec(raw)!;
        const prefix = m[0];
        const body = raw.slice(prefix.length);
        if (call.dryRun && !prefix.includes('+') && !/\$[({]MAKE[)}]/.test(body)) continue;
        lines.push(expandMake(body, ctx));
      }
      if (lines.length) recipes.push({ target, text: lines.join('\n') });
    }
  };
  for (const g of goals) visit(g, true, 0);
  return { recipes, unresolvable };
}

// ---------------------------------------------------------------------------
// just: the command line
// ---------------------------------------------------------------------------

export interface JustCall {
  /** `--justfile`; `""` for the upward search from the working directory. */
  file: string;
  /** `--working-directory`. */
  dir: string;
  /** Recipe names and their arguments as written, in order (split into recipes once the justfile is read). */
  words: string[];
  /** `NAME=value` and `--set NAME value`. */
  overrides: Record<string, string>;
  /** `--list`, `--show`, `--summary`, `--dump`, `--evaluate`, `--variables`, `--dry-run`, `--help`, `--version`, `--fmt`, …: no recipe runs. */
  informational: boolean;
  /** `--command`: an argv just runs instead of a recipe. */
  command?: string[];
  unresolvable?: string;
}

const JUST_VALUE_LONG = new Set([
  '--justfile', '--working-directory', '--shell', '--shell-arg', '--dotenv-filename', '--dotenv-path', '--color', '--dump-format',
  '--chooser', '--list-heading', '--list-prefix', '--completions', '--show', '--usage', '--request', '--alias-style', '--tempdir',
  '--command-color', '--timestamp-format', '--explain', '--ceiling', '--global-justfile',
]);
const JUST_INFO_LONG = new Set([
  '--list', '--summary', '--show', '--dump', '--evaluate', '--variables', '--dry-run', '--help', '--version', '--fmt', '--init', '--edit',
  '--changelog', '--completions', '--groups', '--check', '--usage', '--man', '--request',
]);

/** Read `just`'s arguments (the words after the program). */
export function justCall(args: readonly string[]): JustCall {
  const call: JustCall = { file: '', dir: '', words: [], overrides: {}, informational: false };
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!;
    if (call.words.length === 0 && w.startsWith('--') && w.length > 2) {
      const eq = w.indexOf('=');
      const name = eq < 0 ? w : w.slice(0, eq);
      if (JUST_INFO_LONG.has(name)) call.informational = true;
      if (name === '--choose') call.unresolvable = 'just --choose picks the recipe interactively';
      if (name === '--shell' && !POSIX_SHELLS.has((eq < 0 ? args[i + 1] ?? '' : w.slice(eq + 1)).replace(/^.*\//, ''))) call.unresolvable = 'just runs recipes with a shell that is not POSIX';
      if (name === '--command') {
        call.command = eq < 0 ? args.slice(i + 1) : [w.slice(eq + 1), ...args.slice(i + 1)];
        return call;
      }
      if (name === '--set') {
        call.overrides[args[i + 1] ?? ''] = args[i + 2] ?? '';
        i += 2;
        continue;
      }
      if (JUST_VALUE_LONG.has(name) && eq < 0) {
        const v = args[++i] ?? '';
        if (name === '--justfile') call.file = v;
        if (name === '--working-directory') call.dir = v;
      } else if (name === '--justfile') call.file = w.slice(eq + 1);
      else if (name === '--working-directory') call.dir = w.slice(eq + 1);
      continue;
    }
    if (call.words.length === 0 && /^-[A-Za-z]+$/.test(w)) {
      for (let j = 1; j < w.length; j++) {
        const c = w[j]!;
        if ('lnhV'.includes(c)) call.informational = true;
        if (c === 'f' || c === 'd') {
          const v = w.slice(j + 1) || args[++i] || '';
          if (c === 'f') call.file = v;
          else call.dir = v;
          break;
        }
        if (c === 'c') {
          call.command = args.slice(i + 1);
          return call;
        }
      }
      continue;
    }
    const m = call.words.length === 0 ? /^([A-Za-z_][A-Za-z0-9_-]*)=([\s\S]*)$/.exec(w) : null;
    if (m) call.overrides[m[1]!] = m[2]!;
    else call.words.push(w);
  }
  return call;
}

/** The names just looks for, in each directory from the working directory up. */
export const JUSTFILE_NAMES = ['justfile', 'Justfile', '.justfile', 'JUSTFILE'] as const;

// ---------------------------------------------------------------------------
// just: the justfile
// ---------------------------------------------------------------------------

export interface JustParam {
  name: string;
  variadic: '' | '+' | '*';
  /** The default as written (`"dev"`, `env`, `` `cmd` ``); `undefined` for none. */
  default?: string;
}

export interface JustRecipe {
  name: string;
  params: JustParam[];
  /** Dependencies run before the recipe, then those after `&&`, each with literal arguments. */
  before: { name: string; args: string[] }[];
  after: { name: string; args: string[] }[];
  /** Body lines, dedented. */
  body: string[];
  attributes: string[];
}

export interface Justfile {
  recipes: Map<string, JustRecipe>;
  aliases: Map<string, string>;
  /** String variables (`name := "value"`); `undefined` for an expression that is not a plain string. */
  vars: Map<string, string | undefined>;
  /** Backtick commands in assignments: just evaluates them whenever it loads the file. */
  backticks: string[];
  first: string;
  imports: boolean;
  /** `set shell := [...]`, when it is not a POSIX shell; `set script-interpreter`. */
  unsupported: string;
  scriptInterpreter: string[];
}

const JUST_HEADER = /^(@)?([A-Za-z_][A-Za-z0-9_-]*)([^:]*?)\s*:(?!=)(.*)$/;
const JUST_ASSIGN = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*:=\s*(.*)$/;

/** Read a justfile. Never throws. */
export function parseJustfile(text: string): Justfile {
  const jf: Justfile = { recipes: new Map(), aliases: new Map(), vars: new Map(), backticks: [], first: '', imports: false, unsupported: '', scriptInterpreter: ['sh', '-eu'] };
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  let current: JustRecipe | null = null;
  let attributes: string[] = [];
  for (const line of lines) {
    if (current && (/^[ \t]/.test(line) || line.trim() === '')) {
      current.body.push(line);
      continue;
    }
    current = null;
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const attr = /^\[(.*)\]$/.exec(t);
    if (attr) {
      attributes.push(...attr[1]!.split(',').map((s) => s.trim()));
      continue;
    }
    if (/^(?:import|mod)\b/.test(t)) {
      jf.imports = true;
      continue;
    }
    const alias = /^alias\s+([A-Za-z_][A-Za-z0-9_-]*)\s*:=\s*([A-Za-z_][A-Za-z0-9_:-]*)/.exec(t);
    if (alias) {
      jf.aliases.set(alias[1]!, alias[2]!);
      continue;
    }
    const set = /^set\s+([A-Za-z-]+)(?:\s*:=\s*(.*))?$/.exec(t);
    if (set) {
      const list = (set[2] ?? '').match(/"[^"]*"|'[^']*'/g)?.map((s) => s.slice(1, -1)) ?? [];
      if (set[1] === 'shell' && list.length && !POSIX_SHELLS.has(list[0]!.replace(/^.*\//, ''))) jf.unsupported = `the justfile runs recipes with ${list[0]}`;
      if (set[1] === 'script-interpreter' && list.length) jf.scriptInterpreter = list;
      continue;
    }
    const a = JUST_ASSIGN.exec(t);
    if (a) {
      const value = a[2]!.trim();
      for (const m of value.matchAll(/```([\s\S]*?)```|`([^`]*)`/g)) jf.backticks.push((m[1] ?? m[2])!);
      jf.vars.set(a[1]!, justString(value));
      continue;
    }
    const h = JUST_HEADER.exec(line);
    if (h) {
      const name = h[2]!;
      const rest = h[4]!;
      const [beforeText, afterText] = rest.includes('&&') ? [rest.slice(0, rest.indexOf('&&')), rest.slice(rest.indexOf('&&') + 2)] : [rest, ''];
      current = { name, params: justParams(h[3]!), before: justDeps(beforeText!), after: justDeps(afterText!), body: [], attributes };
      attributes = [];
      if (!jf.recipes.has(name)) jf.recipes.set(name, current);
      if (!jf.first || current.attributes.includes('default')) jf.first = name;
      continue;
    }
  }
  for (const r of jf.recipes.values()) r.body = dedent(trimBlank(r.body));
  return jf;
}

function justString(value: string): string | undefined {
  const m = /^(?:"((?:[^"\\]|\\.)*)"|'([^']*)')$/.exec(value);
  if (!m) return undefined;
  return m[2] ?? m[1]!.replace(/\\(.)/g, (_, c: string) => (c === 'n' ? '\n' : c === 't' ? '\t' : c));
}

function justParams(text: string): JustParam[] {
  const out: JustParam[] = [];
  const re = /([+*]?)\$?([A-Za-z_][A-Za-z0-9_-]*)(?:=("(?:[^"\\]|\\.)*"|'[^']*'|[^\s"']+))?/g;
  for (const m of text.matchAll(re)) {
    const def = m[3];
    out.push({ name: m[2]!, variadic: (m[1] ?? '') as JustParam['variadic'], ...(def !== undefined ? { default: def } : {}) });
  }
  return out;
}

function justDeps(text: string): { name: string; args: string[] }[] {
  const out: { name: string; args: string[] }[] = [];
  const re = /\(\s*([A-Za-z_][A-Za-z0-9_:-]*)((?:\s+(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\s)]+))*)\s*\)|([A-Za-z_][A-Za-z0-9_:-]*)/g;
  for (const m of text.matchAll(re)) {
    if (m[3]) out.push({ name: m[3], args: [] });
    else out.push({ name: m[1]!, args: (m[2]!.match(/"(?:[^"\\]|\\.)*"|'[^']*'|[^\s]+/g) ?? []).map((s) => justString(s) ?? '${JUST_VALUE}') });
  }
  return out;
}

function trimBlank(lines: string[]): string[] {
  let end = lines.length;
  while (end > 0 && lines[end - 1]!.trim() === '') end--;
  return lines.slice(0, end);
}

function dedent(lines: string[]): string[] {
  const indents = lines.filter((l) => l.trim()).map((l) => /^[ \t]*/.exec(l)![0].length);
  const n = indents.length ? Math.min(...indents) : 0;
  return lines.map((l) => l.slice(Math.min(n, /^[ \t]*/.exec(l)![0].length)));
}

export interface JustBody {
  recipe: string;
  /** `shell`: each line runs in the recipe shell; `script`: a shebang or `[script]` recipe run by `interpreter`. */
  mode: 'shell' | 'script';
  /** The interpreter's argv for a script recipe (`["/usr/bin/env", "python3"]`, `["sh", "-eu"]`). */
  interpreter: string[];
  text: string;
}

/**
 * The recipe bodies `just <words>` runs: each named recipe (aliases
 * followed) with its dependencies, arguments bound to its parameters, the
 * default recipe when no word names one. Interpolations get the arguments
 * and string variables; anything else becomes `${JUST_VALUE}`.
 */
export function justBodies(jf: Justfile, words: readonly string[], overrides: Readonly<Record<string, string>>, maxBodies = 256): { bodies: JustBody[]; unresolvable: string[] } {
  const bodies: JustBody[] = [];
  const unresolvable: string[] = [];
  if (jf.unsupported) return { bodies, unresolvable: [jf.unsupported] };
  const calls: { name: string; args: string[] }[] = [];
  if (!words.length) {
    if (!jf.first) return { bodies, unresolvable: ['the justfile has no recipes'] };
    calls.push({ name: jf.first, args: [] });
  }
  for (let i = 0; i < words.length; ) {
    const name = jf.aliases.get(words[i]!) ?? words[i]!;
    const r = jf.recipes.get(name);
    if (!r) {
      unresolvable.push(`no just recipe ${words[i]}${jf.imports ? ' (it may be in an imported file)' : ''}`);
      return { bodies, unresolvable };
    }
    i++;
    const args: string[] = [];
    for (const p of r.params) {
      if (p.variadic) {
        if (p.variadic === '+' && i >= words.length && p.default === undefined) {
          unresolvable.push(`just recipe ${name} needs an argument for ${p.name}`);
          return { bodies, unresolvable };
        }
        args.push(...words.slice(i));
        i = words.length;
      } else if (i < words.length) args.push(words[i++]!);
      else if (p.default === undefined) {
        unresolvable.push(`just recipe ${name} needs an argument for ${p.name}`);
        return { bodies, unresolvable };
      }
    }
    calls.push({ name, args });
  }
  const done = new Set<string>();
  const run = (name: string, args: readonly string[], depth: number): void => {
    const key = `${name} ${args.join(' ')}`;
    if (done.has(key)) return;
    done.add(key);
    const r = jf.recipes.get(jf.aliases.get(name) ?? name);
    if (!r) {
      unresolvable.push(`no just recipe ${name}${jf.imports ? ' (it may be in an imported file)' : ''}`);
      return;
    }
    if (depth > 32 || bodies.length >= maxBodies) {
      unresolvable.push('the just recipes nest too deeply');
      return;
    }
    for (const d of r.before) run(d.name, d.args, depth + 1);
    const values = new Map<string, string>();
    r.params.forEach((p, k) => {
      const v = p.variadic ? args.slice(k).join(' ') : args[k] ?? (p.default === undefined ? undefined : justValue(jf, p.default, overrides));
      if (v !== undefined) values.set(p.name, v);
    });
    const interpolate = (s: string): string =>
      s.replace(/\{\{\{\{/g, '\u0000').replace(/\{\{([\s\S]*?)\}\}/g, (_, expr: string) => {
        const e = expr.trim();
        return values.has(e) ? values.get(e)! : justValue(jf, e, overrides);
      }).replace(/\u0000/g, '{{');
    const script = r.body[0]?.startsWith('#!') || r.attributes.some((a) => a === 'script' || a.startsWith('script('));
    if (script) {
      const shebang = r.body[0]?.startsWith('#!') ? r.body[0]!.slice(2).trim().split(/\s+/) : scriptAttribute(r.attributes) ?? jf.scriptInterpreter;
      bodies.push({ recipe: r.name, mode: 'script', interpreter: shebang, text: interpolate(r.body.join('\n')) });
    } else {
      const lines = r.body.filter((l) => l.trim() && !/^\s*#/.test(l)).map((l) => interpolate(l.replace(/^[@-]+/, '')));
      if (lines.length) bodies.push({ recipe: r.name, mode: 'shell', interpreter: [], text: lines.join('\n') });
    }
    for (const d of r.after) run(d.name, d.args, depth + 1);
  };
  for (const c of calls) run(c.name, c.args, 0);
  return { bodies, unresolvable };
}

/** A default or an interpolation: a string literal, a variable (overrides first), or `${JUST_VALUE}` for anything computed. */
function justValue(jf: Justfile, expr: string, overrides: Readonly<Record<string, string>>): string {
  const lit = justString(expr);
  if (lit !== undefined) return lit;
  if (Object.prototype.hasOwnProperty.call(overrides, expr)) return overrides[expr]!;
  return jf.vars.get(expr) ?? '${JUST_VALUE}';
}

function scriptAttribute(attributes: readonly string[]): string[] | undefined {
  for (const a of attributes) {
    const m = /^script\((.*)\)$/.exec(a);
    if (m) return (m[1]!.match(/"[^"]*"|'[^']*'/g) ?? []).map((s) => s.slice(1, -1));
  }
  return undefined;
}

/** `argv` as one shell command string. */
export function argvText(argv: readonly string[]): string {
  return argv.map(quoteArg).join(' ');
}
