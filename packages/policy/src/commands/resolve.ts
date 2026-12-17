/**
 * The indirection resolver ("Indirection is
 * resolved, not trusted").
 *
 * `npm run db:push` says nothing about what it does; the `db:push` script in
 * `package.json` does. `resolveIndirection(segment, reader, opts)` finds what
 * a normalised segment actually runs and returns each body, its SHA-256 and
 * the risk ids the same classifier raises for it:
 *
 *   - `npm`/`pnpm`/`yarn`/`bun run <script>` (and `npm test`, `npm start`,
 *     `pnpm <script>`, `yarn <script>`, `bun <script>`) from the nearest
 *     `package.json`, with its `pre` and `post` scripts;
 *   - `make <target>` from the Makefile (prerequisites, recipes, variables,
 *     the default goal) and `just <recipe>` from the justfile (`make.ts`);
 *   - shell script files: `./seed.sh`, `bash seed.sh`, `source env.sh`,
 *     `sh < script.sh`;
 *   - `python manage.py <cmd>`: Django's own commands from a table, the
 *     project's from `<app>/management/commands/<cmd>.py`.
 *
 * File access is the caller's: `FileReader` is an interface, so this package
 * stays pure and the hook (or an in-memory reader in a replay) supplies it.
 * Every read is size-capped (`MAX_RESOLVE_BYTES`). Bodies that run other
 * bodies are resolved too, up to `MAX_INDIRECTION_DEPTH` levels.
 *
 * Anything that cannot be resolved (no `package.json`, no such script, a
 * file over the cap, a cycle, a workspace filter) is listed in
 * `unresolvable`, and `classifyCommand` raises `shell.opaque` for it: an
 * unresolvable script is gated, never allowed (opaque list).
 *
 * The hook sends the bodies' hashes and risk ids as local verdicts
 * (`IndirectionVerdict`), never the bodies themselves (except the gated
 * excerpt). The server cannot read the developer's files, so it
 * matches a verdict to the segment by kind and name; without one the script
 * is unresolvable there. This reuses this
 * module for the execution-context digest and extends it (workspace
 * filters, Makefile includes, pinned `npx` versions); keep the API stable.
 *
 * Bodies are classified by the same classifier as the command
 * (`classifyCommand` from `./index`, SQL, HTTP and paths included), sharing
 * the call's budgets and nesting through `ctx.resolveState`.
 *
 * Imports only this directory, so `@swayantra/policy/commands` stays free of
 * Cedar. The import of `./index` is a cycle that is resolved at call time:
 * nothing here runs it while the modules load.
 */
import type { ClassifyContext, ExecutionClassification } from './classify-command';
import { classifyCommand } from './index';
import { JUSTFILE_NAMES, MAKEFILE_NAMES, argvText, justBodies, justCall, makeCall, makeRecipes, parseJustfile, parseMakefile } from './make';
import type { ClassifierOutput } from '../contract';
import { programName, type NormalisedSegment } from './normalise';
import { quoteArg, type ParsedWord } from './parse';
import { sha256Hex } from './sha256';
import { windowsPathForm } from './windows-paths';
import { INTERPRETERS, SHELLS } from './wrappers';

/** Bytes read from any one file; a larger file is unresolvable. Matches the parser's own input cap. */
export const MAX_RESOLVE_BYTES = 262_144;
/** Levels of bodies that run other bodies (`npm run a` whose script runs `npm run b`); the next level is unresolvable. */
export const MAX_INDIRECTION_DEPTH = 5;
/** Files read while classifying one call. */
export const MAX_FILE_READS = 64;
/** Bodies resolved while classifying one call. */
export const MAX_RESOLVED_BODIES = 128;

/** File access for the resolver, supplied by the hook. Paths are absolute. */
export interface FileReader {
  /**
   * The file's text, or `null` when it does not exist, is not a regular
   * file, cannot be read, or is larger than `maxBytes`. A reader should read
   * at most `maxBytes + 1` bytes; the resolver checks the size again.
   */
  readFile(path: string, maxBytes: number): string | null;
  /** The path with symlinks resolved, or `null`; optional. */
  realpath?(path: string): string | null;
}

/**
 * A `FileReader` over an in-memory map of absolute paths to text (tests, incident replays). Paths may be written in
 * Windows forms (`C:\\work\\app\\x`, 2b.1): keys and lookups are read in their Git Bash form (`/c/work/app/x`), as the
 * classifier asks for them.
 */
export function memoryFileReader(files: Readonly<Record<string, string>>, symlinks: Readonly<Record<string, string>> = {}): FileReader {
  const key = (p: string): string => normalisePath(windowsPathForm(p));
  const fileMap = new Map(Object.entries(files).map(([k, v]) => [key(k), v] as const));
  const linkMap = new Map(Object.entries(symlinks).map(([k, v]) => [key(k), key(v)] as const));
  const real = (p: string): string => {
    let cur = key(p);
    for (let i = 0; i < 32 && linkMap.has(cur); i++) cur = linkMap.get(cur)!;
    return cur;
  };
  return {
    readFile(path, maxBytes) {
      const p = real(path);
      if (!fileMap.has(p)) return null;
      const text = fileMap.get(p)!;
      return overBytes(text, maxBytes) ? null : text;
    },
    realpath: (path) => real(path),
  };
}

/** What a segment runs indirectly. */
export const INDIRECTION_KINDS = ['package-script', 'make-target', 'just-recipe', 'script-file', 'manage-py'] as const;
export type IndirectionKind = (typeof INDIRECTION_KINDS)[number];

export interface IndirectionRef {
  kind: IndirectionKind;
  /**
   * As the command writes it, so the hook and the server name it the same
   * way: the script (`db:push`), the make targets or just words joined with
   * a space (`""` for the default), the script path (`./seed.sh`), or the
   * management command (`migrate`).
   */
  name: string;
  /** Nothing it names runs (`npm run` with no script, `make -n`, `just --list`, `manage.py help`). */
  informational: boolean;
}

/** Where a resolved body came from. */
export type BodyKind =
  | 'package-script'
  /** `pnpm <name>`, `yarn <name>`: no such script, so the package bin runs. */
  | 'package-bin'
  | 'make-recipe'
  /** `NAME != cmd` and `$(shell …)` in `:=`, which run whenever make reads the file. */
  | 'make-parse'
  | 'just-recipe'
  /** Backticks in justfile assignments, which run whenever just loads the file. */
  | 'just-backtick'
  | 'script-file'
  | 'manage-py'
  /** One of Django's own management commands: no file is read. */
  | 'django-builtin';

export interface ResolvedBody {
  kind: BodyKind;
  /** The script, target, recipe or command name; the path as written for a script file. */
  name: string;
  /** The file the body was read from (absolute); `""` for a built-in. */
  path: string;
  /** SHA-256 of `body` (hex). */
  sha256: string;
  /** What runs. Never sent to the server, except the gated excerpt. */
  body: string;
  /** Every risk id the classifier raises for the body, its own nested bodies included. */
  riskIds: string[];
  /**
   * The ids in `riskIds` at the critical tier in the body, from its own
   * targets and signals (2.2's `tierFor`), so the call that runs it keeps
   * them critical (`npm run clean` whose script is `rm -rf ~`). Absent when
   * there are none.
   */
  criticalRiskIds?: string[];
  /**
   * `true` when the body was not understood in full although nothing in it is
   * opaque (`command.parsed` false: it runs interpreter code the classifier
   * does not judge, such as `node seed.js`), so the call that runs it is not
   * understood in full either. Absent otherwise.
   */
  partial?: true;
  /** 1 for a body the command names, 2 for one that body runs, and so on. */
  depth: number;
}

export interface IndirectionResult {
  /** The indirection the segment is; `undefined` when it is none. */
  ref?: IndirectionRef;
  bodies: ResolvedBody[];
  /** Why part of it cannot be resolved; any entry makes the call `shell.opaque`. */
  unresolvable: string[];
  /** Every file read to resolve it (absolute, and its real path when that differs), for session-authored matching and the digest. */
  paths: string[];
}

/**
 * What the hook tells the server about one indirection segment (a local
 * verdict): hashes and risk ids, never bodies. The server matches it
 * by `kind` and `name`.
 */
export interface IndirectionVerdict {
  kind: IndirectionKind;
  name: string;
  /** The files read (absolute). */
  paths: string[];
  /** SHA-256 of each body, in order. */
  hashes: string[];
  /** Every risk id the bodies raised, unique and sorted. */
  riskIds: string[];
  /** The ids the bodies raised at the critical tier (2.2), unique and sorted; absent when there are none. Like every local verdict, it only adds. */
  criticalRiskIds?: string[];
  /** A body was not understood in full (`ResolvedBody.partial`); absent otherwise. It only takes `command.parsed` away. */
  partial?: true;
}

export interface ResolveOptions {
  /** Where the command runs (absolute). Without it, relative names are unresolvable. */
  cwd?: string;
  home?: string;
  workspaceRoot?: string;
  /** Per-file cap; default `MAX_RESOLVE_BYTES`. */
  maxBytes?: number;
  /** The context the bodies are classified with (session-authored files, env signals, git aliases). */
  context?: ClassifyContext;
  /** @internal Nesting and budgets across one call. */
  state?: ResolveState;
}

/** @internal */
export interface ResolveState {
  depth: number;
  shared: {
    visiting: Set<string>;
    reads: number;
    bodies: number;
    cache: Map<string, string | null>;
    /** Every body resolved in the call, at any depth, so a parent collects its children's. */
    log: ResolvedBody[];
    pathLog: string[];
  };
  /** What the rules found at this depth (`analyseCommand` reads the top one). */
  execution?: ExecutionClassification;
}

/** @internal */
export function newResolveState(): ResolveState {
  return { depth: 0, shared: { visiting: new Set(), reads: 0, bodies: 0, cache: new Map(), log: [], pathLog: [] } };
}

// ---------------------------------------------------------------------------
// Which segments are indirections
// ---------------------------------------------------------------------------

const PACKAGE_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const SCRIPT_EXTENSIONS = /\.(?:sh|bash|zsh|ksh|command)$/i;
const STDIN_PATHS = new Set(['-', '/dev/stdin', '/dev/fd/0', '/proc/self/fd/0']);

/** Is `w` computed, so nothing knows which file it names (`$X`, `$(…)`, `<(…)`, a glob)? A leading `~` is fine. */
export function isComputedWord(w: ParsedWord): boolean {
  return w.glob || w.expansions.some((e) => e !== 'tilde');
}

/**
 * The indirection a segment is, without reading anything: the server uses
 * this to match the hook's verdicts, the hook to decide what to resolve.
 */
export function indirectionOf(seg: NormalisedSegment): IndirectionRef | undefined {
  if (PACKAGE_MANAGERS.has(seg.program)) {
    const call = packageCall(seg);
    if (!call) return undefined;
    return { kind: 'package-script', name: call.script, informational: call.informational };
  }
  if (seg.program === 'make' || seg.program === 'gmake') {
    const call = makeCall(seg.words.slice(1).map((w) => w.value));
    return { kind: 'make-target', name: call.targets.join(' '), informational: call.informational };
  }
  if (seg.program === 'just') {
    const call = justCall(seg.words.slice(1).map((w) => w.value));
    return { kind: 'just-recipe', name: call.command ? `--command ${argvText(call.command)}` : call.words.join(' '), informational: call.informational && !call.command };
  }
  const manage = managePyCall(seg);
  if (manage) return { kind: 'manage-py', name: manage.command, informational: manage.informational };
  // A computed script (`bash <(curl …)`, `source "$X"`) is not an indirection: the opaque rule gates it.
  const script = scriptFileOf(seg);
  if (script && script.word && !isComputedWord(script.word)) return { kind: 'script-file', name: script.word.value, informational: script.informational };
  return undefined;
}

// ---------------------------------------------------------------------------
// Package managers
// ---------------------------------------------------------------------------

interface PackageCall {
  manager: 'npm' | 'pnpm' | 'yarn' | 'bun';
  /** The script named, `""` for none (`npm run` lists the scripts). */
  script: string;
  /** Words passed to the script. */
  args: string[];
  /** `--prefix`, `-C`, `--dir`, `--cwd`, a path-like `--workspace`: the package directory, relative to cwd. */
  dir: string;
  /** `pnpm -w`: the workspace root's `package.json`. */
  workspaceRoot: boolean;
  /** The name may be a package bin rather than a script (`pnpm prisma db push`). */
  binFallback: boolean;
  /** `bun run <file>` / `bun <file>`: a file runs, not a script. */
  file: boolean;
  ifPresent: boolean;
  ignoreScripts: boolean;
  informational: boolean;
  unresolvable?: string;
}

const NPM_RUN = new Set(['run', 'run-script', 'rum', 'urn']);
const NPM_LIFECYCLE: Readonly<Record<string, string>> = { test: 'test', t: 'test', tst: 'test', start: 'start', stop: 'stop', restart: 'restart' };
const NPM_VALUE = new Set(['--prefix', '-C', '--workspace', '-w', '--registry', '--userconfig', '--globalconfig', '--cache', '--loglevel', '--script-shell', '--tag', '--otp', '--omit', '--include', '--node-options', '--before', '--install-strategy']);
const PNPM_VALUE = new Set(['-C', '--dir', '--filter', '-F', '--filter-prod', '--test-pattern', '--changed-files-ignore-pattern', '--reporter', '--loglevel', '--resume-from', '--workspace-concurrency', '--store-dir', '--virtual-store-dir', '--modules-dir', '--lockfile-dir', '--registry']);
const YARN_VALUE = new Set(['--cwd', '--modules-folder', '--cache-folder', '--registry', '--network-timeout', '--mutex', '--use-yarnrc']);
const BUN_VALUE = new Set(['--cwd', '--filter', '-F', '--preload', '-r', '--env-file', '--config', '-c', '--shell', '--elide-lines', '--main-fields', '--define', '-d', '--loader', '-l', '--tsconfig-override', '--conditions', '--inspect']);

/** pnpm's own commands; any other word is a script, or a bin when there is no such script. */
const PNPM_BUILTINS = wordSet(
  'add audit approve-builds bin cat-file cat-index config create dedupe deploy dlx doctor env exec fetch find-hash help ignored-builds import init install i ' +
    'install-test it licenses link ln list ls la ll outdated pack patch patch-commit patch-remove prune publish rebuild rb recursive m multi remove rm uninstall un ' +
    'root run run-script self-update server setup start store t test unlink update up upgrade why catalog sbom',
);
const YARN_BUILTINS = wordSet(
  'access add audit autoclean bin cache check config constraints create dedupe dlx exec explain generate-lock-entry global help import info init install ' +
    'licenses link list login logout node npm outdated owner pack patch patch-commit plugin policies publish rebuild remove run search set stage tag team ' +
    'unlink unplug up upgrade upgrade-interactive version versions why workspace workspaces start test',
);
const BUN_BUILTINS = wordSet(
  'run test x repl exec install i add a remove rm update outdated link unlink pm build init create c upgrade completions discord help publish patch ' +
    'patch-commit audit info why feedback',
);
const RUN_VERBS = wordSet('run run-script');

/** Package-manager flags that take no value. An unknown option before the script fails closed: it may have taken the next word as its value. */
const KNOWN_FLAGS = wordSet(
  '--silent -s --if-present --ignore-scripts --workspaces -ws --include-workspace-root -g --global -q --quiet -d -dd --verbose --foreground-scripts ' +
    '-y --yes -r --recursive -w --workspace-root --parallel --stream --aggregate-output --no-bail --sequential --use-stderr --shell-mode --color ' +
    '--no-color --report-summary --reverse --fail-if-no-match --frozen-lockfile --offline --prefer-offline --json --bun --watch --hot --smol ' +
    '--no-install --help -h --prod --production --dev --non-interactive --no-progress --no-summary',
);

function wordSet(words: string): ReadonlySet<string> {
  return new Set(words.split(/\s+/).filter(Boolean));
}

function packageCall(seg: NormalisedSegment): PackageCall | undefined {
  const manager = seg.program as PackageCall['manager'];
  const words = seg.words.slice(1).map((w) => w.value);
  const call: PackageCall = { manager, script: '', args: [], dir: '', workspaceRoot: false, binFallback: false, file: false, ifPresent: false, ignoreScripts: false, informational: false };
  const valueOpts = manager === 'npm' ? NPM_VALUE : manager === 'pnpm' ? PNPM_VALUE : manager === 'yarn' ? YARN_VALUE : BUN_VALUE;
  const unknown: string[] = [];
  const fail = (reason: string): void => {
    call.unresolvable ??= reason;
  };
  /** Read options from `i` up to the first word that is not one (just the one at `i` when `single`); returns that word's index. */
  const options = (i: number, single = false): number => {
    for (const first = i; i < words.length && (!single || i === first); i++) {
      const w = words[i]!;
      if (w === '--' || !w.startsWith('-') || w.length < 2) return i;
      const eq = w.indexOf('=');
      const name = eq < 0 ? w : w.slice(0, eq);
      const takes = valueOpts.has(name);
      const value = eq >= 0 ? w.slice(eq + 1) : takes ? words[++i] ?? '' : '';
      if (!takes && eq < 0 && !KNOWN_FLAGS.has(name) && !name.startsWith('--no-')) unknown.push(name);
      if (name === '--if-present') call.ifPresent = true;
      if (name === '--ignore-scripts') call.ignoreScripts = true;
      if (name === '--help' || name === '-h') call.informational = true;
      if (name === '--prefix' || name === '--dir' || name === '--cwd' || (name === '-C' && manager !== 'bun')) call.dir = value;
      if (name === '--workspace' || (name === '-w' && manager === 'npm')) {
        if (value.includes('/')) call.dir = value;
        else fail(`${manager} ${name} ${value}: a workspace named by package name`);
      }
      if ((name === '-w' && manager === 'pnpm') || name === '--workspace-root') call.workspaceRoot = true;
      if (['--filter', '-F', '--filter-prod', '-r', '--recursive', '--workspaces', '-ws'].includes(name)) fail(`${manager} ${name}: workspace filters run the script in other packages`);
      if (name === '-g' || name === '--global') fail(`${manager} ${name}: a global package's script`);
      if (name === '--script-shell' && value && !SHELLS.programs.includes(programName(value))) fail(`${manager} runs scripts with ${value}`);
    }
    return i;
  };
  /**
   * The words passed to the script: everything after it, the first `--`
   * dropped. Options before that `--` are also the package manager's own
   * (`npm run test --workspaces`), so their effects apply; they are still
   * passed on, which over-reports.
   */
  const passArgs = (from: number): string[] => {
    const rest = words.slice(from);
    const dd = rest.indexOf('--');
    const before = dd < 0 ? rest : rest.slice(0, dd);
    const seen = unknown.length;
    for (let j = 0; j < before.length; j++) if (before[j]!.startsWith('-') && before[j]!.length > 1) options(from + j, true);
    unknown.length = seen; // after the script, an option it does not know is the script's own
    return [...before.filter((w) => w !== '--if-present'), ...(dd < 0 ? [] : rest.slice(dd + 1))];
  };
  let i = options(0);
  const verb = words[i] === '--' ? '' : words[i] ?? '';
  i++;
  const runVerb = manager === 'npm' ? NPM_RUN.has(verb) : RUN_VERBS.has(verb);
  if (runVerb) {
    i = options(i);
    if (words[i] === '--' || i >= words.length) call.informational = !call.script; // `npm run` lists the scripts
    else {
      call.script = words[i]!;
      call.args = passArgs(i + 1);
      if (manager === 'bun' && isFileLike(call.script)) call.file = true;
    }
  } else if (manager === 'npm' && Object.prototype.hasOwnProperty.call(NPM_LIFECYCLE, verb)) {
    call.script = NPM_LIFECYCLE[verb]!;
    call.args = passArgs(i);
  } else if ((manager === 'pnpm' || manager === 'yarn') && (verb === 'test' || verb === 't' || verb === 'start')) {
    call.script = verb === 't' ? 'test' : verb;
    call.args = passArgs(i);
  } else if (verb && ((manager === 'pnpm' && !PNPM_BUILTINS.has(verb)) || (manager === 'yarn' && !YARN_BUILTINS.has(verb)))) {
    call.script = verb;
    call.binFallback = true;
    call.args = passArgs(i);
  } else if (verb && manager === 'bun' && !BUN_BUILTINS.has(verb)) {
    call.script = verb;
    call.file = isFileLike(verb);
    call.args = passArgs(i);
  } else if (manager === 'yarn' && (verb === 'workspace' || verb === 'workspaces')) {
    call.script = words.slice(i).join(' ');
    fail(`yarn ${verb} runs a script in other packages`);
  } else {
    // Not a script (an install, a publish, help) unless an unknown option hid the verb.
    const hidden = words.slice(i).find((w) => NPM_RUN.has(w) || w === 'test' || w === 'start');
    if (!unknown.length || !hidden) return undefined;
    call.script = words.slice(words.indexOf(hidden) + 1).find((w) => !w.startsWith('-')) ?? hidden;
  }
  if (unknown.length) fail(`${manager}: unknown option ${[...new Set(unknown)].join(', ')} before the script`);
  return call;
}

function isFileLike(name: string): boolean {
  return /\.(?:[cm]?[jt]sx?|json)$/i.test(name) || name.includes('/');
}

// ---------------------------------------------------------------------------
// Script files
// ---------------------------------------------------------------------------

interface ScriptFile {
  /** The word naming the script, or undefined when the shell reads its script from standard input. */
  word?: ParsedWord;
  /** The script is run by this shell, whatever its `#!` line says (`bash x`, `source x`). */
  forcedShell: boolean;
  informational: boolean;
  /** The shell reads its script from standard input (`sh`, `bash -s`, `sh -`, `sh /dev/stdin`). */
  stdin: boolean;
  /** `-i`. */
  interactiveFlag: boolean;
}

/** How a shell segment gets its script: `bash x.sh`, `sh -s`, `source x`, `./x.sh`, or nothing (`bash`). */
export function shellScriptOf(seg: NormalisedSegment): ScriptFile | undefined {
  return scriptFileOf(seg, true);
}

function scriptFileOf(seg: NormalisedSegment, includeStdin = false): ScriptFile | undefined {
  const words = seg.words;
  if (seg.program === 'source' || seg.program === '.') {
    const w = words[1]?.value === '-p' ? words[3] : words[1];
    return w ? { word: w, forcedShell: true, informational: false, stdin: false, interactiveFlag: false } : undefined;
  }
  if (SHELLS.programs.includes(seg.program) && !seg.inlineCode) {
    let stdin = false;
    let interactiveFlag = false;
    let informational = false;
    let i = 1;
    for (; i < words.length; i++) {
      const w = words[i]!.value;
      if (w === '--' || w === '-') {
        i++;
        break;
      }
      if (w.startsWith('--')) {
        if (w === '--version' || w === '--help') informational = true;
        if (w === '--rcfile' || w === '--init-file') i++;
        continue;
      }
      if ((w.startsWith('-') || w.startsWith('+')) && w.length > 1) {
        for (let j = 1; j < w.length; j++) {
          const c = w[j]!;
          if (c === 's' && w[0] === '-') stdin = true;
          if (c === 'i' && w[0] === '-') interactiveFlag = true;
          if (c === 'n' && w[0] === '-') informational = true;
          if (SHELLS.valueOptions.includes(c)) {
            i++;
            break;
          }
        }
        continue;
      }
      break;
    }
    const operand = stdin ? undefined : words[i];
    if (operand && !STDIN_PATHS.has(operand.value)) return { word: operand, forcedShell: true, informational, stdin: false, interactiveFlag };
    // `sh < script.sh`: the redirect names the script.
    const from = stdinRedirect(seg);
    if (from?.op === '<' && from.target && !STDIN_PATHS.has(from.target.value)) return { word: from.target, forcedShell: true, informational, stdin: false, interactiveFlag };
    return includeStdin ? { forcedShell: true, informational, stdin: true, interactiveFlag } : undefined;
  }
  if (seg.programPath.includes('/') && SCRIPT_EXTENSIONS.test(seg.programPath)) {
    return { word: seg.words[0]!, forcedShell: false, informational: false, stdin: false, interactiveFlag: false };
  }
  return undefined;
}

/** The redirect that gives the segment's standard input, if any (`<`, `<<`, `<<<`, `<&`), the last one winning. */
export function stdinRedirect(seg: NormalisedSegment): { op: string; target?: ParsedWord; heredoc: boolean } | undefined {
  let out: { op: string; target?: ParsedWord; heredoc: boolean } | undefined;
  for (const r of seg.origin?.redirects ?? []) {
    if (r.fd !== '' && r.fd !== '0') continue;
    if (r.op === '<' || r.op === '<<' || r.op === '<<-' || r.op === '<<<' || r.op === '<&' || r.op === '<>') {
      out = { op: r.op, ...(r.target ? { target: r.target } : {}), heredoc: r.heredoc !== undefined };
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// python manage.py
// ---------------------------------------------------------------------------

interface ManagePyCall {
  /** The `manage.py` word as written. */
  script: ParsedWord;
  command: string;
  args: string[];
  informational: boolean;
}

const PYTHON = INTERPRETERS.find((s) => s.language === 'python')!;

function managePyCall(seg: NormalisedSegment): ManagePyCall | undefined {
  let i: number;
  if (programName(seg.programPath) === 'manage.py') i = 0;
  else if (PYTHON.match.test(seg.program) && !seg.inlineCode) {
    i = 1;
    for (; i < seg.words.length; i++) {
      const w = seg.words[i]!.value;
      if (w === '--') {
        i++;
        break;
      }
      if (!w.startsWith('-') || w === '-') break;
      if (w.startsWith('--')) continue;
      if ([...w.slice(1)].some((c) => PYTHON.stopShort.includes(c))) return undefined;
      const last = w[w.length - 1]!;
      if (w.length === 2 && PYTHON.valueShort.includes(last)) i++;
    }
    if (programName(seg.words[i]?.value ?? '') !== 'manage.py') return undefined;
  } else return undefined;
  const script = seg.words[i]!;
  const rest = seg.words.slice(i + 1).map((w) => w.value);
  const k = rest.findIndex((w) => !w.startsWith('-'));
  const command = k < 0 ? '' : rest[k]!;
  const args = k < 0 ? [] : rest.slice(k + 1);
  const informational = !command || command === 'help' || command === 'version' || rest.includes('--help') || rest.includes('-h') || rest.includes('--version');
  return { script, command, args, informational };
}

/** Django's own management commands (and two common django-extensions ones), with what they raise. A project command of the same name wins. */
export const DJANGO_BUILTIN_COMMANDS: Readonly<Record<string, readonly string[]>> = {
  check: [], compilemessages: [], createcachetable: [], dbshell: ['shell.interactive'], diffsettings: [], dumpdata: [], flush: ['db.truncate'],
  inspectdb: [], loaddata: [], makemessages: [], makemigrations: [], migrate: ['db.schema-push'], optimizemigration: [], runserver: [],
  sendtestemail: [], shell: ['shell.interactive'], showmigrations: [], sqlflush: [], sqlmigrate: [], sqlsequencereset: [], squashmigrations: [],
  startapp: [], startproject: [], test: [], testserver: [], changepassword: [], createsuperuser: [], remove_stale_contenttypes: [],
  clearsessions: [], collectstatic: [], findstatic: [], ogrinspect: [], reset_db: ['db.reset'], shell_plus: ['shell.interactive'],
};

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

/** Resolve what `segment` runs. A segment that is not an indirection gives `{ bodies: [], unresolvable: [], paths: [] }`. */
export function resolveIndirection(segment: NormalisedSegment, reader: FileReader, opts: ResolveOptions = {}): IndirectionResult {
  const ref = indirectionOf(segment);
  const out: IndirectionResult = { ...(ref ? { ref } : {}), bodies: [], unresolvable: [], paths: [] };
  if (!ref || ref.informational) return out;
  const r = new Resolver(reader, opts, out);
  const state = opts.state ?? newResolveState();
  if (state.depth >= MAX_INDIRECTION_DEPTH) {
    out.unresolvable.push(`scripts that run scripts are nested more than ${MAX_INDIRECTION_DEPTH} levels deep`);
    return out;
  }
  try {
    if (ref.kind === 'package-script') r.packageScript(segment, state);
    else if (ref.kind === 'make-target') r.make(segment, state);
    else if (ref.kind === 'just-recipe') r.just(segment, state);
    else if (ref.kind === 'manage-py') r.managePy(segment, state);
    else r.scriptFile(segment, state);
  } catch (err) {
    /* A resolver bug must not allow: the script is unresolvable. */
    out.unresolvable.push(`resolver error: ${err instanceof Error ? err.message : String(err)}`);
  }
  out.paths = [...new Set(out.paths)];
  return out;
}

/** The verdict the hook sends for one resolved segment. */
export function indirectionVerdict(result: IndirectionResult): IndirectionVerdict | undefined {
  if (!result.ref || result.ref.informational || result.unresolvable.length) return undefined;
  return {
    kind: result.ref.kind,
    name: result.ref.name,
    paths: [...result.paths],
    hashes: result.bodies.map((b) => b.sha256),
    riskIds: [...new Set(result.bodies.flatMap((b) => b.riskIds))].sort(),
    ...criticalOf(result.bodies),
    ...(result.bodies.some((b) => b.partial) ? { partial: true as const } : {}),
  };
}

/** `{ criticalRiskIds }` over bodies or verdicts, or `{}` when none is critical (2.2). */
export function criticalOf(items: readonly { criticalRiskIds?: readonly string[] }[]): { criticalRiskIds?: string[] } {
  const ids = [...new Set(items.flatMap((b) => b.criticalRiskIds ?? []))].sort();
  return ids.length ? { criticalRiskIds: ids } : {};
}

class Resolver {
  private readonly maxBytes: number;
  private readonly cwd: string | undefined;

  constructor(
    private readonly reader: FileReader,
    private readonly opts: ResolveOptions,
    private readonly out: IndirectionResult,
  ) {
    this.maxBytes = opts.maxBytes ?? MAX_RESOLVE_BYTES;
    const cwd = opts.cwd ?? opts.context?.cwd;
    this.cwd = cwd === undefined ? undefined : resolvePath(undefined, cwd);
  }

  private unresolvable(reason: string): void {
    this.out.unresolvable.push(reason);
  }

  private path(p: string, base = this.cwd): string | undefined {
    return resolvePath(base, p, this.opts.home ?? this.opts.context?.home);
  }

  /** Read a file through the cache and the budget. */
  private read(path: string, state: ResolveState): string | null {
    const cache = state.shared.cache;
    if (cache.has(path)) {
      const hit = cache.get(path)!;
      if (hit !== null) this.recordPath(path, state);
      return hit;
    }
    if (++state.shared.reads > MAX_FILE_READS) {
      this.unresolvable(`more than ${MAX_FILE_READS} files read for one command`);
      cache.set(path, null);
      return null;
    }
    let text: string | null = null;
    try {
      text = this.reader.readFile(path, this.maxBytes);
    } catch {
      text = null;
    }
    if (text !== null && overBytes(text, this.maxBytes)) text = null;
    cache.set(path, text);
    if (text !== null) this.recordPath(path, state);
    return text;
  }

  private recordPath(path: string, state: ResolveState): void {
    const paths = [path];
    try {
      const readReal = this.reader.realpath?.(path);
      const real = readReal ? resolvePath(undefined, readReal) ?? readReal : null;
      if (real && real !== path) paths.push(real);
    } catch {
      /* no real path: the path as read */
    }
    this.out.paths.push(...paths);
    state.shared.pathLog.push(...paths);
  }

  private record(body: ResolvedBody, state: ResolveState): void {
    this.out.bodies.push(body);
    state.shared.log.push(body);
  }

  /** Classify a body (a shell string or an argv) one level deeper and record it. */
  private body(kind: BodyKind, name: string, path: string, text: string, run: string | readonly string[], cwd: string | undefined, state: ResolveState): void {
    if (++state.shared.bodies > MAX_RESOLVED_BODIES) {
      this.unresolvable(`more than ${MAX_RESOLVED_BODIES} scripts resolved for one command`);
      return;
    }
    const key = `${kind}\u0000${path}\u0000${name}`;
    if (state.shared.visiting.has(key)) {
      this.unresolvable(`${name} runs itself`);
      return;
    }
    state.shared.visiting.add(key);
    const inner: ResolveState = { depth: state.depth + 1, shared: state.shared };
    const mark = state.shared.log.length;
    const pathMark = state.shared.pathLog.length;
    let output: ClassifierOutput;
    try {
      const { indirections: _verdicts, ...context } = this.opts.context ?? {};
      void _verdicts; // the server's verdicts never apply under a reader
      output = classifyCommand(run, { ...context, reader: this.reader, ...(cwd ? { cwd } : {}), resolveState: inner }, this.reader);
    } finally {
      state.shared.visiting.delete(key);
    }
    const nested = state.shared.log.slice(mark);
    this.out.paths.push(...state.shared.pathLog.slice(pathMark));
    const riskIds = [...new Set([...output.command.riskIds, ...output.file.riskIds])].sort();
    const critical = criticalOf([{ criticalRiskIds: [...output.command.criticalRiskIds, ...output.file.criticalRiskIds] }]);
    const partial = !output.command.parsed && !riskIds.includes('shell.opaque') ? { partial: true as const } : {};
    this.record({ kind, name, path, sha256: sha256Hex(text), body: text, riskIds, ...critical, ...partial, depth: inner.depth }, state);
    this.out.bodies.push(...nested);
  }

  // -------------------------------------------------------------------------

  packageScript(seg: NormalisedSegment, state: ResolveState): void {
    const call = packageCall(seg)!;
    if (call.unresolvable) return this.unresolvable(call.unresolvable);
    if (call.file) return; // `bun run seed.ts` runs a file; it is classified by program, like `node seed.js`.
    let pkgPath: string | undefined;
    let text: string | null = null;
    const root = this.opts.workspaceRoot ?? this.opts.context?.workspaceRoot;
    const start = call.workspaceRoot ? (root ? resolvePath(undefined, root) : undefined) : call.dir ? this.path(call.dir) : this.cwd;
    if (!start) return this.unresolvable(call.workspaceRoot ? `${call.manager} -w: the workspace root is not known` : `${call.manager} ${call.script}: the working directory is not known`);
    if (call.dir || call.workspaceRoot) {
      pkgPath = joinPath(start, 'package.json');
      text = this.read(pkgPath, state);
    } else {
      for (let dir: string | undefined = start, k = 0; dir && k < 32; dir = parentDir(dir), k++) {
        const p = joinPath(dir, 'package.json');
        text = this.read(p, state);
        if (text !== null) {
          pkgPath = p;
          break;
        }
      }
    }
    if (text === null || !pkgPath) return this.unresolvable(`${call.manager} ${call.script}: no package.json could be read`);
    let scripts: Record<string, unknown>;
    try {
      const pkg = JSON.parse(text) as { scripts?: unknown };
      scripts = pkg && typeof pkg === 'object' && pkg.scripts && typeof pkg.scripts === 'object' ? (pkg.scripts as Record<string, unknown>) : {};
    } catch {
      return this.unresolvable(`${pkgPath} is not valid JSON`);
    }
    const dir = parentDir(pkgPath) ?? start;
    const has = (n: string): boolean => Object.prototype.hasOwnProperty.call(scripts, n) && typeof scripts[n] === 'string';
    const run = (n: string, args: readonly string[]): void => {
      const own = scripts[n] as string;
      const text = args.length ? `${own} ${args.map(quoteArg).join(' ')}` : own;
      this.body('package-script', n, pkgPath!, own, text, dir, state);
    };
    const withHooks = (n: string, args: readonly string[]): void => {
      // npm, yarn 1 and bun run `pre<name>` and `post<name>`; pnpm and yarn 2+ do not by default. Reading them always over-reports, which is the safe side.
      if (!call.ignoreScripts && has(`pre${n}`)) run(`pre${n}`, []);
      run(n, args);
      if (!call.ignoreScripts && has(`post${n}`)) run(`post${n}`, []);
    };
    const name = call.script;
    if (has(name)) return withHooks(name, call.args);
    if (call.manager === 'npm' && name === 'restart' && (has('stop') || has('start'))) {
      if (has('stop')) withHooks('stop', []);
      if (has('start')) withHooks('start', call.args);
      return;
    }
    if (call.manager === 'npm' && name === 'start') {
      // npm's default start script.
      return this.body('package-script', 'start', pkgPath, 'node server.js', ['node', 'server.js', ...call.args], dir, state);
    }
    if (call.ifPresent) return;
    if (call.binFallback) {
      // `pnpm prisma db push`: no such script, so pnpm runs the package bin.
      const argv = [name, ...call.args];
      return this.body('package-bin', name, pkgPath, argvText(argv), argv, dir, state);
    }
    this.unresolvable(`no script "${name}" in ${pkgPath}`);
  }

  make(seg: NormalisedSegment, state: ResolveState): void {
    const call = makeCall(seg.words.slice(1).map((w) => w.value));
    if (call.unresolvable) return this.unresolvable(call.unresolvable);
    let dir = this.cwd;
    for (const d of call.dirs) dir = this.path(d, dir);
    if (!dir) return this.unresolvable('make: the working directory is not known');
    let text = '';
    let file = '';
    if (call.files.length) {
      for (const f of call.files) {
        const p = this.path(f, dir);
        const t = p ? this.read(p, state) : null;
        if (t === null || !p) return this.unresolvable(`make -f ${f}: the file could not be read`);
        text += `${t}\n`;
        file ||= p;
      }
    } else {
      for (const n of MAKEFILE_NAMES) {
        const p = joinPath(dir, n);
        const t = this.read(p, state);
        if (t !== null) {
          text = t;
          file = p;
          break;
        }
      }
      if (!file) return this.unresolvable(`make: no Makefile in ${dir}`);
    }
    const mf = parseMakefile(text);
    const goals = call.targets.length ? call.targets : mf.defaultGoal ? [mf.defaultGoal] : [];
    if (!goals.length) return this.unresolvable(`make: ${file} has no target to run`);
    // `!=` and `$(shell …)` in `:=` run whenever make reads the file, even under `-n`.
    for (const cmd of mf.parseTimeCommands) this.body('make-parse', file, file, cmd, cmd, dir, state);
    const { recipes, unresolvable } = makeRecipes(mf, goals, call, dir);
    for (const u of unresolvable) this.unresolvable(u);
    for (const r of recipes) this.body('make-recipe', r.target, file, r.text, r.text, dir, state);
  }

  just(seg: NormalisedSegment, state: ResolveState): void {
    const call = justCall(seg.words.slice(1).map((w) => w.value));
    if (call.unresolvable) return this.unresolvable(call.unresolvable);
    const base = call.dir ? this.path(call.dir) : this.cwd;
    if (!base) return this.unresolvable('just: the working directory is not known');
    let file = '';
    let text: string | null = null;
    if (call.file) {
      const p = this.path(call.file, base);
      text = p ? this.read(p, state) : null;
      if (text === null || !p) return this.unresolvable(`just --justfile ${call.file}: the file could not be read`);
      file = p;
    } else {
      outer: for (let dir: string | undefined = base, k = 0; dir && k < 32; dir = parentDir(dir), k++) {
        for (const n of JUSTFILE_NAMES) {
          const p = joinPath(dir, n);
          const t = this.read(p, state);
          if (t !== null) {
            text = t;
            file = p;
            break outer;
          }
        }
      }
      if (text === null) return this.unresolvable(`just: no justfile in ${base} or above it`);
    }
    const dir = parentDir(file) ?? base;
    if (call.command) {
      if (!call.command.length) return;
      return this.body('just-recipe', '--command', file, argvText(call.command), call.command, call.dir ? base : this.cwd, state);
    }
    const jf = parseJustfile(text);
    for (const b of jf.backticks) this.body('just-backtick', file, file, b, b, dir, state);
    const { bodies, unresolvable } = justBodies(jf, call.words, call.overrides);
    for (const u of unresolvable) this.unresolvable(u);
    for (const b of bodies) {
      if (b.mode === 'shell') {
        this.body('just-recipe', b.recipe, file, b.text, b.text, dir, state);
        continue;
      }
      const run = interpreterRun(b.interpreter, b.text);
      if (!run) this.unresolvable(`just recipe ${b.recipe} runs with ${b.interpreter.join(' ')}`);
      else this.body('just-recipe', b.recipe, file, b.text, run, dir, state);
    }
  }

  scriptFile(seg: NormalisedSegment, state: ResolveState): void {
    const sf = scriptFileOf(seg)!;
    const word = sf.word!;
    if (isComputedWord(word)) return this.unresolvable(`the script is computed: ${word.raw}`);
    const p = this.path(word.value);
    if (!p) return this.unresolvable(`${word.value}: the script's directory is not known`);
    const text = this.read(p, state);
    if (text === null) return this.unresolvable(`${word.value}: the script could not be read`);
    if (text.includes('\u0000')) return this.unresolvable(`${word.value} is not a text script`);
    const dir = this.cwd;
    if (sf.forcedShell) return this.body('script-file', word.value, p, text, text, dir, state);
    const shebang = /^#!\s*(.*)/.exec(text)?.[1]?.trim().split(/\s+/);
    if (!shebang) return this.body('script-file', word.value, p, text, text, dir, state); // no `#!`: the shell runs it with sh
    const run = interpreterRun(shebang, text);
    if (!run) return this.unresolvable(`${word.value} runs with ${shebang.join(' ')}`);
    this.body('script-file', word.value, p, text, run, dir, state);
  }

  managePy(seg: NormalisedSegment, state: ResolveState): void {
    const call = managePyCall(seg)!;
    const managePath = this.path(call.script.value);
    const builtin = Object.prototype.hasOwnProperty.call(DJANGO_BUILTIN_COMMANDS, call.command) ? DJANGO_BUILTIN_COMMANDS[call.command]! : undefined;
    const projectRoot = managePath ? parentDir(managePath) : undefined;
    const own = managePath && projectRoot ? this.djangoCommandFile(managePath, projectRoot, call.command, state) : undefined;
    if (own) return this.body('manage-py', call.command, own.path, own.text, ['python', '-c', own.text], projectRoot, state);
    if (builtin) {
      if (call.command === 'shell') {
        const k = call.args.findIndex((a) => a === '-c' || a === '--command' || a.startsWith('--command='));
        if (k >= 0) {
          const a = call.args[k]!;
          const code = a.startsWith('--command=') ? a.slice('--command='.length) : call.args[k + 1] ?? '';
          return this.body('django-builtin', 'shell', '', code, ['python', '-c', code], projectRoot, state);
        }
        if (stdinRedirect(seg) || (seg.origin?.stage ?? -1) > 0) return this.unresolvable('manage.py shell reads its code from standard input');
      }
      if (call.command === 'dbshell' && (stdinRedirect(seg) || (seg.origin?.stage ?? -1) > 0)) return; // SQL from standard input: the SQL classifier
      const risk = call.command === 'dbshell' && call.args.includes('--') ? [] : [...builtin];
      this.record({ kind: 'django-builtin', name: call.command, path: '', sha256: sha256Hex(`django:${call.command}`), body: '', riskIds: risk, depth: state.depth + 1 }, state);
      return;
    }
    this.unresolvable(`manage.py ${call.command}: no such command in the project's apps`);
  }

  /** The project's own `<app>/management/commands/<command>.py`, from `manage.py`'s settings module and `INSTALLED_APPS`. */
  private djangoCommandFile(managePath: string, root: string, command: string, state: ResolveState): { path: string; text: string } | undefined {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(command)) return undefined;
    const manage = this.read(managePath, state);
    if (manage === null) return undefined;
    const settings = /DJANGO_SETTINGS_MODULE['"]\s*,\s*['"]([\w.]+)['"]/.exec(manage)?.[1];
    if (!settings) return undefined;
    const base = settings.replace(/\./g, '/');
    const candidates = [`${base}.py`, `${base}/__init__.py`, `${base}/base.py`];
    const apps: string[] = [];
    for (const c of candidates) {
      const t = this.read(joinPath(root, c), state);
      if (t === null) continue;
      apps.push(...installedApps(t));
      for (const m of t.matchAll(/^from\s+\.(\w+)\s+import\s+\*/gm)) {
        const sib = this.read(joinPath(root, `${base.replace(/\/[^/]*$/, '')}/${m[1]}.py`), state) ?? this.read(joinPath(root, `${base}/${m[1]}.py`), state);
        if (sib !== null) apps.push(...installedApps(sib));
      }
      if (apps.length) break;
    }
    for (const app of apps) {
      if (app.startsWith('django.')) continue;
      const mod = app.replace(/\.apps\.[A-Z]\w*$/, '').replace(/\.[A-Z]\w*$/, '');
      const p = joinPath(root, `${mod.replace(/\./g, '/')}/management/commands/${command}.py`);
      const t = this.read(p, state);
      if (t !== null) return { path: p, text: t };
    }
    return undefined;
  }
}

function installedApps(settings: string): string[] {
  const out: string[] = [];
  for (const m of settings.matchAll(/INSTALLED_APPS\s*\+?=\s*[([]/g)) {
    const open = m.index! + m[0].length - 1;
    const close = settings.indexOf(settings[open] === '(' ? ')' : ']', open);
    const list = settings.slice(open + 1, close < 0 ? undefined : close);
    for (const s of list.matchAll(/['"]([\w.]+)['"]/g)) out.push(s[1]!);
  }
  return out;
}

/** How a script with this interpreter (`#!` words or a just `[script]`) is classified, or undefined when it cannot be. */
function interpreterRun(interp: readonly string[], text: string): string | string[] | undefined {
  let words = [...interp];
  if (words.length && programName(words[0]!) === 'env') {
    words = words.slice(1);
    while (words.length && (words[0]!.startsWith('-') || /^[A-Za-z_]\w*=/.test(words[0]!))) {
      if (words[0] === '-u' || words[0] === '--unset' || words[0] === '-C' || words[0] === '--chdir') words = words.slice(1);
      words = words.slice(1);
    }
  }
  const program = words[0] ? programName(words[0]) : '';
  if (!program) return undefined;
  if (SHELLS.programs.includes(program)) return text;
  const spec = INTERPRETERS.find((s) => s.match.test(program));
  if (!spec) return undefined;
  const code = text.replace(/^#![^\n]*\n?/, '');
  if (spec.codeShort) return [program, `-${spec.codeShort[0]}`, code];
  if (spec.codeSubcommand) return [program, spec.codeSubcommand, code];
  return undefined;
}

// ---------------------------------------------------------------------------
// Paths (POSIX; no `node:path`, so the browser runner can use this too)
// ---------------------------------------------------------------------------

/**
 * `p` made absolute against `base`: `~` and `$HOME` from `home`. Undefined
 * when it cannot be (a relative path with no base, `~` with no home, a
 * variable or substitution in the path).
 */
export function resolvePath(base: string | undefined, p: string, home?: string): string | undefined {
  // 2b.1: Windows and Git Bash forms (`C:\\x`, `%USERPROFILE%`, `$env:USERPROFILE`) read as `paths.ts` reads them (`/c/x`, `~`).
  let path = windowsPathForm(p);
  if (base !== undefined) base = windowsPathForm(base);
  if (home !== undefined) home = windowsPathForm(home);
  if (path === '~' || path.startsWith('~/') || path === '$HOME' || path.startsWith('$HOME/') || path.startsWith('${HOME}/')) {
    if (!home) return undefined;
    path = home + path.slice(path.startsWith('${HOME}') ? '${HOME}'.length : path.startsWith('$HOME') ? '$HOME'.length : 1);
  }
  if (/[$`]/.test(path) || path.startsWith('~')) return undefined;
  if (path.startsWith('/')) return normalisePath(path);
  if (!base || !base.startsWith('/')) return undefined;
  return normalisePath(`${base}/${path}`);
}

/** Collapse `//`, `.` and `..` in an absolute POSIX path. */
export function normalisePath(p: string): string {
  const parts: string[] = [];
  for (const part of p.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') parts.pop();
    else parts.push(part);
  }
  return `/${parts.join('/')}`;
}

function joinPath(dir: string, name: string): string {
  return normalisePath(`${dir}/${name}`);
}

function parentDir(p: string): string | undefined {
  if (p === '/' || !p.startsWith('/')) return undefined;
  const k = p.lastIndexOf('/');
  return k <= 0 ? '/' : p.slice(0, k);
}

const encoder = new TextEncoder();

/** Is `text` more than `max` UTF-8 bytes? A UTF-16 unit is at least 1 and at most 3 bytes, so only strings in between are encoded. */
function overBytes(text: string, max: number): boolean {
  if (text.length > max) return true;
  if (text.length * 3 <= max) return false;
  return encoder.encode(text).length > max;
}
