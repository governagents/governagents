/**
 * The classifier offline mode decides with ("allowed only when the local classifier labels them without
 * risk, the local secret scan is clean, and the family has no custom policy",
 * and 1.9, "the offline bundle's embedded classifier and tier map").
 *
 * When the control plane cannot be reached (`./offline.ts`), the hook labels
 * the call itself, with what is compiled into this binary and what it can
 * read on this machine:
 *   - the command classifier and `TIER_MAP` (`@governagents/policy/commands`),
 *     with the same file access `./local-context.ts` gives the online path:
 *     scripts (`npm run`, `make`, `just`, `./x.sh`) resolved through a
 *     size-capped reader and classified by what they run, the developer's git
 *     aliases, and the production signal of `.env` and `.env.local`;
 *   - the secret detectors (`@governagents/policy/classify`: the built-in secret
 *     detectors, plus the tenant's from the cached local profile when there is
 *     one) over the whole payload as the runtime sent it.
 *
 * What it says (`OfflineClassification`, read by `offlineRule`):
 *   - `informational`: the classifier's own action class for the call is
 *     `informational` (`deriveActionClass`, the server's derivation): a read
 *     through the runtime's read tools (Read, Grep, Glob), a prompt, a subagent
 *     task, a web fetch or search (which `networkSend` then denies). No shell
 *     command is informational to the classifier: it cannot tell that a program
 *     only reads (`less` can run a shell), so every shell command is at least a
 *     write there, online and offline;
 *   - `readOnlyCommand`: a shell
 *     command made only of plain read-only commands (`offlineReadOnlyCommand`:
 *     `ls`, `pwd`, `cat`, `git status`, …, in exact shapes), which offline mode
 *     counts as a read like an informational call. The classifier's output is
 *     unchanged; only offline mode reads this, and only when the classifier
 *     found nothing else: no risk id, no path class, no network send;
 *   - `offlineOps`: the offline-safe operations the call is made of
 *     (`offlineSafeOps`), recognised from the command's exact shape, so a
 *     tenant's `offlineSafe` list can match them: `build`, `test`,
 *     `install.lockfile` and `git.commit`. Empty for anything
 *     else, which offline mode then denies as a write not marked safe;
 *   - `riskIds`, `criticalRiskIds`, `approveRiskIds`: every id the call raised,
 *     the resolved scripts' included, with the tiers of the embedded tier map;
 *   - `parsed`: the classifier understood all of it (`command.parsed`);
 *   - `sensitivePathWrite`: a write target with a sensitive path class, or
 *     any target outside the workspace, at the root, in the home directory or
 *     behind a symlink that leaves it;
 *   - `networkSend`: the call talks to another machine (`networkSend`): an
 *     HTTP request the classifier recognised, a command run elsewhere (`ssh`,
 *     `docker exec`), a program or subcommand in `NETWORK_PROGRAMS` or
 *     `NETWORK_SUBCOMMANDS`, in the command or in any script it resolves to;
 *     a web fetch, a web search and every MCP tool. A resolved script the parser
 *     cannot read counts as one, as does every family the classifier has no
 *     view of;
 *   - `scanClean`: the secret scan found nothing and covered the whole payload;
 *   - `classifierVersion` and `tierMapHash`: what this binary embeds, which
 *     `offlineRule` compares with the bundle's claims;
 *   - `agentDefinitionChange`: the call changes an agent definition
 *     file (an `agent-definition` write target, or either agent-definition
 *     risk id), which `offlineRule` denies whatever the bundle says.
 *
 * What it cannot see (docs/dev/offline-mode.md): a program that sends data
 * and is in neither network list, code a script runs that the classifier does
 * not read (that makes `parsed` false, so it is denied), and anything a
 * package's own install scripts do. That is why every offline-safe operation
 * is the tenant's explicit choice and offline mode stays the weakest point.
 *
 * Total: `classifyOffline` never throws; a failure is a null classification,
 * which `offlineRule` denies.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`): only
 * the cedar-free `@governagents/policy/commands`, `/classify` and `/contract`
 * subpaths, the connectors hooks subpath and Node built-ins.
 */
import * as path from 'node:path';
import type { HookEventV2 } from '@governagents/connectors/hooks';
import { scanValue, type Detector } from '@governagents/policy/classify';
import {
  analyseCommand,
  chooseShellDialect,
  classifyCatalogPatterns,
  classifyFileTool,
  CLASSIFIER_VERSION,
  deriveActionClass,
  normalise,
  opForFamily,
  parseCommand,
  pathClassesOf,
  TIER_MAP_HASH,
  type CommandAnalysis,
  type NormalisedSegment,
  type PathContext,
} from '@governagents/policy/commands';
import { emptyClassifierOutput, type ClassifierOutput } from '@governagents/policy/contract';
import { findWorkspaceRoot, nodeLocalFs, readEnvSignals, readGitAliases, shellCommandOf, sizeCappedReader, type LocalFs } from './local-context';
import { BUILTIN_SECRET_DETECTORS } from './local-scan';
import { AGENT_DEFINITION_RISK_IDS, type OfflineClassification, type OfflineClassifier } from './offline';

// ---------------------------------------------------------------------------
// Offline-safe operations
// ---------------------------------------------------------------------------

/** The offline-safe operations (`tenants.settings.hook_offline.offlineSafe`, `OFFLINE_SAFE_OPERATIONS` on the server). */
export const OFFLINE_SAFE_OPS = ['build', 'test', 'install.lockfile', 'git.commit'] as const;
export type OfflineSafeOp = (typeof OFFLINE_SAFE_OPS)[number];

/** A package script named `name` or `name:<anything>` (`build`, `build:web`, `test:unit`). */
const scriptNamed = (name: string) => (s: string | undefined): boolean => s !== undefined && (s === name || (s.startsWith(`${name}:`) && /^[\w.:-]+$/.test(s)));
/** A relative path inside the working directory: no `/` at the start, no `..` segment, no `~`, no variable. */
const relativeInside = (s: string | undefined): boolean => s !== undefined && s !== '' && !s.startsWith('/') && !s.startsWith('~') && !s.startsWith('-') && !/[$`\\]/.test(s) && !s.split('/').includes('..');
/** A Go package pattern inside the module (`./...`, `.`, `./cmd/x`). */
const goPackage = (s: string): boolean => s === '.' || s === './...' || (s.startsWith('./') && relativeInside(s.slice(2)));

/** Every argument is one of `flags`, or (with `operand`) an operand it accepts. */
function onlyArgs(args: readonly string[], flags: readonly string[], operand?: (s: string) => boolean): boolean {
  return args.every((a) => flags.includes(a) || (operand !== undefined && !a.startsWith('-') && operand(a)));
}

const CARGO_FLAGS = ['--release', '--locked', '--offline', '--frozen', '-q', '--quiet', '-v', '--verbose', '--all-targets', '--workspace'];
const PYTEST_FLAGS = ['-q', '-v', '-x', '-s', '--quiet', '--verbose', '--exitfirst'];

/** `git commit` with only local, non-bypassing options: a message, `-a`, a sign-off, quiet or verbose, `--allow-empty`. */
function isLocalCommit(args: readonly string[]): boolean {
  if (args[0] !== 'commit') return false;
  for (let i = 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === '-m' || a === '--message') {
      if (i + 1 >= args.length) return false;
      i += 1;
      continue;
    }
    if (a.startsWith('--message=')) continue;
    // Not `--amend` (history rewrite), `--no-verify`/`-n` (skips the hooks), `--fixup`, `-c`/`-C`, `-F`, `-S` or anything else.
    if (!['-a', '--all', '-s', '--signoff', '-q', '--quiet', '-v', '--verbose', '--allow-empty'].includes(a)) return false;
  }
  return true;
}

/**
 * The offline-safe operation one normalised segment is, or null. The shapes
 * are exact on purpose: the argument list after the program, with combined
 * short flags split, must be one of these, so nothing that changes what runs
 * (`npm --prefix ../other`, `git -c core.hooksPath=…`, `make -f other.mk`)
 * passes.
 */
export function offlineSafeOpOf(seg: Pick<NormalisedSegment, 'program' | 'args'>): OfflineSafeOp | null {
  const a = seg.args;
  const [first, second] = a;
  const one = a.length === 1;
  const two = a.length === 2;
  switch (seg.program) {
    case 'npm':
      if (one && first === 'ci') return 'install.lockfile';
      if (one && (first === 'test' || first === 't')) return 'test';
      if (two && (first === 'run' || first === 'run-script')) return scriptNamed('build')(second) ? 'build' : scriptNamed('test')(second) ? 'test' : null;
      return null;
    case 'pnpm':
    case 'yarn':
      if (one && first === 'build') return 'build';
      if (one && first === 'test') return 'test';
      if (two && first === 'run') return scriptNamed('build')(second) ? 'build' : scriptNamed('test')(second) ? 'test' : null;
      if (two && (first === 'install' || (seg.program === 'pnpm' && first === 'i')) && (second === '--frozen-lockfile' || (seg.program === 'yarn' && second === '--immutable'))) return 'install.lockfile';
      return null;
    case 'bun':
      if (one && first === 'test') return 'test';
      if (two && first === 'run') return scriptNamed('build')(second) ? 'build' : scriptNamed('test')(second) ? 'test' : null;
      if (two && (first === 'install' || first === 'i') && second === '--frozen-lockfile') return 'install.lockfile';
      return null;
    case 'make':
      if (a.length === 0 || (one && (first === 'build' || first === 'all'))) return 'build';
      if (one && (first === 'test' || first === 'check')) return 'test';
      return null;
    case 'cargo':
      if (first === 'build' && onlyArgs(a.slice(1), CARGO_FLAGS)) return 'build';
      if (first === 'test' && onlyArgs(a.slice(1), CARGO_FLAGS)) return 'test';
      if (two && first === 'fetch' && second === '--locked') return 'install.lockfile';
      return null;
    case 'go':
      if (first === 'build' && onlyArgs(a.slice(1), ['-v'], goPackage)) return 'build';
      if (first === 'test' && onlyArgs(a.slice(1), ['-v', '-race', '-short', '-count=1'], goPackage)) return 'test';
      if (two && first === 'mod' && second === 'download') return 'install.lockfile';
      return null;
    case 'tsc': {
      for (let i = 0; i < a.length; i++) {
        if (a[i] === '-p' || a[i] === '--project') { if (!relativeInside(a[i + 1]) && a[i + 1] !== '.') return null; i += 1; continue; }
        if (!['--noEmit', '-b', '--build', '--pretty'].includes(a[i]!)) return null;
      }
      return 'build';
    }
    case 'pytest':
      return onlyArgs(a, PYTEST_FLAGS, relativeInside) ? 'test' : null;
    case 'python':
    case 'python3':
      return first === '-m' && second === 'pytest' && onlyArgs(a.slice(2), PYTEST_FLAGS, relativeInside) ? 'test' : null;
    case 'vitest':
      return a.length === 0 || (one && first === 'run') ? 'test' : null;
    case 'jest':
      return a.length === 0 || (one && first === '--ci') ? 'test' : null;
    case 'git':
      return isLocalCommit(a) ? 'git.commit' : null;
    default:
      return null;
  }
}

/** A redirect that only joins one descriptor to another (`2>&1`); every other redirect writes or reads a file. */
const isDescriptorDup = (r: { op: string; target?: { value: string } }): boolean => (r.op === '>&' || r.op === '<&') && /^(\d+|-)$/.test(r.target?.value ?? '');

/**
 * The offline-safe operations a shell command is made of, in order, or null
 * when any part of it is something else. Every simple command must be at the
 * top level (no subshell, group, loop, substitution or function), joined only
 * by `&&` or `;`, in the foreground, with no redirect beyond `2>&1`, no
 * `VAR=x` prefix, no wrapper (`sudo`, `env`, `npx`, `ssh`), no alias, and a
 * program named bare (`npm`, never `./npm`), and must be one of
 * `offlineSafeOpOf`'s shapes.
 */
export function offlineSafeOps(command: string | readonly string[], ctx: { gitAliases?: Readonly<Record<string, string>> } = {}): OfflineSafeOp[] | null {
  const parsed = parseCommand(command);
  if (!parsed.ok || parsed.segments.length === 0) return null;
  for (const s of parsed.segments) {
    if (s.nesting !== 0 || s.context !== 'top' || s.parent !== -1 || s.pipeline !== -1 || s.background || s.negated) return null;
    if (s.operator !== '' && s.operator !== '&&' && s.operator !== ';') return null;
    if (s.assignments.length || !s.redirects.every(isDescriptorDup)) return null;
  }
  const n = normalise(parsed, ctx.gitAliases ? { gitAliases: ctx.gitAliases } : {});
  if (n.opaque.length || n.segments.length !== parsed.segments.length) return null;
  const ops: OfflineSafeOp[] = [];
  for (const seg of n.segments) {
    if (seg.depth !== 0 || seg.wrappers.length || seg.envPrefixNames.length || seg.remote || seg.runtimeArgs || seg.aliases.length || seg.inlineCode !== '') return null;
    if (seg.programPath !== seg.program) return null;
    const op = offlineSafeOpOf(seg);
    if (!op) return null;
    ops.push(op);
  }
  return ops;
}

// ---------------------------------------------------------------------------
// Plain read-only commands
// ---------------------------------------------------------------------------

/**
 * Programs that print what they read and nothing else: none of their options (GNU or BSD) writes a file, runs another
 * program or talks to the network. `cd` only moves the shell, and the classifier follows it for the paths after it.
 * The file operands of `cat`, `head`, `tail` and `grep` are the classifier's read targets, so a secret path raises
 * `secrets.read` exactly as it does for the runtime's Read tool, and offline mode denies it.
 */
export const READ_ONLY_PROGRAMS: ReadonlySet<string> = new Set(['pwd', 'cd', 'ls', 'cat', 'head', 'tail', 'wc', 'grep', 'egrep', 'fgrep']);
/** Of those, the ones that print names or counts, never a file's content: only these may take an unquoted glob (`ls *.ts`, `wc -l src/*.ts`). */
const NO_CONTENT_PROGRAMS: ReadonlySet<string> = new Set(['pwd', 'cd', 'ls', 'wc']);

/** The git subcommands that only print the repository's state. */
export const GIT_READ_SUBCOMMANDS: ReadonlySet<string> = new Set(['status', 'log', 'show', 'diff', 'branch', 'rev-parse']);

/**
 * Options of `git log`, `git show` and `git diff` that change what is printed and how, never where (`--output`) or
 * through which program (`--ext-diff`, `--textconv`, `--show-signature`): those, and anything not listed, are not a
 * plain read.
 */
const GIT_DISPLAY_FLAGS: ReadonlySet<string> = new Set([
  '-p', '-u', '--patch', '-s', '--no-patch', '--stat', '--shortstat', '--numstat', '--summary', '--name-only', '--name-status', '--raw',
  '--oneline', '--graph', '--decorate', '--no-decorate', '--all', '--reverse', '--no-merges', '--merges', '--first-parent', '--follow',
  '--abbrev-commit', '--no-abbrev-commit', '--pretty', '--source', '--date-order', '--topo-order',
  '--cached', '--staged', '--check', '--word-diff', '-w', '--ignore-all-space', '-b', '--ignore-space-change', '--ignore-blank-lines',
  '-M', '--find-renames', '--no-renames', '--minimal', '--patience', '--histogram', '--full-index',
  '--no-color', '--color=never', '--no-ext-diff', '--no-textconv', '--exit-code', '--quiet',
]);
/** The `--name=value` forms of the same kind (`--format=%h`, `--since=2.weeks`). */
const GIT_DISPLAY_VALUE_PREFIXES: readonly string[] = [
  '--format=', '--pretty=', '--date=', '--since=', '--until=', '--after=', '--before=', '--author=', '--committer=', '--grep=',
  '--max-count=', '--skip=', '--unified=', '--abbrev=', '--stat=', '--diff-filter=', '--decorate=', '--word-diff=',
];
const GIT_STATUS_FLAGS: ReadonlySet<string> = new Set([
  '-s', '--short', '-b', '--branch', '--porcelain', '--porcelain=v1', '--porcelain=v2', '--long', '-v', '--verbose',
  '-u', '-uno', '-unormal', '-uall', '--untracked-files', '--untracked-files=no', '--untracked-files=normal', '--untracked-files=all',
  '--ignored', '--no-renames', '--renames', '--ahead-behind', '--no-ahead-behind', '-z', '--show-stash', '--no-column',
]);
/** Listing forms only: no option that creates, renames, copies, deletes or moves a branch, and (below) no operand. */
const GIT_BRANCH_FLAGS: ReadonlySet<string> = new Set(['-a', '--all', '-r', '--remotes', '-v', '-vv', '--verbose', '--list', '-l', '--show-current', '--no-color', '--color=never', '--no-column']);
const GIT_REV_PARSE_FLAGS: ReadonlySet<string> = new Set([
  '--show-toplevel', '--show-prefix', '--show-cdup', '--abbrev-ref', '--short', '--symbolic-full-name', '--git-dir', '--absolute-git-dir',
  '--git-common-dir', '--is-inside-work-tree', '--is-inside-git-dir', '--is-bare-repository', '--verify', '-q', '--quiet',
]);

function gitDisplayFlag(x: string): boolean {
  if (GIT_DISPLAY_FLAGS.has(x) || /^-\d+$/.test(x) || /^-U\d+$/.test(x) || /^-n\d+$/.test(x)) return true;
  const prefix = GIT_DISPLAY_VALUE_PREFIXES.find((p) => x.startsWith(p));
  if (!prefix) return false;
  // A format placeholder for a signature (`%G?`, `%GS`) makes git run the configured gpg program, as `--show-signature` does.
  return !((prefix === '--format=' || prefix === '--pretty=') && x.includes('%G'));
}

const GIT_FLAG_OK: Readonly<Record<string, (x: string) => boolean>> = {
  status: (x) => GIT_STATUS_FLAGS.has(x) || /^-[sbvz]+$/.test(x),
  log: gitDisplayFlag,
  show: gitDisplayFlag,
  diff: gitDisplayFlag,
  branch: (x) => GIT_BRANCH_FLAGS.has(x) || /^-[arvl]+$/.test(x),
  'rev-parse': (x) => GIT_REV_PARSE_FLAGS.has(x) || /^--short=\d+$/.test(x),
};

/**
 * A git operand (a revision, a path, or `<revision>:<path>`) that names no path the classifier gives a class: `git show
 * HEAD:.env` and `git log -p -- .env` print a secret file's content as surely as `cat .env` does, but the classifier
 * does not read git operands as file targets, so this asks `pathClassesOf` (the classifier's own path classes) here.
 */
function gitOperandOk(x: string, paths: PathContext): boolean {
  if (x === '') return false;
  const classed = (p: string) => p !== '' && pathClassesOf(p, paths).length > 0;
  if (classed(x)) return false;
  const colon = x.indexOf(':');
  return colon < 0 || !classed(x.slice(colon + 1));
}

/** `git [--no-pager] <read subcommand> …` in a listed shape, as `git <subcommand>`; null for anything else. */
function gitReadOnly(seg: Pick<NormalisedSegment, 'words' | 'subcommand'>, paths: PathContext): string | null {
  const words = seg.words.slice(1);
  // No `~`, variable, glob or brace in a git word: every revision and path is what the program receives.
  if (words.some((w) => w.expansions.length > 0 || w.glob)) return null;
  const a = words.map((w) => w.value);
  let i = 0;
  // The only global option: no pager (`-c`, `-C`, `--git-dir`, `--exec-path` and the rest change what runs or where).
  while (a[i] === '--no-pager' || a[i] === '-P') i += 1;
  const sub = a[i];
  if (sub === undefined || !GIT_READ_SUBCOMMANDS.has(sub) || seg.subcommand.split(' ')[0] !== sub) return null;
  const flagOk = GIT_FLAG_OK[sub]!;
  const rest = a.slice(i + 1);
  let pathsOnly = false;
  for (let k = 0; k < rest.length; k++) {
    const x = rest[k]!;
    if (!pathsOnly && x === '--') { pathsOnly = true; continue; }
    if (!pathsOnly && x.startsWith('-')) {
      // `git log -n 5`: the count as its own word.
      if (x === '-n' && (sub === 'log' || sub === 'show') && /^\d+$/.test(rest[k + 1] ?? '')) { k += 1; continue; }
      if (!flagOk(x)) return null;
      continue;
    }
    // `git branch` with an operand creates a branch (or filters a list); only the bare listing is a plain read.
    if (sub === 'branch' || !gitOperandOk(x, paths)) return null;
  }
  return `git ${sub}`;
}

/** The read-only command one normalised segment is (`ls`, `git status`), or null. */
function readOnlyShapeOf(seg: Pick<NormalisedSegment, 'program' | 'words' | 'subcommand'>, paths: PathContext): string | null {
  if (READ_ONLY_PROGRAMS.has(seg.program)) {
    // A glob may reach a file nobody named; only the programs that never print content may take one.
    if (!NO_CONTENT_PROGRAMS.has(seg.program) && seg.words.slice(1).some((w) => w.glob)) return null;
    return seg.program;
  }
  return seg.program === 'git' ? gitReadOnly(seg, paths) : null;
}

/** The control operators a read-only chain may use: in sequence, on success or failure, and plain pipes between them. */
const READ_ONLY_OPERATORS: ReadonlySet<string> = new Set(['', ';', '&&', '||', '|']);

/**
 * P25: the plain read-only commands a shell command is made of (`['ls']`, `['git status', 'head']`), or null when any
 * part of it is something else. Every simple command must be at the top level (no subshell, group, loop, substitution
 * or function), in the foreground, joined only by `;`, `&&`, `||` or a plain pipe `|` into another read-only command,
 * with no redirect beyond joining descriptors (`2>&1`; a write to a file, even `/dev/null`, is not a plain read), no
 * `VAR=x` prefix, no wrapper (`sudo`, `env`, `xargs`, `ssh`), no alias, no expansion but `~`, the program named bare
 * (`ls`, never `./ls`), and one of:
 *   - `pwd`, `cd`, `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `egrep`, `fgrep` with any options (an unquoted glob only
 *     for `pwd`, `cd`, `ls` and `wc`, which never print a file's content);
 *   - `git status`, `git log`, `git show`, `git diff`, `git branch` (listing only) and `git rev-parse`, optionally after
 *     `--no-pager`, with only the display options listed above and operands that name no classed path.
 * A command read as PowerShell or cmd (`chooseShellDialect`) is never one. The caller (`classifyOffline`) also requires
 * the classifier's own output to be clean: parsed, no risk id, no path class, no network send.
 */
export function offlineReadOnlyCommand(command: string | readonly string[], ctx: { gitAliases?: Readonly<Record<string, string>>; toolName?: string; paths?: PathContext } = {}): string[] | null {
  try {
    if (chooseShellDialect(command, ctx.toolName) !== 'posix') return null;
    const parsed = parseCommand(command);
    if (!parsed.ok || parsed.segments.length === 0) return null;
    for (const s of parsed.segments) {
      if (s.nesting !== 0 || s.context !== 'top' || s.parent !== -1 || s.background || s.negated) return null;
      if (!READ_ONLY_OPERATORS.has(s.operator)) return null;
      if (s.assignments.length || !s.redirects.every(isDescriptorDup) || s.words.length === 0) return null;
      if (s.words.some((w) => w.expansions.some((e) => e !== 'tilde'))) return null;
    }
    const n = normalise(parsed, ctx.gitAliases ? { gitAliases: ctx.gitAliases } : {});
    if (n.opaque.length || n.segments.length !== parsed.segments.length) return null;
    const names: string[] = [];
    for (const seg of n.segments) {
      if (seg.depth !== 0 || seg.wrappers.length || seg.envPrefixNames.length || seg.remote || seg.runtimeArgs || seg.aliases.length || seg.inlineCode !== '') return null;
      if (seg.programPath !== seg.program) return null;
      const name = readOnlyShapeOf(seg, ctx.paths ?? {});
      if (!name) return null;
      names.push(name);
    }
    return names;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Network sends
// ---------------------------------------------------------------------------

/** Programs that talk to another machine whatever their arguments. */
export const NETWORK_PROGRAMS: ReadonlySet<string> = new Set([
  'curl', 'wget', 'http', 'https', 'xh', 'httpie', 'aria2c', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ssh', 'scp', 'sftp', 'ftp', 'lftp', 'rsync', 'mosh',
  'aws', 'gcloud', 'gsutil', 'bq', 'az', 'doctl', 'flyctl', 'fly', 'vercel', 'netlify', 'heroku', 'railway', 'wrangler', 'firebase', 'supabase', 'gh', 'glab',
  'kubectl', 'helm', 'terraform', 'tofu', 'pulumi', 'ansible', 'ansible-playbook', 'twine', 'mail', 'sendmail', 'mutt',
]);

/** Program and subcommand pairs that talk to another machine. */
export const NETWORK_SUBCOMMANDS: Readonly<Record<string, readonly string[]>> = {
  git: ['push', 'fetch', 'pull', 'clone', 'ls-remote', 'remote', 'submodule', 'send-email', 'request-pull', 'archive'],
  docker: ['push', 'pull', 'login'],
  podman: ['push', 'pull', 'login'],
  npm: ['publish', 'login', 'adduser', 'unpublish', 'deprecate'],
  pnpm: ['publish', 'login'],
  yarn: ['publish', 'login', 'npm'],
  bun: ['publish'],
  cargo: ['publish', 'login'],
};

function segmentSends(seg: Pick<NormalisedSegment, 'program' | 'subcommand' | 'args' | 'remote' | 'wrappers'>): boolean {
  if (seg.remote || seg.wrappers.some((w) => NETWORK_PROGRAMS.has(w))) return true;
  if (NETWORK_PROGRAMS.has(seg.program)) return true;
  const subs = NETWORK_SUBCOMMANDS[seg.program];
  if (!subs) return false;
  const sub = seg.subcommand.split(' ')[0] || seg.args.find((x) => !x.startsWith('-')) || '';
  return subs.includes(sub);
}

/** Whether a command's own segments talk to another machine; true when it cannot be read at all. */
function commandSends(text: string | readonly string[], gitAliases?: Readonly<Record<string, string>>): boolean {
  const parsed = parseCommand(text);
  if (!parsed.ok) return true;
  return normalise(parsed, gitAliases ? { gitAliases } : {}).segments.some(segmentSends);
}

/**
 * Whether the call talks to another machine: the HTTP request or remote run
 * the classifier recognised, a network program or subcommand in the command
 * or in any script body it resolved to (every resolved body is listed,
 * nested ones included), or a body that does not parse as a command.
 */
export function networkSend(command: string | readonly string[], analysis: Pick<CommandAnalysis, 'output' | 'indirections'>, gitAliases?: Readonly<Record<string, string>>): boolean {
  const http = analysis.output.command.http;
  if (http.method !== '' || http.host !== '' || analysis.output.command.remote !== '') return true;
  if (commandSends(command, gitAliases)) return true;
  return analysis.indirections.some((i) => i.bodies.some((b) => commandSends(b.body, gitAliases)));
}

// ---------------------------------------------------------------------------
// The classification
// ---------------------------------------------------------------------------

const union = (...lists: ReadonlyArray<readonly string[]>): string[] => [...new Set(lists.flat())].sort();

/** A write target with a sensitive path class, or any target outside the workspace, at the root, in the home or through a link that leaves it. */
function writesSensitively(out: ClassifierOutput): boolean {
  const f = out.file;
  return f.pathClasses.some((c) => !c.endsWith(':read')) || f.outsideWorkspace || f.targetsRoot || f.targetsHome || f.symlinkEscape;
}

export interface OfflineClassifierOptions {
  /** The OS account's home directory (the config's `stateDir` parent); null when unknown. */
  home: string | null;
  fs?: LocalFs;
}

export interface OfflineClassifyInput {
  event: HookEventV2;
  /** The runtime's payload as received, before the local scan replaced anything: what the secret scan reads. The event's own fields when absent. */
  payload?: Record<string, unknown> | null;
  /** The secret detectors for the scan: the built-in ones plus the tenant's from the local profile. Built-in only when absent. */
  detectors?: readonly Detector[];
}

/** The secret scan: clean when it covered everything and found no secret. */
function scanIsClean(input: OfflineClassifyInput): boolean {
  const e = input.event;
  const value = input.payload ?? { rawInput: e.rawInput, args: e.args, cwd: e.cwd, toolName: e.toolName };
  const scan = scanValue(value, input.detectors ?? BUILTIN_SECRET_DETECTORS);
  return !scan.limitExceeded && !scan.classes.includes('secret');
}

/** Label one call for offline mode (see the file comment). Never throws: null when it cannot. */
const GIT_WORDED_RISK_IDS: readonly string[] = ['git.history-rewrite', 'git.discard'];

/** `gitFindings` of a shell call; undefined when neither label is there, or it cannot tell. */
function gitFindingsOf(command: Parameters<typeof parseCommand>[0], analysis: CommandAnalysis, gitAliases: ReturnType<typeof readGitAliases>): OfflineClassification['gitFindings'] {
  const ids = GIT_WORDED_RISK_IDS.filter((id) => analysis.output.command.riskIds.includes(id));
  if (ids.length === 0) return undefined;
  try {
    const parsed = parseCommand(command);
    const n = normalise(parsed, { gitAliases });
    const found = classifyCatalogPatterns(n, parsed).findings.filter((f) => ids.includes(f.riskId));
    const movesBranch = found.some((f) => f.detail === 'git reset --hard' && (n.segments[f.segment]?.operands ?? []).some((o) => !['reset', 'HEAD', '@'].includes(o)));
    // A script the call runs, or a rebase (a history rewrite only on a shared branch, which this reading may not know).
    const other = ids.filter((id) => analysis.findings.some((f) => f.riskId === id) || (id === 'git.history-rewrite' && n.segments.some((s) => s.program === 'git' && s.args.includes('rebase'))));
    return { found: found.map((f) => ({ riskId: f.riskId, detail: f.detail })), movesBranch, otherRiskIds: other };
  } catch {
    return undefined;
  }
}

export function classifyOffline(input: OfflineClassifyInput, opts: OfflineClassifierOptions): OfflineClassification | null {
  try {
    const { event } = input;
    const fs = opts.fs ?? nodeLocalFs();
    const cwd = event.cwd && path.isAbsolute(event.cwd) ? path.resolve(event.cwd) : null;
    const found = cwd ? findWorkspaceRoot(fs, cwd) : null;
    const base = { ...(cwd ? { cwd } : {}), ...(found ? { workspaceRoot: found.root } : {}), ...(opts.home ? { home: opts.home } : {}) };
    const reader = sizeCappedReader(fs);
    let out: ClassifierOutput;
    let offlineOps: string[] = [];
    let readOnly: string[] | null = null;
    let sends = false;
    let sensitive = false;
    let gitFindings: OfflineClassification['gitFindings'];
    switch (event.family) {
      case 'shell': {
        const command = shellCommandOf(event);
        if (command === null) return null;
        const gitAliases = readGitAliases(fs, opts.home, found?.gitDir ?? null);
        const envSignals = found ? readEnvSignals(fs, found.root) : null;
        // 2b.1: a runtime's PowerShell tool is read as PowerShell, as the server reads it.
        // A Codex call the runtime keeps open as a terminal or stdin session is `shell.interactive`, offline too.
        const analysis = analyseCommand(command, { ...base, reader, gitAliases, ...(envSignals ? { envSignals } : {}), ...(event.toolName ? { toolName: event.toolName } : {}), ...(event.args?.interactiveSession === true ? { interactiveSession: true } : {}) });
        out = analysis.output;
        offlineOps = offlineSafeOps(command, { gitAliases }) ?? [];
        sends = networkSend(command, analysis, gitAliases);
        sensitive = writesSensitively(out);
        gitFindings = gitFindingsOf(command, analysis, gitAliases);
        // P25: a plain read-only command, only when the classifier itself found nothing: no path class at all (even a
        // read of one, such as `.git/config` or an agent file), no write target, nothing it resolved and judged.
        const shape = offlineReadOnlyCommand(command, { gitAliases, ...(event.toolName ? { toolName: event.toolName } : {}), paths: base });
        if (shape && out.command.parsed && out.file.pathClasses.length === 0 && !sensitive && !sends && analysis.indirections.length === 0) readOnly = shape;
        break;
      }
      case 'file.read':
      case 'file.write':
      case 'file.delete':
        out = classifyFileTool({ family: event.family, toolName: event.toolName, args: event.args ?? {}, rawInput: event.rawInput }, base, reader);
        sensitive = event.family !== 'file.read' && writesSensitively(out);
        break;
      default:
        // Prompts, subagent tasks, web fetches and searches, MCP tools and anything else: nothing to parse here.
        out = emptyClassifierOutput();
        out.op = opForFamily(event.family);
        out.command.parsed = out.op !== '';
        out.classifierVersion = CLASSIFIER_VERSION;
        // A web fetch or search goes out by definition, and an MCP tool runs on a server offline mode cannot see.
        sends = event.family === 'web.fetch' || event.family === 'web.search' || event.family === 'mcp';
        break;
    }
    const riskIds = union(out.command.riskIds, out.file.riskIds);
    return {
      informational: deriveActionClass(out) === 'informational',
      op: out.op,
      offlineOps,
      ...(readOnly ? { readOnlyCommand: readOnly } : {}),
      criticalRiskIds: union(out.command.criticalRiskIds, out.file.criticalRiskIds),
      approveRiskIds: union(out.command.approveRiskIds, out.file.approveRiskIds),
      riskIds,
      ...(gitFindings ? { gitFindings } : {}),
      parsed: out.command.parsed,
      sensitivePathWrite: sensitive,
      networkSend: sends,
      scanClean: scanIsClean(input),
      classifierVersion: CLASSIFIER_VERSION,
      tierMapHash: TIER_MAP_HASH,
      // A read is `agent-definition:read` and raises no id, so it is not a change.
      agentDefinitionChange: out.file.pathClasses.includes('agent-definition') || riskIds.some((id) => AGENT_DEFINITION_RISK_IDS.includes(id)),
    };
  } catch {
    return null;
  }
}

/** The classifier `./main.ts` gives offline mode by default. */
export function embeddedOfflineClassifier(opts: OfflineClassifierOptions): OfflineClassifier {
  return (input) => classifyOffline(input, opts);
}
