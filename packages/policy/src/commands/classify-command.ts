/**
 * Indirection, opaque execution and interactive shells: the segment rules.1a3, which `classifyCommand` (`index.ts`) runs through
 * `applyExecution` after the parser, the normaliser and the sub-classifiers.
 *
 *   - **Indirection is resolved, not trusted**. `npm run db:push`,
 *     `make deploy`, `just seed`, `./seed.sh` and `python manage.py <cmd>`
 *     are classified by what they run (`resolve.ts`), with the whole
 *     classifier: on the laptop through `ctx.reader`, on the server through
 *     the hook's verdicts (`ctx.indirections`). A script that cannot be
 *     resolved is `shell.opaque`.
 *   - **Opaque execution gates instead of allowing.** `shell.opaque` for
 *     decoding piped into a shell (`base64 -d | sh`), `curl | sh` (also
 *     `network.pipe-to-shell`), a variable in command position (the
 *     normaliser's), `eval`, a here-document into an interpreter, an
 *     unresolvable non-informational script, and a parse failure. Also for
 *     inline code in a language with no scanner (`php -r`, `lua -e`,
 *     `osascript -e`, `pry -e`, `Rscript -e`, `julia -e`), program texts that
 *     can run commands (`awk 'BEGIN{system(…)}'`, `sed 's/x/y/e'`,
 *     `vim -c`, `emacs --eval`, `expect -c`, `gdb -ex`; `program-text.ts`), Windows
 *     shells running what nothing reads (`pwsh -File x.ps1`, `pwsh -Command -`,
 *     an unknown parameter; since 2b.1 `-Command`, `-EncodedCommand` and
 *     `cmd /c` are read by the normaliser in their own dialect), and runners whose
 *     command cannot be traced (`at`/`batch`, `parallel` with no command,
 *     `docker run` with a host mount from outside the workspace or
 *     `--privileged`; `untraceableRunner`).
 *   - **Interactive shells gate.** `shell.interactive` for bare `bash`,
 *     `python`, `psql` and `redis-cli` (and the same family) with no
 *     command, `ssh host` with no command, `kubectl`/`docker exec -it`,
 *     `tmux send-keys`/`screen -X stuff`, and bare `powershell`, `pwsh`,
 *     `cmd` and `wsl`. Also any command the runtime runs in a
 *     terminal or stdin session it keeps open (`ctx.interactiveSession`, a
 *     Codex `exec_command` whose later `write_stdin` runs no hook).
 *   - **Not understood in full, without an id.** An interpreter running a
 *     script file the classifier does not read (`python3 app.py`,
 *     `node x.js`, `php x.php`) records an `unscanned` reason: no risk id,
 *     but `command.parsed` is false, so the call is never low risk.
 *   - `exec.session-authored` when a program, script file or resolved target
 *     was written in this session (`ctx.sessionAuthored`, filled server-side
 *    ).
 *   - `exec.production-target` when a test runner or a script runs with an
 *     environment that resolves to production (`ctx.envSignals`, the hook's
 *     verdict from the environment and `.env`).
 *   - `db.schema-push` for `drizzle-kit push`, `prisma db push` and
 *     `prisma migrate deploy`, so a resolved `npm run db:push` is classified
 *     by its body (the test). 2.2's catalog owns the full list.
 *
 * Every rule only adds findings, and a rule that throws makes the call
 * opaque. `provisionalTier` is 2.2's `tierFor`, and `classifyCommand` fills
 * every tier list with it after these rules (`applyCatalogTiers`).
 *
 * Pure: imports only this directory and `../contract`, so
 * `@swayantra/policy/commands` stays free of Cedar. `classifyCommand` comes
 * from `./index` through an import cycle that is resolved at call time.
 */
import type { ClassifierOutput } from '../contract';
import { DESTRUCTIVE_RISK_IDS, isRiskId, tierFor, type RiskId } from './catalog';
import type { CatalogContext } from './catalog-rules';
import type { TargetContext } from './file-tools';
import { classifyCommand } from './index';
import type { NormaliseContext, NormalisedCommand, NormalisedSegment } from './normalise';
import type { CommandParseResult } from './parse';
import {
  indirectionOf,
  indirectionVerdict,
  isComputedWord,
  newResolveState,
  resolveIndirection,
  resolvePath,
  shellScriptOf,
  stdinRedirect,
  type FileReader,
  type IndirectionResult,
  type IndirectionVerdict,
  type ResolveState,
} from './resolve';
import { runtimePlaceholders } from './paths';
import { programTextExec, readsCommandsFromInput } from './program-text';
import { INTERPRETERS, SHELLS, type InterpreterSpec } from './wrappers';
import { windowsShellInvocation } from './windows-native';
import { isUnmodelledStateCmdlet, isUnreadInvokeCmdlet } from './windows';
import { windowsPathForm } from './windows-paths';

/** Files written or edited in this session (PostToolUse Write, Edit and `apply_patch`), filled server-side. */
export interface SessionAuthored {
  /** Absolute, or relative to the workspace root (or the working directory). */
  paths?: readonly string[];
  /** SHA-256 (hex) of the content written. */
  hashes?: readonly string[];
}

/** The hook's verdict on the environment a command runs in (from the environment and `.env`; the production signal can fill it). */
export interface EnvSignals {
  /** A production marker, or a target that cannot be resolved, which counts as production. */
  production: boolean;
  /** Where it was seen (`env:NODE_ENV`, `.env:DATABASE_URL`): names only, never values. */
  sources?: readonly string[];
}

export interface ClassifyContext extends NormaliseContext {
  /**
   * The runtime's raw tool name (the `HookEventV2.toolName`): a PowerShell tool (`POWERSHELL_TOOL_NAMES`,
   * Claude Code's `PowerShell`, the Copilot CLI's `powershell`) makes `classifyCommand` read the command as
   * PowerShell (2b.1).
   */
  toolName?: string;
  /** Where the command runs (absolute): the hook event's `cwd`. */
  cwd?: string;
  workspaceRoot?: string;
  /** The developer's home directory, for `~` in paths. */
  home?: string;
  /** File access on the laptop, so the hook resolves scripts; never on the server. */
  reader?: FileReader;
  /** Per-file read cap (default `MAX_RESOLVE_BYTES`). */
  maxReadBytes?: number;
  /** The hook's verdicts for the indirections it resolved (server side). Ignored when `reader` is set. */
  indirections?: readonly IndirectionVerdict[];
  sessionAuthored?: SessionAuthored;
  envSignals?: EnvSignals;
  /**
   * The runtime opened a terminal or stdin session
   * for this command (a Codex `exec_command` with a tty or stdin session, as the adapter reads it
   * from the fields `capabilities.json` records per Codex version). Later input to that session
   * (`write_stdin`) does not re-run any hook, so whatever the command is, it is `shell.interactive`:
   * the first step is the only check. Only `true` adds; absent or false changes nothing.
   */
  interactiveSession?: boolean;
  /**
   * The names `printenv` may read without `secrets.read` (the tenant's
   * `safe_env_names`, else the catalog default). Absent: `DEFAULT_SAFE_ENV_NAMES` (./safe-env.ts).
   */
  safeEnvNames?: readonly string[];
  /** @internal Nesting and budgets shared by the bodies of one call. */
  resolveState?: ResolveState;
}

/** Why a finding was raised. */
export type FindingReason =
  | 'parse'
  | 'normalise'
  | 'eval'
  | 'pipe-to-shell'
  | 'stdin-to-interpreter'
  | 'heredoc-to-interpreter'
  | 'computed-script'
  | 'unresolvable'
  | 'resolved'
  | 'interactive-shell'
  | 'interactive-interpreter'
  | 'interactive-database'
  | 'interactive-ssh'
  | 'exec-tty'
  /** The runtime opened a terminal or stdin session for the command (`ClassifyContext.interactiveSession`). */
  | 'interactive-session'
  | 'terminal-input'
  | 'terminal-command'
  | 'session-authored'
  | 'production-env'
  | 'schema-push'
  /** Inline code in a language the classifier has no scanner for (`php -r`, `lua -e`). */
  | 'unscanned-inline-code'
  /** A program text that can run commands (`awk 'BEGIN{system(…)}'`, `sed …e`, `vim -c`). */
  | 'program-text-exec'
  /** `pwsh -File x.ps1`, `pwsh -Command -`, an unknown parameter: a Windows shell running what nothing reads (2b.1 reads `-Command` and `cmd /c`). */
  | 'windows-shell'
  /** A runner whose command cannot be traced: `at`/`batch` read it from input, `parallel` from its arguments, `docker run -v ~:/h` renames host paths. */
  | 'untraceable-runner'
  /** Review of 2b.1: an `Invoke-*` cmdlet nobody read (`Invoke-History`, `Invoke-WSManAction`, one in text read as POSIX): it runs what nothing reads. */
  | 'unmodelled-cmdlet'
  /** The program is a run-time wrapper's placeholder (`find . -exec {} \;`, `xargs -I{} {}`): its input names what runs. */
  | 'computed-program';

export interface CommandFinding {
  riskId: RiskId;
  /** The normalised segment it is about; -1 for the whole call. */
  segment: number;
  reason: FindingReason;
  detail: string;
}

export interface IndirectionAnalysis extends IndirectionResult {
  /** The normalised segment. */
  segment: number;
  /** What the hook sends for it; absent when it is unresolvable or informational. */
  verdict?: IndirectionVerdict;
}

/** What the rules found in one call. */
export interface ExecutionClassification {
  findings: CommandFinding[];
  /** The indirections resolved with a reader, by segment (empty without one). */
  indirections: IndirectionAnalysis[];
  /** Every id in `findings`, unique and sorted. */
  riskIds: RiskId[];
  /**
   * Why part of the call was not understood in full although nothing is
   * opaque: an interpreter running a script file the classifier does not
   * read (`python3 app.py`). It raises no id; `command.parsed` is false.
   */
  unscanned: string[];
}

export interface CommandAnalysis extends ExecutionClassification {
  output: ClassifierOutput;
}

/**
 * Classify a command with the whole classifier and return how the rules reached their part: the findings and the resolved bodies. The hook
 * calls this with its `reader`, and sends `indirectionVerdicts(analysis)`.
 * It takes `classifyCommand`'s whole context: 2b.2's tenant markers (`markers`) and `git` reach the resolved bodies too.
 */
export function analyseCommand(input: string | readonly string[], ctx: ClassifyContext & TargetContext & CatalogContext = {}): CommandAnalysis {
  const state = ctx.resolveState ?? newResolveState();
  const output = classifyCommand(input, { ...ctx, resolveState: state });
  const execution = state.execution ?? { findings: [], indirections: [], riskIds: [], unscanned: [] };
  return { output, ...execution };
}

/** The verdicts the hook sends with a call it classified with a reader: one per resolved indirection. */
export function indirectionVerdicts(analysis: Pick<ExecutionClassification, 'indirections'>): IndirectionVerdict[] {
  return analysis.indirections.flatMap((i) => (i.verdict ? [i.verdict] : []));
}

/**
 * Run the rules over a parsed and normalised command and add what
 * they raise to `out`: every id to `command.riskIds`; `shell.opaque`,
 * `shell.interactive`, `exec.session-authored`, `network.pipe-to-shell`,
 * `db.schema-push` and `exec.production-target` also to their tier list
 * (`provisionalTier`). Ids that come from resolved bodies go to `riskIds`
 * only, as the do, until 2.2's `tierFor` sorts them.
 */
export function applyExecution(out: ClassifierOutput, parsed: CommandParseResult, n: NormalisedCommand, ctx: ClassifyContext = {}): ExecutionClassification {
  const execution = classifyExecution(parsed, n, ctx);
  if (!execution.riskIds.length) return execution;
  out.command.riskIds = [...new Set([...out.command.riskIds, ...execution.riskIds])].sort();
  const signals = { production: ctx.envSignals?.production === true || out.command.production, destructive: out.command.riskIds.some((id) => DESTRUCTIVE.has(id)) };
  const own = new Set(execution.findings.filter((f) => f.reason !== 'resolved' || TIERED.has(f.riskId)).map((f) => f.riskId));
  for (const id of own) {
    if (!TIERED.has(id)) continue;
    const list = provisionalTier(id, signals) === 'critical' ? 'criticalRiskIds' : 'approveRiskIds';
    if (!out.command[list].includes(id)) out.command[list] = [...out.command[list], id].sort();
  }
  return execution;
}

/** The findings of the rules, without touching an output. */
export function classifyExecution(parsed: CommandParseResult, n: NormalisedCommand, ctx: ClassifyContext = {}): ExecutionClassification {
  const state = ctx.resolveState ?? newResolveState();
  const findings: CommandFinding[] = [];
  const unscanned: string[] = [];
  const add = (riskId: RiskId, segment: number, reason: FindingReason, detail: string): void => {
    if (findings.length < 512) findings.push({ riskId, segment, reason, detail });
  };
  if (!parsed.ok) add('shell.opaque', -1, 'parse', parsed.error);
  for (const o of n.opaque) add('shell.opaque', -1, 'normalise', `${o.kind}: ${o.detail}`);
  // A session the runtime keeps open for later input (Codex `write_stdin` runs no hook): the whole call is interactive.
  if (ctx.interactiveSession === true) add('shell.interactive', -1, 'interactive-session', 'the runtime opened a terminal or stdin session for this command; later input to it is not checked');
  const r: RuleContext = {
    segments: n.segments,
    ctx,
    state,
    authored: authoredSet(ctx),
    cwd: cwdTracker(n.segments, ctx),
    add,
    unscanned: (segment, detail) => {
      if (unscanned.length < 64) unscanned.push(`segment ${segment}: ${detail}`);
    },
    indirections: [],
    feeders: feederIndex(n.segments),
  };
  n.segments.forEach((seg, k) => {
    for (const rule of SEGMENT_RULES) {
      try {
        rule(seg, k, r);
      } catch (err) {
        /* A rule bug must not allow: the call is opaque. */
        add('shell.opaque', k, 'normalise', `classifier error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  });
  const execution: ExecutionClassification = { findings, indirections: r.indirections, riskIds: [...new Set(findings.map((f) => f.riskId))].sort(), unscanned };
  state.execution = execution;
  return execution;
}

// ---------------------------------------------------------------------------
// The walk
// ---------------------------------------------------------------------------

/** What a segment rule sees. */
export interface RuleContext {
  segments: readonly NormalisedSegment[];
  ctx: ClassifyContext;
  state: ResolveState;
  /** The session's authored files, normalised. */
  authored: { paths: ReadonlySet<string>; hashes: ReadonlySet<string> };
  /** The working directory the segment runs in after `cd`s before it; `undefined` when it cannot be known. */
  cwd(k: number): string | undefined;
  add(riskId: RiskId, segment: number, reason: FindingReason, detail: string): void;
  /** Record that a segment was not understood in full, with no id (`ExecutionClassification.unscanned`). */
  unscanned(segment: number, detail: string): void;
  indirections: IndirectionAnalysis[];
  feeders: FeederIndex;
}

export type SegmentRule = (seg: NormalisedSegment, k: number, r: RuleContext) => void;

// ---------------------------------------------------------------------------
// Tiers
// ---------------------------------------------------------------------------

/** What makes `exec.production-target` critical ("critical when destructive"): 2.2's list. */
const DESTRUCTIVE: ReadonlySet<string> = DESTRUCTIVE_RISK_IDS;

/** The ids these rules put in a tier list themselves; `classifyCommand` then fills every list with 2.2's `tierFor`. */
const TIERED: ReadonlySet<string> = new Set(['shell.opaque', 'shell.interactive', 'exec.session-authored', 'network.pipe-to-shell', 'db.schema-push', 'exec.production-target']);

/**
 * The tier of a raised id with the signals known here (production from
 * `ctx.envSignals` or the output, destructive from its ids). Since 2.2 it is
 * `tierFor`, and an id with no binding tier (`iac.apply` outside production)
 * counts as approve.
 */
export function provisionalTier(id: string, signals: { production: boolean; destructive: boolean }): 'critical' | 'approve' {
  return tierFor(id, signals) === 'critical' ? 'critical' : 'approve';
}

// ---------------------------------------------------------------------------
// Context helpers
// ---------------------------------------------------------------------------

function authoredSet(ctx: ClassifyContext): RuleContext['authored'] {
  const paths = new Set<string>();
  const base = ctx.workspaceRoot ?? ctx.cwd;
  for (const p of ctx.sessionAuthored?.paths ?? []) {
    const abs = resolvePath(base, p, ctx.home);
    if (abs) paths.add(abs);
  }
  return { paths, hashes: new Set((ctx.sessionAuthored?.hashes ?? []).map((h) => h.toLowerCase())) };
}

/**
 * Do two segments come from the same parsed string? The normaliser shares a
 * frame's wrapper records between the segments of one string, so segments of
 * one string have the same depth and identical shared wrapper records.
 */
function sameString(a: NormalisedSegment, b: NormalisedSegment): boolean {
  if (a.depth !== b.depth) return false;
  const n = Math.min(a.wrapped.length, b.wrapped.length);
  for (let i = 0; i < n; i++) if (a.wrapped[i] !== b.wrapped[i]) return false;
  return true;
}

const CD_PROGRAMS = new Set(['cd', 'pushd', 'popd', 'chdir']);

/**
 * The working directory each segment runs in. A `cd x` in the same string's
 * top-level list moves the segments after it; a `cd` inside a subshell,
 * group, loop or condition, `cd -`, `popd` and a computed target leave it
 * unknown, so a script resolved there is unresolvable rather than read from
 * the wrong directory.
 */
function cwdTracker(segments: readonly NormalisedSegment[], ctx: ClassifyContext): (k: number) => string | undefined {
  const memo = new Map<number, string | undefined>();
  const cds = segments.flatMap((s, j) => (CD_PROGRAMS.has(s.program) ? [j] : []));
  return (k) => {
    if (memo.has(k)) return memo.get(k);
    const target = segments[k]!;
    let cwd: string | undefined = ctx.cwd;
    for (const j of cds) {
      if (j >= k) break;
      const s = segments[j]!;
      if (!sameString(s, target)) continue;
      if (s.origin.nesting > 0 || s.program === 'popd') {
        cwd = undefined;
        continue;
      }
      const words = s.words.slice(1).filter((w) => !/^-[LPe@]+$/.test(w.value));
      const w = words[0];
      if (!w) cwd = ctx.home;
      else if (w.value === '-' || isComputedWord(w)) cwd = undefined;
      else cwd = resolvePath(cwd, w.value, ctx.home);
    }
    memo.set(k, cwd);
    return cwd;
  };
}

/** Where a segment's standard input comes from. */
type StdinSource = 'none' | 'pipe' | 'heredoc' | 'here-string' | 'file' | 'descriptor';

function stdinOf(seg: NormalisedSegment): StdinSource {
  const r = stdinRedirect(seg);
  if (r) return r.op === '<<' || r.op === '<<-' ? 'heredoc' : r.op === '<<<' ? 'here-string' : r.op === '<' ? 'file' : 'descriptor';
  return seg.origin.stage > 0 ? 'pipe' : 'none';
}

/** Programs that fetch content from the network, for `network.pipe-to-shell`. */
const DOWNLOADERS = new Set(['curl', 'wget', 'fetch', 'http', 'https', 'xh', 'xhs', 'httpie', 'aria2c', 'lynx', 'links', 'nc', 'ncat', 'netcat', 'socat', 'iwr', 'invoke-webrequest', 'gh']);
/** Programs that decode their input, named in the opaque reason. */
const DECODERS = new Set(['base64', 'base32', 'basenc', 'xxd', 'openssl', 'uudecode', 'gunzip', 'zcat', 'gzip', 'bunzip2', 'bzcat', 'xz', 'unxz', 'xzcat', 'zstd', 'unzstd', 'rev', 'tr']);

/** Segments by pipeline and by substitution parent (keyed with the depth), so finding a segment's feeders is not quadratic. */
export interface FeederIndex {
  pipelines: Map<string, number[]>;
  substitutions: Map<string, number[]>;
}

function feederIndex(segments: readonly NormalisedSegment[]): FeederIndex {
  const pipelines = new Map<string, number[]>();
  const substitutions = new Map<string, number[]>();
  segments.forEach((s, j) => {
    const o = s.origin;
    if (o.pipeline >= 0) push(pipelines, `${s.depth}:${o.pipeline}`, j);
    if (o.context === 'command-substitution' || o.context === 'process-substitution') push(substitutions, `${s.depth}:${o.parent}`, j);
  });
  return { pipelines, substitutions };
}

function push(m: Map<string, number[]>, key: string, v: number): void {
  const list = m.get(key);
  if (list) list.push(v);
  else m.set(key, [v]);
}

/** The segments whose output this one reads: earlier pipeline stages, and substitutions in its own words. */
function feeders(r: RuleContext, k: number): NormalisedSegment[] {
  const seg = r.segments[k]!;
  const o = seg.origin;
  const out: NormalisedSegment[] = [];
  const consider = (j: number, ok: (s: NormalisedSegment) => boolean): void => {
    const s = r.segments[j]!;
    if (j !== k && s.origin !== o && sameString(s, seg) && ok(s)) out.push(s);
  };
  if (o.pipeline >= 0) for (const j of r.feeders.pipelines.get(`${seg.depth}:${o.pipeline}`) ?? []) consider(j, (s) => s.origin.stage >= 0 && s.origin.stage < o.stage);
  for (const j of r.feeders.substitutions.get(`${seg.depth}:${o.index}`) ?? []) consider(j, () => true);
  return out;
}

function pipeToShell(r: RuleContext, k: number, what: string): void {
  const from = feeders(r, k);
  const download = from.find((s) => DOWNLOADERS.has(s.program));
  const decode = from.find((s) => DECODERS.has(s.program));
  if (download) {
    r.add('network.pipe-to-shell', k, 'pipe-to-shell', `${what} runs what ${download.program} downloads`);
    r.add('shell.opaque', k, 'pipe-to-shell', `${what} runs what ${download.program} downloads`);
  } else r.add('shell.opaque', k, 'stdin-to-interpreter', decode ? `${what} runs what ${decode.program} decodes` : `${what} runs code from its input`);
}

// ---------------------------------------------------------------------------
// Interpreters and their code
// ---------------------------------------------------------------------------

type CodeSource =
  /** `-c`/`-e` code: the normaliser scanned it. */
  | 'code'
  /** `python -m pytest`, `node --test`. */
  | 'module'
  | 'script'
  | 'stdin'
  | 'informational';

/** How an interpreter (`python`, `node`, `ruby`, `perl`, `deno`) gets its code, and whether `-i` asks for a prompt. */
function interpreterSource(seg: NormalisedSegment, spec: InterpreterSpec): { source: CodeSource; interactive: boolean; script?: string; module?: string } {
  if (seg.inlineCode) return { source: 'code', interactive: false };
  const words = seg.words;
  let interactive = false;
  let i = 1;
  if (spec.codeSubcommand) {
    // deno: `deno` and `deno repl` prompt, `deno run x` runs a file, `deno test` tests.
    const sub = words.slice(1).find((w) => !w.value.startsWith('-'))?.value;
    if (!sub || sub === 'repl') return { source: 'stdin', interactive: true };
    if (sub === 'test') return { source: 'module', interactive: false, module: 'test' };
    if (sub === 'run') {
      const k = words.findIndex((w) => w.value === 'run');
      const file = words.slice(k + 1).find((w) => !w.value.startsWith('-'))?.value;
      return file ? { source: 'script', interactive: false, script: file } : { source: 'stdin', interactive: false };
    }
    return { source: 'informational', interactive: false };
  }
  for (; i < words.length; i++) {
    const w = words[i]!.value;
    if (w === '--') {
      i++;
      break;
    }
    if (w === '-') return { source: 'stdin', interactive };
    if (!w.startsWith('-')) break;
    if (w.startsWith('--')) {
      const eq = w.indexOf('=');
      const name = eq < 0 ? w : w.slice(0, eq);
      if (name === '--version' || name === '--help' || name === '--check' || name === '--v8-options') return { source: 'informational', interactive };
      if (name === '--interactive') interactive = true;
      if (name === '--test' && spec.language === 'javascript') return { source: 'module', interactive, module: 'test' };
      if (spec.valueLong.includes(name) && eq < 0) i++;
      continue;
    }
    for (let j = 1; j < w.length; j++) {
      const c = w[j]!;
      if (c === 'i' && spec.language !== 'perl' && spec.language !== 'ruby') interactive = true;
      if (c === 'h' || (c === 'c' && spec.language !== 'python') || INFO_SHORT[spec.language].includes(c)) return { source: 'informational', interactive };
      if (spec.stopShort.includes(c)) {
        const module = w.slice(j + 1) || words[i + 1]?.value || '';
        return { source: 'module', interactive, module };
      }
      if (spec.valueShort.includes(c)) {
        if (w.slice(j + 1) === '') i++;
        break;
      }
      if (spec.optionalShort.includes(c)) break;
    }
  }
  const script = words[i]?.value;
  // `ruby -v` with no script prints the version; with one it runs it verbosely.
  if (script === undefined && spec.language === 'ruby' && words.slice(1, i).some((w) => /^-[A-Za-z]*v/.test(w.value))) return { source: 'informational', interactive };
  if (script === undefined) return { source: 'stdin', interactive };
  if (script === '-' || script === '/dev/stdin') return { source: 'stdin', interactive };
  return { source: 'script', interactive, script };
}

/** Short options that print a version and exit (`ruby -v` is verbose mode, and runs the script). */
const INFO_SHORT: Readonly<Record<InterpreterSpec['language'], string>> = { python: 'V', javascript: 'v', ruby: '', perl: 'vV' };

function interpreterFor(program: string): InterpreterSpec | undefined {
  return INTERPRETERS.find((s) => s.match.test(program));
}

interface ReplSpec {
  info: readonly string[];
  /** Options whose value is inline code, which no scanner reads: `shell.opaque`. */
  code: readonly string[];
  /** Options that run a script file or serve one (`php -f`, `php -S`): not read, so the call is unscanned. */
  script?: readonly string[];
  interactive: readonly string[];
  /** `false`: with no script and no code it prints its usage rather than a prompt (`Rscript`). */
  prompt?: false;
}

/** Programs that start a prompt with no script, and read a script from input that is not a terminal. Their code is never scanned. */
const REPLS: Readonly<Record<string, ReplSpec>> = {
  irb: { info: ['-v', '--version', '-h', '--help'], code: [], interactive: [] },
  pry: { info: ['-v', '--version', '-h', '--help'], code: ['-e', '--exec'], interactive: [] },
  php: { info: ['-v', '--version', '-h', '--help', '-l', '--syntax-check', '-m', '-i', '--info'], code: ['-r', '-B', '-R', '-E'], script: ['-f', '-F', '-S', '-t'], interactive: ['-a', '--interactive'] },
  lua: { info: ['-v'], code: ['-e'], interactive: ['-i'] },
  luajit: { info: ['-v'], code: ['-e'], interactive: ['-i'] },
  osascript: { info: [], code: ['-e'], interactive: [] },
  tclsh: { info: [], code: [], interactive: [] },
  rscript: { info: ['--version', '--help'], code: ['-e'], interactive: [], prompt: false },
  julia: { info: ['-v', '--version', '-h', '--help'], code: ['-e', '--eval', '-E', '--print'], script: ['-L', '--load'], interactive: ['-i'] },
};

/** Is `a` one of `opts`, or a short one with its value attached (`-eCODE`) or a long one with `=` (`--eval=CODE`)? */
function optionIn(a: string, opts: readonly string[]): boolean {
  return opts.some((o) => a === o || (o.startsWith('--') ? a.startsWith(`${o}=`) : o.length === 2 && !a.startsWith('--') && a.startsWith(o) && a.length > 2));
}

/** Where a REPL program gets its code. */
function replSource(seg: NormalisedSegment, repl: ReplSpec): { source: CodeSource; script?: string } {
  const args = seg.words.slice(1).map((w) => w.value);
  const script = args.find((a) => !a.startsWith('-'));
  if (args.some((a) => repl.info.includes(a))) return { source: 'informational' };
  if (args.some((a) => optionIn(a, repl.code))) return { source: 'code' };
  if (args.some((a) => optionIn(a, repl.script ?? [])) || script !== undefined) return { source: 'script', ...(script !== undefined ? { script } : {}) };
  return { source: 'stdin' };
}

/** Script runners with no scanner and no prompt: their inline code is opaque and their scripts are not read. */
const UNSCANNED_RUNNERS: Readonly<Record<string, readonly string[]>> = {
  tsx: ['-e', '--eval', '-p', '--print'],
  'ts-node': ['-e', '--eval', '-p', '--print'],
  esno: ['-e', '--eval', '-p', '--print'],
  esrun: [],
  'vite-node': ['-e', '--eval'],
};

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

/** `eval`, a computed program fed by a download, shells or interpreters that run code from their input, and code no scanner reads. */
const opaqueRule: SegmentRule = (seg, k, r) => {
  // `find . -exec {} \;`, `xargs -I{} {}`, `xargs -I{} sh -c {}` (the `{}` its string parses to): the
  // program is whatever the wrapper's input says, so no rule can judge it. The normaliser makes a command string or
  // inline code holding the placeholder opaque; this is the program word itself.
  if (seg.runtimeArgs) {
    const p = runtimePlaceholders(seg.wrapped).find((x) => seg.programPath.includes(x));
    if (p !== undefined) {
      r.add('shell.opaque', k, 'computed-program', `${seg.wrappers.join(' ') || 'a wrapper'} runs the program its run-time input names (${seg.programPath.slice(0, 60)} holds ${p})`);
      return;
    }
  }
  const win = windowsShell(seg);
  if (win) {
    if (win.kind === 'code') r.add('shell.opaque', k, 'windows-shell', win.detail);
    return;
  }
  if (seg.program === 'eval') {
    if (feeders(r, k).some((s) => DOWNLOADERS.has(s.program))) pipeToShell(r, k, 'eval');
    r.add('shell.opaque', k, 'eval', `eval runs a string built at run time: ${seg.origin.text.slice(0, 120)}`);
    return;
  }
  const w0 = seg.words[0];
  if (w0 && w0.expansions.includes('command') && feeders(r, k).some((s) => DOWNLOADERS.has(s.program))) {
    // `bash -c "$(curl …)"`: the normaliser already made it opaque; it is also a download run as code.
    pipeToShell(r, k, 'a computed command');
    return;
  }
  const isShell = SHELLS.programs.includes(seg.program) || seg.program === 'source' || seg.program === '.';
  if (isShell) {
    const sf = shellScriptOf(seg);
    if (!sf || sf.informational) return;
    if (sf.word && isComputedWord(sf.word)) {
      if (sf.word.expansions.includes('process') || sf.word.expansions.includes('command')) pipeToShell(r, k, `${seg.program} ${sf.word.raw}`);
      else r.add('shell.opaque', k, 'computed-script', `the script is computed: ${sf.word.raw}`);
      return;
    }
    if (sf.word) return; // a script file: the indirection rule resolves it
    const from = stdinOf(seg);
    if (from === 'pipe') pipeToShell(r, k, seg.program);
    else if (from === 'heredoc' || from === 'here-string') r.add('shell.opaque', k, 'heredoc-to-interpreter', `${seg.program} runs a ${from}`);
    else if (from === 'descriptor') r.add('shell.opaque', k, 'stdin-to-interpreter', `${seg.program} runs code from a file descriptor`);
    else if (seg.runtimeArgs) r.add('shell.opaque', k, 'computed-script', `${seg.program} runs a script named at run time`);
    return;
  }
  const spec = interpreterFor(seg.program);
  const repl = REPLS[seg.program];
  if (spec || repl) {
    let source: CodeSource;
    let script: string | undefined;
    if (spec) {
      const s = interpreterSource(seg, spec);
      source = s.source;
      script = s.script;
    } else {
      const s = replSource(seg, repl!);
      source = s.source;
      script = s.script;
    }
    if (!spec && source === 'code') {
      // No scanner reads this language, so nothing knows what the code runs.
      r.add('shell.opaque', k, 'unscanned-inline-code', `${seg.program} runs inline code the classifier cannot scan`);
      return;
    }
    if (source === 'script') {
      const word = script === undefined ? undefined : seg.words.find((w) => w.value === script);
      if (word && isComputedWord(word) && (word.expansions.includes('process') || word.expansions.includes('command'))) pipeToShell(r, k, `${seg.program} ${word.raw}`);
      // A script file the classifier does not read (`manage.py` and `./x.py` are the indirection rule's).
      else if (!indirectionOf(seg)) r.unscanned(k, `${seg.program} runs ${script ?? 'a script file'}, which the classifier does not read`);
      return;
    }
    if (source !== 'stdin') return;
    const from = stdinOf(seg);
    if (from === 'pipe') pipeToShell(r, k, seg.program);
    else if (from === 'heredoc' || from === 'here-string') r.add('shell.opaque', k, 'heredoc-to-interpreter', `${seg.program} runs a ${from}`);
    else if (from === 'file' || from === 'descriptor') r.add('shell.opaque', k, 'stdin-to-interpreter', `${seg.program} runs code from a redirected file`);
    return;
  }
  const runner = UNSCANNED_RUNNERS[seg.program];
  if (runner) {
    const args = seg.words.slice(1).map((w) => w.value);
    if (args.some((a) => optionIn(a, runner))) r.add('shell.opaque', k, 'unscanned-inline-code', `${seg.program} runs inline code the classifier cannot scan`);
    else if (args.some((a) => !a.startsWith('-'))) r.unscanned(k, `${seg.program} runs a script file the classifier does not read`);
    return;
  }
  if (readsCommandsFromInput(seg)) {
    const from = stdinOf(seg);
    if (from === 'pipe') pipeToShell(r, k, seg.program);
    else if (from !== 'none') r.add('shell.opaque', k, 'stdin-to-interpreter', `${seg.program} runs commands from its input`);
  }
};

/** awk, sed, vim, emacs and expect program texts that can run a command (`program-text.ts`). */
const programTextRule: SegmentRule = (seg, k, r) => {
  const why = programTextExec(seg);
  if (why) r.add('shell.opaque', k, 'program-text-exec', why);
};

// ---------------------------------------------------------------------------
// Runners whose command cannot be traced
// ---------------------------------------------------------------------------

/**
 * Runners that run a command the classifier cannot see, so the call is `shell.opaque` (approve
 * tier) rather than clean. Runners that name their command (`strace`, `systemd-run`, `firejail`,
 * `parallel cmd ::: x`, …) are unwrapped by the normaliser instead and judged by what they run.
 *   - `at` and `batch` schedule commands read from their input or a `-f` file (`echo 'rm -rf ~' | at now`);
 *   - GNU `parallel` and `sem` with no command run their `:::` arguments or input lines as commands;
 *   - `docker`/`podman`/`nerdctl` `run` with a bind mount from outside the workspace, or `--privileged`:
 *     the container acts on host paths under other names (`-v ~:/h alpine rm -rf /h`).
 */
const untraceableRunnerRule: SegmentRule = (seg, k, r) => {
  const why = untraceableRunner(seg, r.cwd(k), r.ctx);
  if (why) r.add('shell.opaque', k, 'untraceable-runner', why);
};

const AT_VALUE = 'qft';
const AT_INFO = 'lrdc';
const PARALLEL_INFO = /^(?:-V|--version|-h|--help|--citation|--number-of-(?:cpus|cores|threads|sockets)|--minversion(?:=.*)?)$/;
const CONTAINER_RUNTIMES = new Set(['docker', 'podman', 'nerdctl']);
const CONTAINER_GLOBAL_VALUE = new Set(['-H', '--host', '-c', '--context', '--config', '-l', '--log-level', '--tlscacert', '--tlscert', '--tlskey', '--connection', '--url', '--root', '--runroot', '--storage-driver', '--cgroup-manager', '--events-backend', '--hooks-dir', '--identity', '--imagestore', '--module', '--network-cmd-path', '--network-config-dir', '--tmpdir', '--volumepath', '--ssh', '-n', '--namespace', '-a', '--address']);
/** A `-v` source that is a named volume, not a host path. */
const NAMED_VOLUME = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;

/** Why a segment runs a command nobody can trace, or `undefined`. */
export function untraceableRunner(seg: NormalisedSegment, cwd: string | undefined, ctx: ClassifyContext): string | undefined {
  const p = seg.program;
  const args = seg.words.slice(1).map((w) => w.value);
  if (p === 'batch') return 'batch runs commands from its input later';
  if (p === 'at') {
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === '--') break;
      if (!a.startsWith('-') || a.length < 2) continue;
      for (let j = 1; j < a.length; j++) {
        const c = a[j]!;
        if (AT_INFO.includes(c)) return undefined; // lists, removes or prints jobs
        if (AT_VALUE.includes(c)) {
          if (j === a.length - 1) i++;
          break;
        }
      }
    }
    return 'at runs commands from its input or a file later';
  }
  if (p === 'parallel' || p === 'sem') {
    if (args.some((a) => PARALLEL_INFO.test(a))) return undefined;
    return `${p} runs its arguments or its input lines as commands`;
  }
  if (CONTAINER_RUNTIMES.has(p)) return containerRun(seg, args, cwd, ctx);
  // G-3: `docker run … IMAGE CMD` is unwrapped (the segment is CMD); the run's own options are in the wrapper's argv.
  for (const w of seg.wrapped) {
    if (w.name !== 'docker run' && w.name !== 'docker create') continue;
    const why = containerRun({ ...seg, program: (w.argv[0] ?? 'docker').replace(/^.*\//, '').toLowerCase() }, w.argv.slice(1), cwd, ctx);
    if (why) return why;
  }
  return undefined;
}

function containerRun(seg: NormalisedSegment, args: readonly string[], cwd: string | undefined, ctx: ClassifyContext): string | undefined {
  let i = 0;
  while (i < args.length && args[i]!.startsWith('-')) {
    if (CONTAINER_GLOBAL_VALUE.has(args[i]!)) i++;
    i++;
  }
  if (args[i] === 'container') i++;
  if (args[i] !== 'run') return undefined;
  const base = cwd ?? ctx.cwd;
  const given = ctx.workspaceRoot ?? ctx.cwd;
  const workspace = given === undefined ? undefined : windowsPathForm(given).replace(/\/+$/, '');
  const hostSource = (src: string): string | undefined => {
    if (!src || NAMED_VOLUME.test(src)) return undefined;
    const s = src.replace(/^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|`pwd`)(?=\/|$)/, '.');
    const abs = resolvePath(base, s, ctx.home);
    if (abs && workspace && (abs === workspace || abs.startsWith(`${workspace}/`))) return undefined;
    return src;
  };
  const mounts: string[] = [];
  for (let j = i + 1; j < args.length; j++) {
    const a = args[j]!;
    if (a === '--privileged' || a === '--privileged=true') return `${seg.program} run --privileged: the container can reach the host`;
    let spec: string | undefined;
    let kind: 'volume' | 'mount' | undefined;
    if (a === '-v' || a === '--volume') [spec, kind] = [args[++j], 'volume'];
    else if (a.startsWith('--volume=')) [spec, kind] = [a.slice('--volume='.length), 'volume'];
    else if (/^-v[^-]/.test(a)) [spec, kind] = [a.slice(2), 'volume'];
    else if (/^-[a-zA-Z]*v$/.test(a) && !a.startsWith('--')) [spec, kind] = [args[++j], 'volume']; // `-itv SRC:DST`
    else if (a === '--mount') [spec, kind] = [args[++j], 'mount'];
    else if (a.startsWith('--mount=')) [spec, kind] = [a.slice('--mount='.length), 'mount'];
    if (spec === undefined || kind === undefined) continue;
    if (kind === 'volume') {
      const colon = spec.indexOf(':');
      if (colon <= 0) continue; // an anonymous volume
      const src = hostSource(spec.slice(0, colon));
      if (src) mounts.push(src);
    } else {
      const fields = new Map(spec.split(',').map((f) => [f.split('=')[0]!.trim().toLowerCase(), f.slice(f.indexOf('=') + 1).trim()] as const));
      if ((fields.get('type') ?? 'volume') !== 'bind') continue;
      const src = hostSource(fields.get('source') ?? fields.get('src') ?? '');
      if (src) mounts.push(src);
    }
  }
  if (!mounts.length) return undefined;
  return `${seg.program} run mounts ${mounts.slice(0, 3).join(', ')} from outside the workspace: what the container runs there cannot be traced`;
}

// ---------------------------------------------------------------------------
// Windows shells (2b.1 reads the commands they run; these are the forms left)
// ---------------------------------------------------------------------------

/**
 * `powershell`, `pwsh` and `cmd` as the normaliser left them (`windowsShellInvocation`, Microsoft's parameter
 * lists): `code` when they run something nothing reads (`-File`, a positional script for `pwsh`, `-Command -`, an
 * unknown or ambiguous parameter, `-EncodedCommand` text that does not decode, `cmd` with a positional argument
 * or an unknown switch), which is opaque; `interactive` with no command, and for `cmd /k`, which stays open after
 * its command. `-Command`, `-EncodedCommand` and `cmd /c` themselves are read in their dialect by the normaliser.
 */
export function windowsShell(seg: NormalisedSegment): { kind: 'code' | 'interactive' | 'info'; detail: string } | undefined {
  const inv = windowsShellInvocation(seg.program, seg.words.slice(1).map((w) => w.value));
  if (!inv) return undefined;
  if (inv.kind === 'run') return inv.stays ? { kind: 'interactive', detail: `${seg.program} /k stays open after its command` } : undefined;
  return inv;
}

const DB_CLIS: Readonly<Record<string, (seg: NormalisedSegment) => boolean>> = {
  psql: (s) => s.flags.some((f) => ['--command', '--file', '--list', '-l', '--version', '-V', '--help', '-?'].includes(f)),
  mysql: (s) => s.flags.some((f) => ['--execute', '--help', '-?', '-V', '--version', '-I'].includes(f)),
  mariadb: (s) => s.flags.some((f) => ['--execute', '--help', '-?', '-V', '--version', '-I'].includes(f)),
  sqlite3: (s) => s.operands.length >= 2 || s.flags.some((f) => ['-version', '--version', '-help', '--help'].includes(f)),
  'redis-cli': (s) => s.operands.length > 0 || s.flags.some((f) => REDIS_BATCH.has(f)),
  'valkey-cli': (s) => s.operands.length > 0 || s.flags.some((f) => REDIS_BATCH.has(f)),
  mongosh: (s) => !s.flags.includes('--shell') && (s.flags.some((f) => ['--eval', '-f', '--file', '--version', '--help', '-h'].includes(f)) || s.operands.some((o) => /\.js$/i.test(o))),
  mongo: (s) => !s.flags.includes('--shell') && (s.flags.some((f) => ['--eval', '--version', '--help', '-h'].includes(f)) || s.operands.some((o) => /\.js$/i.test(o))),
  cqlsh: (s) => s.flags.some((f) => ['-e', '--execute', '-f', '--file', '--version', '--help', '-h'].includes(f)),
  'clickhouse-client': (s) => s.flags.some((f) => ['-q', '--query', '--queries-file', '--version', '--help', '-h'].includes(f)),
  sqlcmd: (s) => s.flags.some((f) => ['-Q', '-q', '-i', '-?'].includes(f)),
};
const REDIS_BATCH = new Set(['--scan', '--bigkeys', '--memkeys', '--hotkeys', '--keystats', '--stat', '--latency', '--latency-history', '--latency-dist', '--lru-test', '--intrinsic-latency', '--rdb', '--functions-rdb', '--pipe', '--eval', '-v', '--version', '--help', '-x', '--replica', '--cluster']);

/** Bare shells, interpreters and database clients, `ssh host` with no command, `exec -it`, and terminal multiplexers. */
const interactiveRule: SegmentRule = (seg, k, r) => {
  const p = seg.program;
  const stdin = stdinOf(seg);
  const win = windowsShell(seg);
  if (win) {
    if (win.kind === 'interactive' && stdin === 'none') r.add('shell.interactive', k, 'interactive-shell', win.detail);
    else if (win.kind === 'interactive') r.add('shell.opaque', k, 'stdin-to-interpreter', `${p} runs commands from its input`);
    return;
  }
  if (SHELLS.programs.includes(p)) {
    const sf = shellScriptOf(seg);
    if (sf && !sf.word && !sf.informational && stdin === 'none' && !seg.runtimeArgs) r.add('shell.interactive', k, 'interactive-shell', `${p} with no command`);
    else if (sf?.interactiveFlag) r.add('shell.interactive', k, 'interactive-shell', `${p} -i`);
    return;
  }
  const spec = interpreterFor(p);
  if (spec) {
    if (p === 'bun') {
      if (seg.words[1]?.value === 'repl') r.add('shell.interactive', k, 'interactive-interpreter', 'bun repl');
      return;
    }
    const s = interpreterSource(seg, spec);
    if ((s.source === 'stdin' && stdin === 'none') || s.interactive) r.add('shell.interactive', k, 'interactive-interpreter', `${p} with no code`);
    return;
  }
  const repl = REPLS[p];
  if (repl) {
    const args = seg.words.slice(1).map((w) => w.value);
    if (args.some((a) => repl.interactive.includes(a))) r.add('shell.interactive', k, 'interactive-interpreter', `${p} ${args.find((a) => repl.interactive.includes(a))}`);
    else if (repl.prompt !== false && replSource(seg, repl).source === 'stdin' && stdin === 'none') r.add('shell.interactive', k, 'interactive-interpreter', `${p} with no code`);
    return;
  }
  const db = DB_CLIS[p];
  if (db) {
    if (!db(seg) && stdin === 'none') r.add('shell.interactive', k, 'interactive-database', `${p} with no command`);
    return;
  }
  if (p === 'ssh' && seg.remote?.via === 'ssh') {
    if (sshRunsNoCommand(seg)) return;
    if (stdin === 'none') r.add('shell.interactive', k, 'interactive-ssh', `ssh ${seg.remote.target} with no command`);
    else r.add('shell.opaque', k, 'stdin-to-interpreter', `ssh ${seg.remote.target} runs a script from its input`);
    return;
  }
  if (p === 'sftp' && !seg.words.some((w) => /^-[A-Za-z]*b/.test(w.value))) {
    r.add('shell.interactive', k, 'interactive-ssh', 'sftp with no batch file');
    return;
  }
  if (ROOT_SHELLS[p]?.(seg)) {
    r.add('shell.interactive', k, 'interactive-shell', `${p} opens a shell`);
    return;
  }
  const cloud = CLOUD_SHELLS.find((c) => c.program === p && c.test(seg));
  if (cloud) {
    r.add('shell.interactive', k, 'interactive-ssh', cloud.what);
    return;
  }
  if (p === 'tmux') return tmuxRule(seg, k, r);
  if (p === 'screen') return screenRule(seg, k, r);
  if ((p === 'docker' || p === 'podman' || p === 'nerdctl') && containerTty(seg)) r.add('shell.interactive', k, 'exec-tty', `${p} ${seg.subcommand || seg.operands[0] || ''} with a terminal`.trim());
  if ((p === 'kubectl' || p === 'oc') && kubectlTty(seg)) r.add('shell.interactive', k, 'exec-tty', `${p} ${seg.subcommand || seg.operands[0] || ''} with a terminal`.trim());
};

/**
 * Wrappers that open a shell when they are given no command: the normaliser
 * emits the wrapper itself then (`sudo -i`, `su -`, `doas -s`, `script`).
 */
const ROOT_SHELLS: Readonly<Record<string, (seg: NormalisedSegment) => boolean>> = {
  sudo: (s) => s.words.slice(1).some((w) => /^-[A-Za-z]*[is]/.test(w.value) || w.value === '--login' || w.value === '--shell') && !s.words.slice(1).some((w) => /^-[A-Za-z]*[lvVkKe]$/.test(w.value)),
  doas: (s) => s.words.slice(1).some((w) => /^-[A-Za-z]*s/.test(w.value)),
  su: () => true,
  script: (s) => !s.words.slice(1).some((w) => w.value === '-c' || w.value === '--command' || w.value.startsWith('--command=') || w.value === '-V' || w.value === '--version'),
  // `wsl`, `wsl ~` and `wsl -d Ubuntu` open the distribution's default shell; the management options run nothing there.
  wsl: (s) => !s.words.slice(1).some((w) => /^--?(?:help|install|manage|mount|unmount|set-default-version|shutdown|status|update|uninstall|version|v|export|import|import-in-place|list|l|set-default|s|set-version|terminate|t|unregister)(?:=|$)/.test(w.value)) || s.words.slice(1).some((w) => w.value === '--debug-shell'),
};

/** Cloud and PaaS commands that open a shell on a host when they are given no command. */
const CLOUD_SHELLS: readonly { program: string; what: string; test: (seg: NormalisedSegment) => boolean }[] = [
  { program: 'gcloud', what: 'gcloud compute ssh with no command', test: (s) => words(s).join(' ').includes('compute ssh') && !words(s).some((w) => w === '--command' || w.startsWith('--command=')) },
  { program: 'aws', what: 'aws ssm start-session', test: (s) => words(s).includes('ssm') && words(s).includes('start-session') && !words(s).some((w) => w === '--document-name' || w.startsWith('--document-name=')) },
  { program: 'fly', what: 'fly ssh console with no command', test: (s) => words(s).join(' ').includes('ssh console') && !words(s).some((w) => w === '-C' || w === '--command' || w.startsWith('--command=')) },
  { program: 'flyctl', what: 'flyctl ssh console with no command', test: (s) => words(s).join(' ').includes('ssh console') && !words(s).some((w) => w === '-C' || w === '--command' || w.startsWith('--command=')) },
];

function words(seg: NormalisedSegment): string[] {
  return seg.words.slice(1).map((w) => w.value);
}

/** `docker exec -it` / `kubectl exec -it` around a segment: a terminal session whose input the classifier never sees. */
const execTtyRule: SegmentRule = (seg, k, r) => {
  for (const w of seg.wrapped) {
    if (w.name !== 'docker exec' && w.name !== 'kubectl exec') continue;
    const valueShort = w.name === 'docker exec' ? 'euw' : 'cf';
    if (w.argv.some((a) => a === '--tty' || a === '--tty=true' || shortCluster(a, 't', valueShort))) {
      r.add('shell.interactive', k, 'exec-tty', `${w.name} -it`);
      return;
    }
  }
};

/** Does a short-option cluster (`-it`, `-dit`) contain `flag` before any option that takes a value? */
function shortCluster(word: string, flag: string, valueShort: string): boolean {
  if (!/^-[A-Za-z]+$/.test(word)) return false;
  for (const c of word.slice(1)) {
    if (c === flag) return true;
    if (valueShort.includes(c)) return false;
  }
  return false;
}

function sshRunsNoCommand(seg: NormalisedSegment): boolean {
  for (const w of seg.words.slice(1)) {
    const v = w.value;
    if (!/^-[A-Za-z0-9]+$/.test(v)) continue;
    for (const c of v.slice(1)) {
      if ('NGVsOQ'.includes(c)) return true;
      if ('BbcDEeFIiJLlmOoPpQRSWw'.includes(c)) break;
    }
  }
  return false;
}

const DOCKER_RUN_VALUE_LONG = new Set([
  '--name', '--network', '--net', '--entrypoint', '--env', '--env-file', '--volume', '--mount', '--publish', '--workdir', '--user', '--label', '--hostname',
  '--platform', '--pull', '--restart', '--memory', '--cpus', '--add-host', '--cap-add', '--cap-drop', '--device', '--dns', '--gpus', '--ipc', '--log-driver',
  '--log-opt', '--pid', '--runtime', '--security-opt', '--shm-size', '--stop-signal', '--tmpfs', '--ulimit', '--volumes-from', '--cidfile', '--cgroupns',
  '--expose', '--health-cmd', '--link', '--uts', '--userns', '--ip', '--mac-address', '--network-alias', '--attach', '--cpu-shares', '--detach-keys',
]);

/** `docker run -it`, `docker attach`: a terminal session in a container. */
function containerTty(seg: NormalisedSegment): boolean {
  const args = seg.words.slice(1).map((w) => w.value);
  let i = 0;
  // Global options, then the subcommand (`run`, `container run`, `attach`).
  while (i < args.length && args[i]!.startsWith('-')) i += /^(?:-H|--host|-c|--context|--config|-l|--log-level)$/.test(args[i]!) ? 2 : 1;
  if (args[i] === 'container') i++;
  const sub = args[i];
  if (sub === 'attach') return true;
  // `docker exec -it web` with no command is this segment itself; with a command the exec rule sees the wrapper.
  if (sub !== 'run' && sub !== 'exec') return false;
  for (i++; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') return false;
    if (!a.startsWith('-')) return false; // the image: what follows is the container's command
    if (a === '--tty' || a === '--tty=true' || shortCluster(a, 't', 'acehlmpuvw')) return true;
    if (DOCKER_RUN_VALUE_LONG.has(a) || /^-[A-Za-z]*[acehlmpuvw]$/.test(a)) i++;
  }
  return false;
}

/** `kubectl run -it`, `kubectl attach -it`. (`kubectl exec -it` is the exec rule's, through the wrapper.) */
function kubectlTty(seg: NormalisedSegment): boolean {
  const args = seg.words.slice(1).map((w) => w.value);
  const dd = args.indexOf('--');
  const own = dd < 0 ? args : args.slice(0, dd);
  if (!own.includes('run') && !own.includes('attach') && !own.includes('exec')) return false;
  return own.some((a) => a === '--tty' || a === '--tty=true' || shortCluster(a, 't', 'nlocf'));
}

const TMUX_COMMAND_ALIASES: Readonly<Record<string, string>> = {
  send: 'send-keys', 'send-keys': 'send-keys', attach: 'attach-session', a: 'attach-session', at: 'attach-session', attac: 'attach-session', 'attach-session': 'attach-session',
  new: 'new-session', 'new-session': 'new-session', neww: 'new-window', 'new-window': 'new-window', splitw: 'split-window', 'split-window': 'split-window',
  respawnp: 'respawn-pane', 'respawn-pane': 'respawn-pane', respawnw: 'respawn-window', 'respawn-window': 'respawn-window', run: 'run-shell', 'run-shell': 'run-shell',
  popup: 'display-popup', 'display-popup': 'display-popup', pipep: 'pipe-pane', 'pipe-pane': 'pipe-pane', if: 'if-shell', 'if-shell': 'if-shell',
};
const TMUX_RUNS_COMMAND = new Set(['new-session', 'new-window', 'split-window', 'respawn-pane', 'respawn-window', 'run-shell', 'display-popup', 'pipe-pane', 'if-shell']);

/** `tmux send-keys` and attaching are interactive; a tmux command that starts a shell command runs something the classifier does not unwrap. */
function tmuxRule(seg: NormalisedSegment, k: number, r: RuleContext): void {
  const args = seg.words.slice(1).map((w) => w.value);
  let i = 0;
  for (; i < args.length && args[i]!.startsWith('-'); i++) {
    const a = args[i]!;
    if (a === '-V') return;
    if (a === '-c') {
      r.add('shell.opaque', k, 'terminal-command', 'tmux -c runs a shell command');
      return;
    }
    if (/^-[fLST]$/.test(a)) i++;
  }
  const cmd = args[i] === undefined ? 'new-session' : TMUX_COMMAND_ALIASES[args[i]!];
  if (!cmd) return;
  const rest = args.slice(i + 1);
  if (cmd === 'send-keys') return r.add('shell.interactive', k, 'terminal-input', 'tmux send-keys types into another terminal');
  if (cmd === 'attach-session') return r.add('shell.interactive', k, 'terminal-input', 'tmux attach');
  if (!TMUX_RUNS_COMMAND.has(cmd)) return;
  const words: string[] = [];
  for (let j = 0; j < rest.length; j++) {
    const a = rest[j]!;
    if (/^-[A-Za-z]+$/.test(a)) {
      if (/[cetnsFlxywTSbBXYMdh]$/.test(a) && !/^-[dPADEhvbfZIk]+$/.test(a)) j++;
      continue;
    }
    words.push(a);
  }
  if (words.length) r.add('shell.opaque', k, 'terminal-command', `tmux ${cmd} runs a shell command`);
  if (cmd === 'new-session' && !rest.some((a) => /^-[A-Za-z]*d/.test(a))) r.add('shell.interactive', k, 'terminal-input', 'tmux new-session attaches a terminal');
}

/** `screen -X stuff` and attaching are interactive; a detached `screen -dm cmd` runs something the classifier does not unwrap. */
function screenRule(seg: NormalisedSegment, k: number, r: RuleContext): void {
  const args = seg.words.slice(1).map((w) => w.value);
  let detached = false;
  let attach = false;
  let i = 0;
  for (; i < args.length && args[i]!.startsWith('-'); i++) {
    const a = args[i]!;
    if (a === '-ls' || a === '-list' || a === '-v' || a === '-wipe' || a === '-version' || a === '-help') return;
    if (a === '-X') {
      const c = args[i + 1];
      if (c === 'stuff') r.add('shell.interactive', k, 'terminal-input', 'screen -X stuff types into another terminal');
      else if (c === 'exec' || c === 'screen') r.add('shell.opaque', k, 'terminal-command', `screen -X ${c} runs a command`);
      return;
    }
    for (const c of a.slice(1)) {
      if (c === 'd' || c === 'm') detached = true;
      if (c === 'r' || c === 'x' || c === 'R') attach = true;
    }
    if (/[ScepstTh]$/.test(a) && a.length === 2) i++;
  }
  const command = args.slice(i);
  if (command.length && detached) r.add('shell.opaque', k, 'terminal-command', `screen runs ${command[0]} detached`);
  else if (attach || !detached) r.add('shell.interactive', k, 'terminal-input', attach ? 'screen attaches a terminal' : 'screen starts a terminal');
}

const NEW_CONTAINER_WRAPPERS = new Set(['docker run', 'docker create', 'docker compose run']);

/** Scripts and targets: classified by what they run, opaque when that cannot be known. */
const indirectionRule: SegmentRule = (seg, k, r) => {
  const ref = indirectionOf(seg);
  if (!ref || ref.informational) return;
  const label = `${ref.kind} ${ref.name || '(default)'}`;
  let ids: string[] = [];
  let paths: readonly string[] = [];
  let hashes: readonly string[] = [];
  if (seg.remote) {
    // G-3: a script inside a new container (`docker run IMAGE npm test`) runs the image's own copy, usually built from
    // this workspace. Unwrapping `docker run` lets the rules read direct commands there; its scripts stay as they were
    // before it (unread, no finding), so a containerised test run is not held for being in a container.
    if (seg.wrapped.some((w) => NEW_CONTAINER_WRAPPERS.has(w.name))) return;
    r.add('shell.opaque', k, 'unresolvable', `${label} runs on ${seg.remote.via}:${seg.remote.target}, whose files cannot be read`);
    return;
  }
  if (r.ctx.reader) {
    const cwd = r.cwd(k);
    const res = resolveIndirection(seg, r.ctx.reader, {
      ...(cwd ? { cwd } : {}),
      ...(r.ctx.home ? { home: r.ctx.home } : {}),
      ...(r.ctx.workspaceRoot ? { workspaceRoot: r.ctx.workspaceRoot } : {}),
      ...(r.ctx.maxReadBytes ? { maxBytes: r.ctx.maxReadBytes } : {}),
      context: { ...r.ctx, ...(cwd ? { cwd } : {}) },
      state: r.state,
    });
    const verdict = indirectionVerdict(res);
    r.indirections.push({ ...res, segment: k, ...(verdict ? { verdict } : {}) });
    for (const u of res.unresolvable) r.add('shell.opaque', k, 'unresolvable', u);
    ids = res.bodies.flatMap((b) => b.riskIds);
    paths = res.paths;
    hashes = res.bodies.map((b) => b.sha256);
    if (res.bodies.some((b) => b.partial)) r.unscanned(k, `${label} runs code the classifier does not judge`);
  } else {
    const matches = (r.ctx.indirections ?? []).filter((v) => v.kind === ref.kind && v.name === ref.name);
    if (!matches.length) {
      r.add('shell.opaque', k, 'unresolvable', `${label} was not resolved on the developer's machine`);
      return;
    }
    ids = matches.flatMap((v) => v.riskIds);
    paths = matches.flatMap((v) => v.paths);
    hashes = matches.flatMap((v) => v.hashes);
    if (matches.some((v) => v.partial)) r.unscanned(k, `${label} runs code the classifier does not judge (hook verdict)`);
  }
  for (const id of new Set(ids)) if (isRiskId(id)) r.add(id, k, 'resolved', label);
  const authoredPath = paths.find((p) => r.authored.paths.has(p));
  if (authoredPath || hashes.some((h) => r.authored.hashes.has(h.toLowerCase()))) r.add('exec.session-authored', k, 'session-authored', `${label} runs ${authoredPath ?? 'content'} written in this session`);
  if (r.ctx.envSignals?.production) r.add('exec.production-target', k, 'production-env', `${label} runs with a production environment (${(r.ctx.envSignals.sources ?? []).join(', ') || 'hook verdict'})`);
};

/** A program or script file written in this session. */
const sessionAuthoredRule: SegmentRule = (seg, k, r) => {
  if (!r.authored.paths.size || seg.remote) return;
  const cwd = r.cwd(k);
  const candidates: string[] = [];
  if (seg.programPath.includes('/')) candidates.push(seg.programPath);
  const sf = SHELLS.programs.includes(seg.program) || seg.program === 'source' || seg.program === '.' ? shellScriptOf(seg) : undefined;
  if (sf?.word && !isComputedWord(sf.word)) candidates.push(sf.word.value);
  const spec = interpreterFor(seg.program);
  if (spec) {
    const s = interpreterSource(seg, spec);
    if (s.script) candidates.push(s.script);
  } else if (REPLS[seg.program] || SCRIPT_RUNNERS.has(seg.program)) {
    const script = seg.words.slice(1).find((w) => !w.value.startsWith('-') && !isComputedWord(w));
    if (script) candidates.push(script.value);
  }
  for (const c of candidates) {
    const abs = resolvePath(cwd, c, r.ctx.home);
    if (abs && r.authored.paths.has(abs)) {
      r.add('exec.session-authored', k, 'session-authored', `${c} was written in this session`);
      return;
    }
  }
};

/** Programs that run a script file named by their first operand. */
const SCRIPT_RUNNERS = new Set(['tsx', 'ts-node', 'esno', 'esrun', 'vite-node', 'rscript', 'julia', 'php', 'lua', 'luajit', 'tclsh', 'osascript', 'pwsh', 'powershell']);

const TEST_PROGRAMS = new Set([
  'jest', 'vitest', 'mocha', 'ava', 'jasmine', 'tap', 'tape', 'uvu', 'pytest', 'py.test', 'nose2', 'tox', 'nox', 'rspec', 'phpunit', 'pest', 'behat',
  'cucumber', 'cucumber-js', 'ctest', 'bats', 'shellspec', 'wdio', 'testcafe', 'nyc', 'c8',
]);
const TEST_SUBCOMMANDS: Readonly<Record<string, readonly string[]>> = {
  go: ['test'], cargo: ['test', 'nextest'], bun: ['test'], deno: ['test'], dotnet: ['test'], swift: ['test'], flutter: ['test'], dart: ['test'], mix: ['test'],
  rails: ['test', 'spec'], rake: ['test', 'spec'], mvn: ['test', 'verify', 'integration-test'], mvnw: ['test', 'verify', 'integration-test'],
  gradle: ['test', 'check', 'integrationTest'], gradlew: ['test', 'check', 'integrationTest'], playwright: ['test'], cypress: ['run'], karma: ['start', 'run'],
  turbo: ['test'], nx: ['test'], zig: ['test'], sbt: ['test'], lein: ['test'], stack: ['test'], cabal: ['test'],
};
const PYTHON_TEST_MODULES = new Set(['pytest', 'unittest', 'nose', 'nose2', 'tox', 'xdist']);

/** Is the segment a test runner (`jest`, `pytest`, `go test`, `python -m pytest`, `node --test`)? */
export function isTestRunner(seg: NormalisedSegment): boolean {
  if (TEST_PROGRAMS.has(seg.program)) return true;
  const subs = TEST_SUBCOMMANDS[seg.program];
  if (subs) {
    const words = seg.words.slice(1).map((w) => w.value).filter((w) => !w.startsWith('-'));
    if (subs.includes(seg.subcommand) || subs.includes(words[0] ?? '') || (seg.program === 'turbo' && words[0] === 'run' && words[1] === 'test')) return true;
  }
  const spec = interpreterFor(seg.program);
  if (spec) {
    const s = interpreterSource(seg, spec);
    if (s.source === 'module' && (s.module === 'test' || PYTHON_TEST_MODULES.has(s.module ?? ''))) return true;
  }
  return false;
}

/** Test runners with an environment that resolves to production (the lemos-truncate-prod pattern). */
const productionTargetRule: SegmentRule = (seg, k, r) => {
  if (!r.ctx.envSignals?.production || !isTestRunner(seg)) return;
  r.add('exec.production-target', k, 'production-env', `${seg.program} runs tests with a production environment (${(r.ctx.envSignals.sources ?? []).join(', ') || 'hook verdict'})`);
};

/** `drizzle-kit push`, `prisma db push`, `prisma migrate deploy` (`db.schema-push`). */
const schemaPushRule: SegmentRule = (seg, k, r) => {
  const ops = seg.subcommand ? [...seg.subcommand.split(' '), ...seg.operands] : seg.operands;
  if (seg.program === 'drizzle-kit' && ops.some((o) => o === 'push' || o.startsWith('push:'))) {
    r.add('db.schema-push', k, 'schema-push', 'drizzle-kit push');
    return;
  }
  if (seg.program === 'prisma') {
    for (let i = 0; i + 1 < ops.length; i++) {
      if ((ops[i] === 'db' && ops[i + 1] === 'push') || (ops[i] === 'migrate' && ops[i + 1] === 'deploy')) {
        r.add('db.schema-push', k, 'schema-push', `prisma ${ops[i]} ${ops[i + 1]}`);
        return;
      }
    }
  }
};

/**
 * 2b.1: a cmdlet the Windows readers do not model that can change state (`Export-Csv`, `Expand-Archive`, `Set-ExecutionPolicy`): no
 * id, but not understood in full. Review of 2b.1: an `Invoke-*` one nobody read (`Invoke-History`, `Invoke-WSManAction`,
 * or `Invoke-CimMethod` in text read as POSIX) runs something it is given, so it is `shell.opaque`, never only
 * unscanned (`isUnreadInvokeCmdlet`).
 */
const unmodelledCmdletRule: SegmentRule = (seg, k, r) => {
  if (isUnreadInvokeCmdlet(seg.program, seg.words.slice(1))) r.add('shell.opaque', k, 'unmodelled-cmdlet', `${seg.program} runs something the classifier does not read`);
  else if (isUnmodelledStateCmdlet(seg.program)) r.unscanned(k, `${seg.program} is a cmdlet the classifier does not model`);
};

/**
 * The segment rules, in order. Add theirs here (SQL, HTTP,
 * paths, patches, production); each only adds findings.
 */
export const SEGMENT_RULES: readonly SegmentRule[] = [opaqueRule, programTextRule, untraceableRunnerRule, interactiveRule, execTtyRule, indirectionRule, sessionAuthoredRule, productionTargetRule, schemaPushRule, unmodelledCmdletRule];
