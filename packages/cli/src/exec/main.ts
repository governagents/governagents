/**
 * `governagents exec --lease <nonce> -- <argv>` ("That wrapper recomputes the digest immediately before `execve`, refuses on
 * any mismatch, and runs with the environment it hashed").
 *
 * The hook (`../hook/exec-lease.ts`) rewrites a critical or production shell
 * command, after a person approved it, to start this wrapper. The runtime's
 * shell runs the rewrite; the wrapper then, in order:
 *
 *   1. reads its arguments: exactly `--lease <nonce>` (or `--lease=<nonce>`),
 *      `--`, then the argv to run. Anything else refuses;
 *   2. refuses when it was started with a variable the rewrite removes
 *      (`LEASE_ENV_UNSET`: Bun's and the dynamic loader's injection
 *      variables): the rewrite starts it under `/usr/bin/env -u …`, so their
 *      presence means it was not started by the rewrite;
 *   3. finds the OS account (the account database, never `$HOME`) and the
 *      hook's configuration (`../hook/config.ts`), for the state directory and
 *      the agent;
 *   4. takes the lease, once (`claimLease`: renamed out of the way, checked,
 *      read, deleted): a missing, expired, reused, foreign or malformed lease
 *      refuses;
 *   5. checks the argv is the lease's, and the working directory is the one
 *      the digest was computed for (by real path);
 *   6. reads the agent's fingerprint key (never created here);
 *   7. takes its environment once, as the child will get it
 *      (`childEnvironment`: without what bash or sh would run or follow from
 *      the environment after the check: `BASH_ENV`, `ENV`, `SHELLOPTS`,
 *      `BASHOPTS`, `PS4`, `PROMPT_COMMAND`, `CDPATH` and every exported
 *      function, `BASH_FUNC_*`, which bash imports and would run instead of
 *      the approved program of that name);
 *   8. recomputes `ecd1` (`computeEcd1`, the hook's own code) with the
 *      environment the hook computed it with: none at all under the
 *      documented `/usr/bin/env -i` registration (`envView: 'empty'`), else
 *      this environment. Any part that differs from the digest the server
 *      checked refuses, naming the parts (never values): a script, a target
 *      file, the branch or HEAD changed after the check;
 *   9. compares the keyed hash of `PATH`, the target-selecting variables and
 *      the code-injection variables (`NODE_OPTIONS`, `LD_LIBRARY_PATH`,
 *      `GIT_SSH_COMMAND`, …, `isCodeInjectionEnvName`) with the lease's
 *      (`envHash`);
 *  10. under `envView: 'empty'`, computes the digest twice more, strictly
 *      (programs by what runs, without the `PATH` entry that found them, and
 *      the code-injection variables as parts): with no environment and with
 *      the environment the command will really run with. Any part other than
 *      `path` and `unresolved` that differs refuses, because the approval
 *      could not see it (the hook sees no environment):
 *        - `program`: the shell's `PATH` finds another file than the default
 *          `PATH` the approval bound (an nvm `npm`, a `~/.local/bin` or
 *          `node_modules/.bin` program, or one swapped in there after the
 *          approval). The reason names the program and both paths and says
 *          to write the absolute path in the command;
 *        - a variable that selects where the command acts (`AWS_PROFILE`,
 *          `KUBECONFIG`, `DATABASE_URL`, a `CLAUDE_ENV_FILE` export, …) or
 *          that loads code into it (`NODE_OPTIONS`, `PYTHONPATH`, …). The
 *          reason names the variables and says how to bind them: write them
 *          in the command, so the approval shows them, or unset them;
 *  11. replaces itself with argv (`process.execve`: the same process, so the
 *      runtime's signals and exit code reach the command) with exactly the
 *      environment it hashed in steps 9 and 10.
 *
 * A refusal prints `governagents exec: refused: <reason>` on stderr and exits
 * `EXEC_REFUSED_EXIT` (126, "cannot execute"); the runtime shows it to the
 * model as the command's output. The `--lease` mode has no network. The PostToolUse event that follows is the evidence (the hook reads
 * the rewrite back, `eventBeforeLease`, so the post digest compares with the
 * approval's as for any call).
 *
 * What it cannot close (`docs/dev/approvals-delivery.md`): a few
 * microseconds between the last file read and the kernel's `execve`; what
 * the command's own later segments run (`a && b` is checked once, before the
 * shell starts); code the command loads at run time that the resolver does
 * not follow; variables outside the target and code-injection lists that a
 * program reads on its own (T5).
 *
 * The separate `--source` broker mode (7.3.3) is dynamically dispatched to
 * `./source.ts`; these modes cannot be combined. Neither is the `CLAUDE_CODE_SHELL_PREFIX`
 * spike.
 *
 * Import rule: the dispatcher loads this file with `import()` (`bin/governagents.ts`),
 * so the hook's import graph does not change. It is cedar-free all the same:
 * Node built-ins, `@governagents/connectors/hooks` and the hook's modules.
 */
import { realpathSync } from 'node:fs';
import * as path from 'node:path';
import { canonicalJson, changedEcdParts, type HookEventV2 } from '@governagents/connectors/hooks';
import { currentAccount, loadHookConfig, type AccountResult, type ConfigResult, type OsAccount } from '../hook/config';
import { computeEcd1, isCodeInjectionEnvName, isTargetEnvName, nodeEcdFs, type EcdFs, type EcdOptions, type ExecutionContextDigest } from '../hook/ecd';
import { childEnvironment, claimLease, LEASE_ENV_UNSET, LEASE_NONCE_RE, leaseEnvHash, type ExecLease } from '../hook/exec-lease';
import { readFingerprintKey } from '../hook/fingerprint-key';
import { findWorkspaceRoot, nodeLocalFs, type LocalFs } from '../hook/local-context';

/** The exit code of a refusal: "cannot execute", as a shell reports a command it found but could not run. */
export const EXEC_REFUSED_EXIT = 126;
/** The exit code when the program to run does not exist. */
export const EXEC_NOT_FOUND_EXIT = 127;
export const EXEC_USAGE = 'governagents exec (--lease <nonce> | --source <source>) -- <program> [args…]';
/**
 * Parts that may differ between the hook's empty view and the shell's environment in step 10: the `PATH` value itself
 * (what matters is the program it finds, compared by identity) and the unresolved list (it follows the parts compared).
 */
export const RUN_ENV_EXEMPT_PARTS: ReadonlySet<string> = new Set(['path', 'unresolved']);

type Env = Readonly<Record<string, string | undefined>>;

/** What the wrapper talks to; every field has a real default, and tests replace them. */
export interface ExecDeps {
  account(): AccountResult;
  loadConfig(account: OsAccount): ConfigResult;
  /** The environment the wrapper was started with. */
  env: Env;
  cwd(): string;
  /** Wall-clock Unix milliseconds. */
  wallNow(): number;
  /** The account's uid, for the owner checks; undefined skips them. */
  uid: number | undefined;
  realpath(p: string): string | null;
  fs?: EcdFs;
  localFs?: LocalFs;
}

export type ExecArgs = { ok: true; nonce: string; argv: string[] } | { ok: false; reason: string };

/** `--lease <nonce> -- <argv…>` (the words after `exec`). Total: never throws. */
export function parseExecArgs(args: readonly string[]): ExecArgs {
  let nonce: string | null = null;
  let i = 0;
  for (; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--') break;
    if (a === '--lease' || a.startsWith('--lease=')) {
      if (nonce !== null) return { ok: false, reason: '--lease is given more than once' };
      nonce = a === '--lease' ? args[++i] ?? '' : a.slice('--lease='.length);
      continue;
    }
    return { ok: false, reason: `unexpected argument ${JSON.stringify(a.length > 64 ? `${a.slice(0, 64)}…` : a)} (usage: ${EXEC_USAGE})` };
  }
  if (nonce === null) return { ok: false, reason: `--lease <nonce> is required (usage: ${EXEC_USAGE})` };
  if (!LEASE_NONCE_RE.test(nonce)) return { ok: false, reason: 'the lease nonce is not one the hook writes' };
  if (args[i] !== '--') return { ok: false, reason: `-- and the command are required (usage: ${EXEC_USAGE})` };
  const argv = args.slice(i + 1);
  if (!argv.length) return { ok: false, reason: `nothing to run after -- (usage: ${EXEC_USAGE})` };
  return { ok: true, nonce, argv: [...argv] };
}

export type ExecCheck =
  | { ok: true; file: string; argv: string[]; env: Record<string, string>; lease: ExecLease }
  | { ok: false; code: number; reason: string };

const refused = (reason: string): ExecCheck => ({ ok: false, code: EXEC_REFUSED_EXIT, reason });

/** The event the hook computed the digest for, rebuilt from the lease. */
export function leaseEvent(lease: ExecLease): HookEventV2 {
  return {
    runtime: lease.runtime as HookEventV2['runtime'],
    dialect: 'claude',
    hookSource: 'native',
    eventName: 'PreToolUse',
    phase: 'pre',
    toolUseId: null,
    generationId: null,
    sessionId: '',
    cwd: lease.cwd,
    permissionMode: null,
    transcriptPath: null,
    runtimeVersion: null,
    family: 'shell',
    // A Windows lease records the tool (Claude Code's `Bash` or `PowerShell`), which picks the shell and dialect.
    toolName: lease.toolName ?? 'Bash',
    known: true,
    rawInput: lease.command,
    args: { ...lease.args, command: lease.command },
  } as HookEventV2;
}

/**
 * The digest of the lease's call with `env`, computed as the hook computes it (`executionContextFor`, with the key
 * given). `strict` (step 10 only) adds `computeEcd1`'s `programIdentity` and `injectionEnv`, and `onPrograms` receives
 * the program entries.
 */
export function leaseDigest(
  lease: ExecLease,
  env: Env,
  key: Uint8Array,
  opts: { home: string | null; fs?: EcdFs; localFs?: LocalFs; strict?: boolean; onPrograms?: EcdOptions['onPrograms'] },
): ExecutionContextDigest {
  const event = leaseEvent(lease);
  let found: { root: string; gitDir: string | null } | null = null;
  try { found = findWorkspaceRoot(opts.localFs ?? nodeLocalFs(), event.cwd); } catch { found = null; }
  return computeEcd1(event, env, opts.fs ?? nodeEcdFs(), {
    key,
    home: opts.home,
    workspaceRoot: found?.root ?? null,
    gitDir: found?.gitDir ?? null,
    unresolved: [],
    ...(opts.strict ? { programIdentity: true, injectionEnv: true } : {}),
    ...(opts.onPrograms ? { onPrograms: opts.onPrograms } : {}),
  })!;
}

type ProgramEntries = ReadonlyArray<Readonly<Record<string, unknown>>>;

const realOf = (p: Readonly<Record<string, unknown>> | undefined): string | null => (p && typeof p.real === 'string' ? p.real : null);

/**
 * Step 10's reason, from the strict parts that differ between no environment and the run environment: the program the
 * shell's `PATH` finds instead of the one the approval bound (named, with both paths), the target-selecting variables
 * (with their card values, never a credential) and the code-injection variables (names only). Each says how to bind it.
 */
export function runEnvironmentReason(differs: readonly string[], display: Readonly<Record<string, string>>, bound: ProgramEntries, run: ProgramEntries): string {
  const out: string[] = [];
  if (differs.includes('program')) {
    let i = run.findIndex((p, k) => canonicalJson(p) !== canonicalJson(bound[k] ?? null));
    if (i < 0) i = Math.min(run.length, bound.length);
    const word = String(run[i]?.word ?? bound[i]?.word ?? 'a program');
    const real = realOf(run[i]);
    const was = realOf(bound[i]);
    out.push(`the shell's PATH runs a different ${word} (${real ?? 'none found'}) than the approval bound (${was ?? 'not found on the default PATH'}), because the hook sees no environment and binds programs as the default PATH finds them; write the absolute path in the command (${real ?? `/path/to/${word}`} …), then re-run`);
  }
  const rest = differs.filter((n) => n !== 'program');
  const injected = rest.filter((n) => n.startsWith('env.') && !isTargetEnvName(n.slice(4)) && isCodeInjectionEnvName(n.slice(4)));
  const targets = rest.filter((n) => !injected.includes(n));
  const howToBind = (names: readonly string[]): string => {
    const vars = names.filter((n) => n.startsWith('env.')).map((n) => n.slice(4));
    const it = vars.length === 1 ? 'it' : 'them';
    return vars.length ? `write ${it} in the command (${vars[0]}=… <command>, or ${vars[0]}="$${vars[0]}" <command>) so the approval shows ${it}, or unset ${it}, then re-run` : 're-run the same command to ask for a new approval';
  };
  if (targets.length) out.push(`the shell this command runs in selects a target the approval could not see (the hook sees no environment): ${describeParts(targets, display)}; ${howToBind(targets)}`);
  if (injected.length) out.push(`the shell this command runs in sets a variable that loads code into it, which the approval could not see (the hook sees no environment): ${describeParts(injected, {})}; ${howToBind(injected)}`);
  return out.join('; and ');
}

/** `env.NAME` parts as `NAME`, the others as they are; with the card value when the digest shows one (never a secret). */
function describeParts(names: readonly string[], display: Readonly<Record<string, string>>): string {
  return names.slice(0, 12).map((n) => {
    const label = n.startsWith('env.') ? n.slice(4) : n;
    const shown = display[n];
    return shown ? `${label} (${shown})` : label;
  }).join(', ') + (names.length > 12 ? `, and ${names.length - 12} more` : '');
}

/** Steps 1–10: everything up to `execve`. Never throws; a refusal carries its reason. */
export function checkExec(args: readonly string[], deps: ExecDeps): ExecCheck {
  const parsed = parseExecArgs(args);
  if (!parsed.ok) return refused(parsed.reason);
  const injected = LEASE_ENV_UNSET.filter((n) => typeof deps.env[n] === 'string');
  if (injected.length) return refused(`started with ${injected.join(', ')} set; the rewrite starts governagents exec under /usr/bin/env -u …, so this was not started by it`);
  const account = deps.account();
  if (!account.ok) return refused(account.reason.replace(/^(?:governagents|swayantra) hook: /, ''));
  const loaded = deps.loadConfig(account.account);
  if (!loaded.ok) return refused(loaded.reason.replace(/^(?:governagents|swayantra) hook: /, ''));
  const config = loaded.config;
  if (!config.stateDir) return refused('the configuration has no state directory, so there is no lease');
  const claim = claimLease(config.stateDir, parsed.nonce, { ...(deps.uid !== undefined ? { uid: deps.uid } : {}), nowMs: deps.wallNow() });
  if (!claim.ok) return refused(claim.reason);
  const lease = claim.lease;
  if (lease.agentId !== config.agentId) return refused(`the lease ${lease.nonce} was written for another agent`);
  if (parsed.argv.length !== lease.argv.length || parsed.argv.some((a, i) => a !== lease.argv[i])) return refused(`the command is not the one the lease ${lease.nonce} was written for`);
  const here = deps.realpath(deps.cwd());
  const there = deps.realpath(lease.cwd);
  if (!here || !there || here !== there) return refused(`the command would run in ${here ?? deps.cwd()}, not in ${lease.cwd}, where it was approved`);
  const key = readFingerprintKey(config.stateDir, lease.agentId, { ...(deps.uid !== undefined ? { uid: deps.uid } : {}) });
  if (!key.ok) return refused(`the fingerprint key cannot be read (${key.reason})`);
  const env = childEnvironment(deps.env);
  const home = path.dirname(config.stateDir);
  const opts = { home, ...(deps.fs ? { fs: deps.fs } : {}), ...(deps.localFs ? { localFs: deps.localFs } : {}) };
  const view = lease.envView === 'empty' ? {} : env;
  const now = leaseDigest(lease, view, key.key, opts);
  if (now.digest !== lease.ecd.digest) {
    const changed = changedEcdParts(lease.ecd.parts, now.parts);
    return refused(`the execution context changed after the approval (${changed.join(', ') || 'the digest'}); re-run the same command to ask for a new approval`);
  }
  if (leaseEnvHash(key.key, view) !== lease.envHash) return refused('the environment changed after the approval (PATH, a variable that selects a target, or one that loads code); re-run the same command to ask for a new approval');
  if (lease.envView === 'empty') {
    // Strictly, with no environment and with the run environment: programs by what runs, code-injection variables bound.
    let boundPrograms: ProgramEntries = [];
    let runPrograms: ProgramEntries = [];
    const bound = leaseDigest(lease, {}, key.key, { ...opts, strict: true, onPrograms: (p) => { boundPrograms = p; } });
    const run = leaseDigest(lease, env, key.key, { ...opts, strict: true, onPrograms: (p) => { runPrograms = p; } });
    const differs = changedEcdParts(bound.parts, run.parts).filter((n) => !RUN_ENV_EXEMPT_PARTS.has(n));
    if (differs.length) return refused(runEnvironmentReason(differs, run.display, boundPrograms, runPrograms));
  }
  return { ok: true, file: lease.argv[0]!, argv: [...lease.argv], env, lease };
}

/** The parts of `process` the wrapper uses; tests pass a fake. */
export interface ExecProcess {
  stderr: { write(text: string): unknown };
  exit(code: number): void;
  execve?: (file: string, argv: string[], env: Record<string, string>) => void;
}

function defaultExecDeps(): ExecDeps {
  return {
    account: () => currentAccount(),
    loadConfig: (account) => loadHookConfig(account),
    env: { ...process.env },
    cwd: () => process.cwd(),
    wallNow: () => Date.now(),
    uid: typeof process.getuid === 'function' ? process.getuid() : undefined,
    realpath: (p) => { try { return realpathSync(p); } catch { return null; } },
  };
}

/**
 * The process entry `bin/governagents.ts` calls for `governagents exec …`: checks, then replaces this process with the
 * command. On a refusal it prints the reason and exits `EXEC_REFUSED_EXIT`; it never runs the command then.
 */
export async function execMain(args: readonly string[], proc: ExecProcess = process as unknown as ExecProcess, deps?: ExecDeps): Promise<void> {
  // Windows has no execve; the wrapper there holds the files it hashed and starts the command
  // (`./windows.ts`), loaded only on Windows.
  // `--source` (7.3.3) first, on every OS: on Windows it starts the command too (`./source.ts`).
  const separator = args.indexOf('--');
  if (args.slice(0, separator < 0 ? args.length : separator).some((arg) => arg === '--source' || arg.startsWith('--source='))) {
    if (proc === (process as unknown as ExecProcess)) { try { process.emitWarning = (() => {}) as typeof process.emitWarning; } catch { /* nothing to silence */ } }
    const { execSourceMain } = await import('./source');
    await execSourceMain(args, proc);
    return;
  }
  if (!deps && process.platform === 'win32') {
    const { execMainWindows } = await import('./windows');
    return execMainWindows(args);
  }
  deps ??= defaultExecDeps();
  // stderr is the command's: no runtime warning may add a line to it (Bun warns that process.execve is experimental).
  if (proc === (process as unknown as ExecProcess)) { try { process.emitWarning = (() => {}) as typeof process.emitWarning; } catch { /* nothing to silence */ } }
  let check: ExecCheck;
  try {
    check = checkExec(args, deps);
  } catch {
    check = refused('internal error');
  }
  if (!check.ok) {
    proc.stderr.write(`governagents exec: refused: ${check.reason}\n`);
    proc.exit(check.code);
    return;
  }
  const execve = proc.execve ?? ((process as unknown as { execve?: ExecProcess['execve'] }).execve?.bind(process));
  if (typeof execve !== 'function') {
    proc.stderr.write('governagents exec: refused: this build cannot replace itself with the command (process.execve is missing)\n');
    proc.exit(EXEC_REFUSED_EXIT);
    return;
  }
  try {
    execve(check.file, check.argv, check.env);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    proc.stderr.write(`governagents exec: could not start ${check.file}${code ? ` (${code})` : ''}\n`);
    proc.exit(code === 'ENOENT' ? EXEC_NOT_FOUND_EXIT : EXEC_REFUSED_EXIT);
    return;
  }
  // A fake execve in a test returns; the real one never does.
  proc.exit(0);
}
