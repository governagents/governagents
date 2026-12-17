/**
 * The child-process runner of `governagents copy`: runs `terraform` or a migration command
 * from an argv, never through a shell, and keeps what the copy report needs: the exit code, the duration, whether the
 * deadline stopped it, the last characters of its combined output and, when asked, its whole stdout (`terraform show
 * -json`). Nothing is streamed to this process's own output: a migration tool can print its connection string, and
 * the caller prints only a redacted tail.
 *
 * Tests pass a fake `CommandRunner`; nothing here starts a real `terraform` or migration in a test.
 */
import { spawn } from 'node:child_process';
import { constants } from 'node:os';

export interface RunOptions {
  cwd?: string;
  /** The child's whole environment; absent for this process's own. */
  env?: Record<string, string>;
  /** Kill the child after this many milliseconds (SIGTERM, then SIGKILL 5 s later); absent for no deadline. */
  timeoutMs?: number;
  /** Keep the whole stdout (for `terraform show -json`); otherwise only the combined tail is kept. */
  keepStdout?: boolean;
  /** How many characters of combined stdout and stderr the tail keeps. */
  tailChars: number;
}

export interface RunOutcome {
  /** The exit code; 128 + the signal number when a signal ended it; null when it did not start or the deadline stopped it. */
  exitCode: number | null;
  /** The whole stdout when `keepStdout`, else ''. */
  stdout: string;
  /** The last `tailChars` characters of stdout and stderr, in the order they arrived. */
  tail: string;
  timedOut: boolean;
  durationMs: number;
  /** Why the program did not start (`ENOENT`, …), when it did not. */
  startError?: string;
}

export type CommandRunner = (argv: readonly string[], opts: RunOptions) => Promise<RunOutcome>;

/** How long after the child exits its pipes may stay open (a grandchild holding them) before the result is returned. */
const CLOSE_GRACE_MS = 2_000;
const KILL_GRACE_MS = 5_000;

/** The real runner: `spawn` with an argv (`shell: false`), stdin closed, stdout and stderr collected. */
export const spawnRunner: CommandRunner = (argv, opts) => new Promise<RunOutcome>((resolve) => {
  const started = performance.now();
  let stdout = '', tail = '', timedOut = false, settled = false;
  let exit: { code: number | null; signal: NodeJS.Signals | null } | null = null;
  let killTimer: ReturnType<typeof setTimeout> | null = null, graceTimer: ReturnType<typeof setTimeout> | null = null;
  const keep = (chunk: string) => {
    tail += chunk;
    if (tail.length > opts.tailChars * 4) tail = tail.slice(-opts.tailChars * 2);
  };
  let child: ReturnType<typeof spawn>;
  try {
    child = spawn(argv[0]!, argv.slice(1), { cwd: opts.cwd, env: opts.env ?? process.env, stdio: ['ignore', 'pipe', 'pipe'], shell: false, windowsHide: true });
  } catch (e) {
    resolve({ exitCode: null, stdout: '', tail: '', timedOut: false, durationMs: 0, startError: errorCode(e) });
    return;
  }
  const deadline = opts.timeoutMs === undefined ? null : setTimeout(() => {
    timedOut = true;
    child.kill('SIGTERM');
    killTimer = setTimeout(() => { child.kill('SIGKILL'); }, KILL_GRACE_MS);
  }, Math.max(0, opts.timeoutMs));
  const finish = (startError?: string) => {
    if (settled) return;
    settled = true;
    for (const t of [deadline, killTimer, graceTimer]) if (t) clearTimeout(t);
    child.stdout?.destroy();
    child.stderr?.destroy();
    const durationMs = Math.round(performance.now() - started);
    const signalled = exit?.signal ? 128 + (constants.signals[exit.signal] ?? 0) : null;
    const exitCode = startError || timedOut ? null : exit?.code ?? signalled;
    resolve({ exitCode, stdout: opts.keepStdout ? stdout : '', tail: tail.slice(-opts.tailChars), timedOut, durationMs, ...(startError ? { startError } : {}) });
  };
  child.stdout!.setEncoding('utf8');
  child.stderr!.setEncoding('utf8');
  child.stdout!.on('data', (d: string) => { if (opts.keepStdout) stdout += d; keep(d); });
  child.stderr!.on('data', (d: string) => { keep(d); });
  child.once('error', (e) => finish(errorCode(e)));
  child.once('exit', (code, signal) => {
    exit = { code, signal };
    graceTimer = setTimeout(() => finish(), CLOSE_GRACE_MS);
  });
  child.once('close', (code, signal) => { exit ??= { code, signal }; finish(); });
});

function errorCode(e: unknown): string {
  if (e && typeof e === 'object' && 'code' in e && typeof e.code === 'string') return e.code;
  return e instanceof Error ? e.message.replace(/[\r\n\0]+/g, ' ').slice(0, 200) : 'could not start';
}
