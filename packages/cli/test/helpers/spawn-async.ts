/**
 * `spawnSync`'s result without blocking this process's event loop. A test that serves files or a stub control plane
 * with `Bun.serve` answers on its own event loop, so a child that talks to that server must not be waited for with
 * `spawnSync`: the server would not answer until the child gave up (Windows PowerShell 5.1's `Invoke-WebRequest`
 * after 100 s, PowerShell 7's never, so the spawn's own timeout). `spawn-async.test.ts` shows both on any host.
 *
 * Like `spawnSync`: stdin is a pipe that is closed at once (or carries `input`), stdout and stderr are collected as
 * UTF-8, and a child still running at `timeoutMs` is killed with SIGTERM, giving `status: null`. The result is
 * returned once the child has exited and its output has ended; a grandchild that kept the pipes open does not hold
 * it past `closeGraceMs` after the exit.
 */
import { spawn } from 'node:child_process';

export interface AsyncSpawnResult {
  /** The exit code, or null when the child was killed (by the timeout among others) or did not start. */
  status: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  /** Set when the child did not start (as `spawnSync`'s `error`). */
  error?: Error;
  timedOut: boolean;
}

export interface AsyncSpawnOptions {
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  timeoutMs: number;
  input?: string | Uint8Array;
  closeGraceMs?: number;
}

export function spawnWithoutBlocking(file: string, args: readonly string[], o: AsyncSpawnOptions): Promise<AsyncSpawnResult> {
  return new Promise<AsyncSpawnResult>((resolve) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let exit: { status: number | null; signal: NodeJS.Signals | null } | null = null;
    let grace: ReturnType<typeof setTimeout> | null = null;
    const child = spawn(file, [...args], { env: o.env, cwd: o.cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGTERM'); }, o.timeoutMs);
    const finish = (error?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (grace) clearTimeout(grace);
      child.stdout?.destroy();
      child.stderr?.destroy();
      const status = error || timedOut ? null : exit?.status ?? null;
      resolve({ status, signal: exit?.signal ?? null, stdout, stderr, timedOut, ...(error ? { error } : {}) });
    };
    child.stdout!.setEncoding('utf8');
    child.stderr!.setEncoding('utf8');
    child.stdout!.on('data', (d: string) => { stdout += d; });
    child.stderr!.on('data', (d: string) => { stderr += d; });
    child.once('error', (e) => finish(e));
    child.once('exit', (status, signal) => {
      exit = { status, signal };
      grace = setTimeout(() => finish(), o.closeGraceMs ?? 5_000);
    });
    child.once('close', (status, signal) => { exit ??= { status, signal }; finish(); });
    child.stdin!.on('error', () => { /* a child that exits before reading its input */ });
    child.stdin!.end(o.input ?? '');
  });
}
