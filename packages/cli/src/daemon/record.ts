import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { basename } from 'node:path';
import { SessionRegistry } from './ancestry';
import { daemonExchange } from './client';
import { daemonSocketFor } from './system-config';

/** The commands that may sit between the runtime and the hook (the runtime's `sh -c`, `env`, `timeout`). */
export const HOOK_WRAPPER_COMMANDS: readonly string[] = ['sh', 'bash', 'zsh', 'dash', 'fish', 'env', 'timeout'];

/** A process's command name: `/proc/<pid>/comm` on Linux, `ps -o comm=` elsewhere. Throws when it cannot be read. */
export function processCommand(pid: number): string {
  if (process.platform === 'linux') {
    try { return readFileSync(`/proc/${pid}/comm`, 'utf8').trim(); }
    catch { throw new Error('could not identify runtime ancestor'); }
  }
  const out = spawnSync('/bin/ps', ['-p', String(pid), '-o', 'comm='], { encoding: 'utf8', timeout: 1000, env: { PATH: '/usr/bin:/bin' } });
  if (out.status !== 0) throw new Error('could not identify runtime ancestor');
  return out.stdout.trim();
}

/**
 * Shells may sit between the hook and runtime; never bind the short-lived hook shell as the session. The chain is
 * walked from the hook's parent only as far as the first process that is not a wrapper (`SessionRegistry.walk`), so
 * the hook reads two or three processes, not every ancestor up to pid 1 (each a `ps` process on macOS). `deps` are
 * for tests.
 */
export function runtimeAncestor(deps: { ppid?: number; registry?: SessionRegistry; command?: (pid: number) => string } = {}): number | null {
  const command = deps.command ?? processCommand;
  for (const proc of (deps.registry ?? new SessionRegistry()).walk(deps.ppid ?? process.ppid)) {
    if (HOOK_WRAPPER_COMMANDS.includes(basename(command(proc.pid)))) continue;
    return proc.pid;
  }
  return null;
}

export async function recordDaemonSession(home: string, sessionId: string, runtime: string): Promise<void> {
  // Windows records through the pipe client (`./windows-calls.ts`, `hookRecordSession`); the hook calls it there.
  if (process.platform === 'win32') throw new Error('the Windows hook records its session through the Windows daemon calls');
  const runtimePid = runtimeAncestor();
  if (!runtimePid) throw new Error('could not resolve runtime PID');
  // 7.5.1: the managed daemon's socket when the machine runs one as a separate user (`daemonSocketFor`).
  const reply = await daemonExchange(daemonSocketFor({ home }), { op: 'record-session', runtimePid, sessionId, runtime }, 1000);
  if (!('ok' in reply) || !reply.ok) throw new Error('daemon refused session registration');
}

export async function scanDaemonOutput(home: string, output: string): Promise<string[]> {
  // Windows scans through the pipe client (`./windows-calls.ts`, `hookScanOutput`).
  if (process.platform === 'win32') throw new Error('the Windows hook scans through the Windows daemon calls');
  const reply = await daemonExchange(daemonSocketFor({ home }), { op: 'scan', output }, 1000);
  if (!('ok' in reply) || !reply.ok || !Array.isArray(reply.leakedLeaseIds)
    || reply.leakedLeaseIds.length > 1024 || !reply.leakedLeaseIds.every((id) => typeof id === 'string' && /^[a-f0-9-]{36}$/i.test(id))) {
    throw new Error('daemon refused local output scan');
  }
  return reply.leakedLeaseIds;
}
