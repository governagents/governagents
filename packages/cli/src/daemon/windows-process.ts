/**
 * Processes on Windows for `governagentsd` and its helpers ("Fallback
 * correlation"): the process table the ancestry walk reads (7.2's fallback, `./ancestry.ts`), the runtime process
 * the hook records, and the command lines the helpers bind a lease to.
 *
 *   - **The table** is one Toolhelp snapshot per walk (`CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`,
 *     `Process32FirstW`/`Process32NextW`: each process's id, its parent's id and its image name), with each process's
 *     creation time from `GetProcessTimes`. Windows does not re-parent an orphan, so a parent id can name a process
 *     started later that reused the id: the walk (`SessionRegistry.ancestors`) stops at a parent created after its
 *     child. A process whose creation time cannot be read ends the walk too.
 *   - **The runtime** the hook records is its nearest ancestor that is not a shell or a launcher (`cmd`, `powershell`,
 *     `pwsh`, Git Bash's `bash` and `sh`, `env`, `timeout`), as on POSIX (`./record.ts`).
 *   - **Command lines** come from WMI's `Win32_Process.CommandLine` (the documented interface for another process's
 *     command line; `NtQueryInformationProcess` and the PEB are internal and may change), read with Windows PowerShell's
 *     `Get-CimInstance` by its absolute path under `FOLDERID_System`, and split by the C runtime's documented rules
 *     (`parseWindowsCommandLine`, "Parsing C command-line arguments"). A process's creation time is read again after
 *     its command line, so a reused id is never bound.
 *
 * Pure: the Win32 and WMI reads are injected (`WindowsProcessApi`); `./windows-ffi.ts` implements them. Part of the
 * hook's graph (`record-session`): Node built-ins and pure modules only.
 */
import * as nodePath from 'node:path';
import { gitAncestorKind, gitWalk } from '../helpers/process-argv';
import { DaemonError } from './protocol';
import type { ProcessIdentity, ProcessLookup, ProcessTable } from './ancestry';

const W = nodePath.win32;

/** One row of the Toolhelp snapshot. */
export interface SnapshotEntry { pid: number; parent: number; exe: string }

export interface WindowsProcessApi {
  /** Every process (`CreateToolhelp32Snapshot` walked with `Process32FirstW`/`Process32NextW`). */
  snapshot(): SnapshotEntry[];
  /** The creation time (`GetProcessTimes`, a FILETIME as 100 ns units since 1601); null when the process cannot be opened. */
  createdAt(pid: number): bigint | null;
  /** WMI `Win32_Process.CommandLine` for these processes (a missing or unreadable one is absent). */
  commandLines(pids: readonly number[]): Map<number, string>;
}

/** The Windows process table: one snapshot per walk, creation times read as the walk reaches each process. */
export function windowsProcessTable(api: WindowsProcessApi): ProcessTable {
  return {
    snapshot(): ProcessLookup {
      let rows: Map<number, SnapshotEntry>;
      try { rows = new Map(api.snapshot().map((r) => [r.pid, r])); } catch { throw new DaemonError('process-lookup-failed'); }
      const created = new Map<number, bigint | null>();
      return (pid: number): ProcessIdentity | null => {
        if (!Number.isSafeInteger(pid) || pid < 1) return null;
        const row = rows.get(pid);
        if (!row) return null;
        if (!created.has(pid)) { let at: bigint | null; try { at = api.createdAt(pid); } catch { at = null; } created.set(pid, at); }
        const at = created.get(pid) ?? null;
        if (at === null) return null;
        return { pid, parent: row.parent, started: at.toString(), created: at, exe: row.exe };
      };
    },
  };
}

/** The shells and launchers between a runtime and the hook (or a helper), by image name without `.exe`, any case. */
export const WINDOWS_SHELL_IMAGES: ReadonlySet<string> = new Set(['sh', 'bash', 'zsh', 'dash', 'fish', 'env', 'timeout', 'cmd', 'powershell', 'pwsh', 'conhost']);

/** An image name without its `.exe`, lower-cased. */
export const imageWord = (exe: string): string => W.basename(exe).replace(/\.exe$/i, '').toLowerCase();

/** The pid of the runtime that started `selfPid` (the hook): its nearest ancestor that is not a shell; null when none. */
export function windowsRuntimeAncestor(table: ProcessTable, selfPid: number): number | null {
  const lookup = table.snapshot();
  const self = lookup(selfPid);
  if (!self) return null;
  let child = self;
  for (let i = 0; i < 128; i += 1) {
    const proc = lookup(child.parent);
    if (!proc || (child.created !== undefined && proc.created !== undefined && proc.created > child.created)) return null;
    if (!WINDOWS_SHELL_IMAGES.has(imageWord(proc.exe ?? ''))) return proc.pid;
    child = proc;
  }
  return null;
}

/**
 * A Windows command line split into arguments by the C runtime's documented rules (Microsoft's "Parsing C
 * command-line arguments"): arguments are separated by spaces or tabs; `"` starts and ends a quoted part; `2n`
 * backslashes before `"` give `n` backslashes and a quote delimiter, `2n+1` give `n` and a literal `"`; other
 * backslashes are literal; `""` inside a quoted part is a literal `"`. The program name (the first argument) ends at
 * the first space or tab outside quotes, and backslashes in it are literal.
 */
export function parseWindowsCommandLine(line: string): string[] {
  const out: string[] = [];
  let i = 0;
  const n = line.length;
  // The program name.
  {
    let arg = '';
    let quoted = false;
    while (i < n) {
      const c = line[i]!;
      if (c === '"') { quoted = !quoted; i += 1; continue; }
      if (!quoted && (c === ' ' || c === '\t')) break;
      arg += c;
      i += 1;
    }
    out.push(arg);
  }
  for (;;) {
    while (i < n && (line[i] === ' ' || line[i] === '\t')) i += 1;
    if (i >= n) break;
    let arg = '';
    let quoted = false;
    while (i < n) {
      const c = line[i]!;
      if (c === '\\') {
        let k = i;
        while (k < n && line[k] === '\\') k += 1;
        const count = k - i;
        if (line[k] === '"') {
          arg += '\\'.repeat(Math.floor(count / 2));
          if (count % 2 === 1) { arg += '"'; i = k + 1; } else i = k;
        } else { arg += '\\'.repeat(count); i = k; }
        continue;
      }
      if (c === '"') {
        if (quoted && line[i + 1] === '"') { arg += '"'; i += 2; continue; }
        quoted = !quoted;
        i += 1;
        continue;
      }
      if (!quoted && (c === ' ' || c === '\t')) break;
      arg += c;
      i += 1;
    }
    out.push(arg);
  }
  return out;
}

/** What the Windows parent-argv readers need. */
export interface WindowsArgvHost {
  table: ProcessTable;
  api: Pick<WindowsProcessApi, 'commandLines'>;
  selfPid: number;
}

/**
 * The command lines of this process's ancestors (nearest first, at most 16), each with the identity it was read for.
 * One WMI read for all of them; an ancestor whose creation time changed while it was read (a reused id) is dropped,
 * and so is everything above it.
 */
export function windowsAncestorArgv(host: WindowsArgvHost): Array<{ pid: number; exe: string; argv: string[] }> {
  const lookup = host.table.snapshot();
  const self = lookup(host.selfPid);
  if (!self) throw new Error('this process is not in the process table');
  const chain: ProcessIdentity[] = [];
  let child = self;
  for (let i = 0; i < 16; i += 1) {
    const proc = lookup(child.parent);
    if (!proc || (child.created !== undefined && proc.created !== undefined && proc.created > child.created)) break;
    chain.push(proc);
    child = proc;
  }
  if (!chain.length) return [];
  const lines = host.api.commandLines(chain.map((p) => p.pid));
  const again = host.table.snapshot();
  const out: Array<{ pid: number; exe: string; argv: string[] }> = [];
  for (const proc of chain) {
    const now = again(proc.pid);
    const line = lines.get(proc.pid);
    if (!now || now.started !== proc.started || line === undefined) break;
    out.push({ pid: proc.pid, exe: proc.exe ?? '', argv: parseWindowsCommandLine(line) });
  }
  return out;
}

/**
 * The parent `git` network command on Windows, as `parentGitArgv` finds it on POSIX: the nearest ancestor whose image
 * is `git.exe` with `push`, `fetch`, `pull`, `clone` or `ls-remote` as its first argument. Its first word is written
 * `git` (the word the command was typed with, which the lease's argv hash binds), whatever path Windows put there.
 */
export function windowsParentGitArgv(host: WindowsArgvHost): string[] {
  const walk = gitWalk();
  for (const p of windowsAncestorArgv(host)) {
    // The image decides what a process is on Windows; `git.exe remote-https …` is git's own transport wrapper.
    const command = walk.next(gitAncestorKind([imageWord(p.exe), ...p.argv.slice(1)]), p.argv);
    if (command) return command;
  }
  throw new Error('no parent git network command');
}

/** The parent `aws`, `kubectl` or `docker` command on Windows (`parentCommandArgv` on POSIX), its first word written as typed. */
export function windowsParentCommandArgv(host: WindowsArgvHost, command: 'aws' | 'kubectl' | 'docker'): string[] {
  let client: string[] | undefined;
  for (const p of windowsAncestorArgv(host)) {
    const word = imageWord(p.exe);
    if (word === command) return [command, ...p.argv.slice(1)];
    // The pip-installed AWS CLI: `python.exe …\Scripts\aws …`.
    if (command === 'aws' && /^python(?:w)?(?:\d+(?:\.\d+)?)?$/.test(word) && imageWord(p.argv[1] ?? '') === 'aws') return ['aws', ...p.argv.slice(2)];
    if (!client && p.argv.length && !WINDOWS_SHELL_IMAGES.has(word)) client = p.argv;
  }
  if (client) return client;
  throw new Error(`no Govern Agents lease for this command: no parent ${command} process; run it through your coding agent`);
}
