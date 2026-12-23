/**
 * `governagents uninstall [--json] [--repo [--dir <repo>]]`. Loaded with `import()` from
 * the dispatcher's command table.
 *
 * It runs every config writer's `remove()` (`../writers/`, one per runtime in `WRITER_RUNTIMES`:
 * Claude Code and Cursor, Codex and Copilot CLI):
 *
 *   - a file unedited since the writer's `apply` is restored byte for byte from its backup, or
 *     deleted when it did not exist before (the writer's backup index says which);
 *   - a file edited since then loses only the Govern Agents hook entries, floor rules and `governagents mcp`
 *     bridge entry the writer owns; nothing else in it changes;
 *   - `~/.swayantra/backups/` is kept, copies included (only the writer's index entries go).
 *
 * The default is the user install (this account's runtime settings). `--repo` removes a repository
 * install instead (the project's committed files, the repo mode), in the git root above the
 * working directory or `--dir`; those files are shared with the team, so they are never touched
 * without the flag.
 *
 * A user install also removes the decoy credentials `init` planted (`../decoys.ts`,
 * `removeDecoys`), by the same rules: a file unchanged since they were planted is restored byte for
 * byte (or deleted when it did not exist), an edited one loses only the decoy section and lines that are
 * still exactly as planted. The decoys stay registered in the workspace (uninstall sends nothing); an
 * admin retires them in the console (Settings, Security, Decoy credentials).
 *
 * Afterwards it reads each runtime's hook file again and lists any Govern Agents hook entry still there
 * (one that names another binary and that no writer recorded), which it does not own and leaves for
 * the user. The binary, the keys, the hook config and the CLI login stay in `~/.swayantra`, and this
 * machine's agents stay registered: the console shows them with the "not seen since" badge once their
 * heartbeat goes quiet. A managed install (5.7.2) is not touched: MDM removes it. Nor is the Govern Agents
 * Claude Code plugin: Claude Code removes it (`claude plugin uninstall`), and the report says so.
 *
 * Run from a governed session it is denied by the hook (`agent.self-tamper`, 2.2); this command does
 * not try to detect that itself.
 *
 * The same, on the Windows writers (`../windows-host.ts`: the `LockFileEx` lock and
 * `atomicReplace`, paths compared case-insensitively), so a file unedited since `apply` comes back byte for byte, its
 * UTF-8 byte-order mark and CRLF line endings included. `uninstall --managed` removes the Windows managed install (`../managed/windows-uninstall.ts`): elevated,
 * it unregisters the `governagentsd` service template and the sign-in task, then removes the machine config, keys, fleet
 * token and binary (a file in use at the next restart), keeping the quarantine folder and any folder renamed aside. A
 * standard user is refused. On macOS and Linux a managed install is removed by MDM, so `--managed` refuses there.
 *
 * Exit 0 when every writer removed its entries and nothing of Govern Agents' is left, 1 otherwise
 * (a file it could not read, a writer error, an entry left behind), `'usage'` for words it does not
 * know.
 */
import * as path from 'node:path';
import { scanClaudeCodePlugins } from '../claude-code-plugin/detect';
import { connector } from '@governagents/connectors';
import { removeDecoys, type RemoveDecoysResult } from '../decoys';
import { gitRoot } from '../doctor/context';
import { MANAGED_CONFIG_PATH } from '../hook/config';
import { backupsDir, locksDir, resolveInstallFile, stateDir, userInstallPath } from '../platform/index';
import { WINDOWS_WRITER_RUNTIMES } from '../platform/windows-table';
import { hookSpecForOs, looksLikeOurHook, ownedCommandsByEvent, parseJsonObject, posixWriterFs, refuseRootIntoUserHome, type JsonObject } from '../writers/common';
import { machineWriterEnv, WRITER_RUNTIMES, WriterError, writerFor, type RemoveResult, type WriterEnv, type WriterMode, type WriterRuntime } from '../writers/index';
import { removeSandbox, type SandboxRemoval } from '../sandbox/apply';
import { daemonWriter } from '../writers/daemon';
import { removeGitCredentialConfig } from '../writers/git-credential';
import { removeNativeCredentialConfigs } from '../writers/native-credentials';
import { removeSideDoorConfigs } from '../writers/side-doors';
import type { WindowsManagedHost } from '../managed/windows-install';

export interface UninstallDeps {
  out: (text: string) => void;
  err: (text: string) => void;
  /** The writers' environment for a mode (default: this machine's, `machineWriterEnv`). */
  env: (mode: WriterMode, projectDir?: string) => WriterEnv;
  /** The runtimes to remove (default `WRITER_RUNTIMES`). */
  runtimes: readonly WriterRuntime[];
  cwd: string;
  /** Where to read a machine-wide path (tests point it under a temporary root). */
  systemPath: (p: string) => string;
  /** The managed install's config file this OS has (`/etc/governagents/config.json`; Windows: `<ProgramData>\GovernAgents\config.json`). */
  managedConfigPath?: string;
  /** The OS (`process.platform`), and the Windows machine for `--managed` (tests pass a fake). */
  platform?: string;
  windowsManagedHost?: () => Promise<WindowsManagedHost>;
}

export type RuntimeUninstall =
  | { runtime: WriterRuntime; status: 'removed'; result: RemoveResult }
  /** The writer has no install of this mode (for example no repo install). */
  | { runtime: WriterRuntime; status: 'not-applicable'; detail: string }
  | { runtime: WriterRuntime; status: 'error'; detail: string };

export interface RemainingEntry {
  runtime: WriterRuntime;
  path: string;
  event: string;
  command: string;
}

export interface UninstallReport {
  uninstall: 1;
  ok: boolean;
  mode: WriterMode;
  projectDir: string | null;
  runtimes: RuntimeUninstall[];
  remaining: RemainingEntry[];
  backupsDir: string;
  notes: string[];
  /** What happened to the decoy credentials init planted (absent for a repository install or when none were planted). */
  decoys?: RemoveDecoysResult;
}

/** The flags, or null for words it does not know. */
export function parseUninstallArgs(args: readonly string[]): { json: boolean; repo: boolean; dir: string | null; managed: boolean } | null {
  let json = false;
  let repo = false;
  let managed = false;
  let dir: string | null = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--json' && !json) { json = true; continue; }
    if (a === '--repo' && !repo) { repo = true; continue; }
    if (a === '--managed' && !managed) { managed = true; continue; }
    if (a === '--dir' && dir === null && args[i + 1] && !args[i + 1]!.startsWith('--')) { dir = args[++i]!; continue; }
    return null;
  }
  if (dir !== null && !repo) return null;
  if (managed && repo) return null;
  return { json, repo, dir, managed };
}

/** `uninstall --managed` (Windows only). */
async function managedUninstall(d: UninstallDeps, json: boolean): Promise<number> {
  if ((d.platform ?? process.platform) !== 'win32') { d.err('governagents uninstall: --managed removes the Windows managed install; on macOS and Linux your MDM removes a managed install (https://governagents.io/docs/coding-agents/managed)'); return 1; }
  let host: WindowsManagedHost;
  try {
    host = d.windowsManagedHost ? await d.windowsManagedHost() : await (await import('../managed/windows-managed-ffi')).windowsManagedHost();
  } catch (e) {
    d.err(`governagents uninstall: the Windows platform layer did not load (${e instanceof Error ? e.message : String(e)}); nothing was changed`);
    return 1;
  }
  const { runWindowsManagedUninstall, windowsUninstallLines } = await import('../managed/windows-uninstall');
  const r = await runWindowsManagedUninstall(host);
  if ('refused' in r) { d.err(`governagents uninstall: ${r.refused}`); return 1; }
  d.out(json ? JSON.stringify(r) : windowsUninstallLines(r).join('\n'));
  return r.ok ? 0 : 1;
}

/** Govern Agents hook entries still in a runtime's hook file after `remove()`, ours or not. */
function remainingEntries(runtime: WriterRuntime, env: WriterEnv): RemainingEntry[] {
  // As this OS's writers spell the entries (on Windows, Copilot's `powershell` key in place of `bash`).
  const spec = hookSpecForOs(connector(runtime)?.hookInstall?.[env.mode], env.fs?.os === 'win32' ? 'win32' : 'posix');
  if (!spec || spec.file.format !== 'json') return [];
  let file: string;
  try { file = resolveInstallFile(env.platform, spec.file, env.paths); } catch { return []; }
  let text: string;
  try {
    // Through the writers' own reads.
    const bytes = env.fs ? env.fs.readFile(file) : posixWriterFs.readFile(file);
    if (bytes === null) return [];
    text = bytes.toString('utf8');
  } catch { return []; }
  let doc: JsonObject;
  try { doc = parseJsonObject(text, file); } catch { return []; }
  const out: RemainingEntry[] = [];
  for (const [event, commands] of ownedCommandsByEvent(doc, spec.shape, (c) => typeof c === 'string' && looksLikeOurHook(c))) {
    for (const command of commands) out.push({ runtime, path: file, event, command });
  }
  return out;
}

/** Runs every writer's `remove()` for the mode; never throws for a writer's failure (it is reported). */
export async function uninstallAll(env: WriterEnv, runtimes: readonly WriterRuntime[]): Promise<{ runtimes: RuntimeUninstall[]; remaining: RemainingEntry[] }> {
  const results: RuntimeUninstall[] = [];
  const remaining: RemainingEntry[] = [];
  for (const runtime of runtimes) {
    try {
      const result = await writerFor(runtime, env).remove();
      results.push({ runtime, status: 'removed', result });
    } catch (e) {
      if (e instanceof WriterError && e.code === 'unsupported') { results.push({ runtime, status: 'not-applicable', detail: e.message }); continue; }
      // The writer failed (its entries are still there); the error says so, not a "left" line per entry.
      results.push({ runtime, status: 'error', detail: e instanceof Error ? e.message : String(e) });
      continue;
    }
    remaining.push(...remainingEntries(runtime, env));
  }
  return { runtimes: results, remaining };
}

const defaults = (): UninstallDeps => ({
  out: (t) => process.stdout.write(`${t}\n`),
  err: (t) => process.stderr.write(`${t}\n`),
  env: (mode, projectDir) => machineWriterEnv(mode, projectDir),
  runtimes: WRITER_RUNTIMES,
  cwd: process.cwd(),
  systemPath: (p) => p,
});

function text(r: UninstallReport): string {
  const lines = [`governagents uninstall: the ${r.mode === 'repo' ? `repository install in ${r.projectDir}` : 'user install'}`];
  for (const x of r.runtimes) {
    lines.push(x.runtime);
    if (x.status === 'not-applicable') { lines.push(`  nothing to do: ${x.detail}`); continue; }
    if (x.status === 'error') { lines.push(`  ERROR  ${x.detail}`); continue; }
    const { restored, deleted, edited, untouched, skipped } = x.result;
    for (const p of restored) lines.push(`  restored   ${p} (byte for byte, as it was before Govern Agents wrote it)`);
    for (const p of deleted) lines.push(`  deleted    ${p} (it did not exist before Govern Agents wrote it)`);
    for (const p of edited) lines.push(`  edited     ${p} (changed since Govern Agents wrote it: only the Govern Agents entries were taken out)`);
    for (const s of skipped) lines.push(`  SKIPPED    ${s.path}: ${s.reason}`);
    if (restored.length + deleted.length + edited.length + skipped.length === 0) lines.push(`  nothing of Govern Agents' in ${untouched.length ? untouched.join(', ') : 'its files'}`);
  }
  if (r.decoys) {
    lines.push('decoy credentials');
    for (const p of r.decoys.restored) lines.push(`  restored   ${p} (byte for byte, as it was before Govern Agents planted decoys in it)`);
    for (const p of r.decoys.deleted) lines.push(`  deleted    ${p} (it did not exist before Govern Agents planted decoys in it)`);
    for (const p of r.decoys.edited) lines.push(`  edited     ${p} (changed since: only the decoy entries were taken out)`);
    for (const s of r.decoys.skipped) lines.push(`  SKIPPED    ${s.path}: ${s.reason}`);
  }
  for (const e of r.remaining) lines.push(`LEFT  ${e.path}: ${e.event} still runs ${e.command}, which no Govern Agents install on this machine recorded writing; remove it by hand if it is yours`);
  for (const n of r.notes) lines.push(n);
  return lines.join('\n');
}

export async function uninstallMain(args: readonly string[], deps: Partial<UninstallDeps> = {}): Promise<number | 'usage'> {
  let d = { ...defaults(), ...deps };
  const flags = parseUninstallArgs(args);
  if (!flags) return 'usage';
  if (flags.managed) return managedUninstall(d, flags.json);
  // This machine on Windows: the platform layer first (tests pass their own `env`).
  if (process.platform === 'win32' && !deps.env) {
    const { loadWindowsPlatform, windowsHostWriterEnv } = await import('../windows-host');
    const win = await loadWindowsPlatform();
    if (!win.ok) { d.err(`governagents uninstall: ${win.reason.replace(/^(?:governagents|swayantra)[^:]*: /, '')}; nothing was changed`); return 1; }
    let managed: string | undefined;
    try { managed = win.platform.machineConfigPath(); } catch { managed = undefined; }
    d = { ...d, env: (mode, projectDir) => windowsHostWriterEnv(win.platform, mode, projectDir), runtimes: deps.runtimes ?? WINDOWS_WRITER_RUNTIMES, ...(managed ? { managedConfigPath: managed } : {}) };
  }
  const mode: WriterMode = flags.repo ? 'repo' : 'user';
  let projectDir: string | undefined;
  if (mode === 'repo') {
    projectDir = flags.dir !== null ? path.resolve(d.cwd, flags.dir) : gitRoot(d.cwd) ?? path.resolve(d.cwd);
  }
  const env = d.env(mode, projectDir);
  const windows = env.platform.os === 'win32';
  if (mode === 'repo') {
    const fsx = env.fs ?? posixWriterFs;
    const real = (p: string) => { try { return fsx.realpath(p); } catch { return fsx.path.resolve(p); } };
    const root = env.paths.projectDir ?? projectDir!;
    if (!fsx.exists(root)) { d.err(`governagents uninstall: ${root} does not exist`); return 1; }
    if (fsx.same(real(root), real(env.paths.home))) { d.err('governagents uninstall: --repo needs a repository: run it inside one, or pass --dir <repo> (the home directory holds the user install; run governagents uninstall without --repo for that)'); return 1; }
  }
  try { refuseRootIntoUserHome(env); } catch (e) {
    d.err(`governagents uninstall: refused: ${e instanceof Error ? e.message : String(e)}`);
    return 1;
  }
  // The sandbox settings first: they share a file with the hooks, and each step then finds it as it left it.
  let sandbox: SandboxRemoval[] = [];
  if (mode === 'user' && !windows) {
    try { sandbox = await removeSandbox(env); } catch (e) { d.err(`governagents uninstall: the sandbox settings could not be taken out: ${e instanceof Error ? e.message : String(e)}`); }
  }
  const { runtimes, remaining } = await uninstallAll(env, d.runtimes);
  // On Windows init writes the GitHub helper and the native provider configuration too (not the side-door
  // restrictions), so uninstall removes those there; a user install writes no Run entry for the daemon, so none is removed.
  if (mode === 'user') {
    try { await removeGitCredentialConfig(env); await removeNativeCredentialConfigs(env); if (!windows) await removeSideDoorConfigs(env); }
    catch (e) { d.err(`governagents uninstall: credential helper removal failed: ${e instanceof Error ? e.message : 'unknown error'}`); return 1; }
  }
  if (mode === 'user' && process.platform !== 'win32') {
    try {
      const result = await daemonWriter(env).remove();
      if (result.skipped.length) { d.err(`governagents uninstall: ${result.skipped.map((x) => x.reason).join('; ')}`); return 1; }
    } catch (e) { d.err(`governagents uninstall: daemon removal failed: ${e instanceof Error ? e.message : 'unknown error'}`); return 1; }
  }
  // The decoys init planted in this account's home (a user install only).
  let decoys: RemoveDecoysResult | undefined;
  // Init plants no decoy on Windows yet (TODO(2.12 Windows)), so there is none to remove there.
  if (mode === 'user' && !windows) {
    try {
      const r = await removeDecoys({ home: env.paths.home, stateDir: stateDir(env.platform, env.paths), backupsDir: backupsDir(env.platform, env.paths), locksDir: locksDir(env.platform, env.paths) });
      if (r.hadManifest) decoys = r;
    } catch (e) {
      decoys = { restored: [], deleted: [], edited: [], skipped: [{ path: stateDir(env.platform, env.paths), reason: `the decoy credentials could not be removed: ${e instanceof Error ? e.message : String(e)}` }], hadManifest: true };
    }
  }
  const notes: string[] = [];
  for (const r of sandbox) notes.push(r.outcome === 'failed' ? `Sandbox settings are still in ${r.file}: ${r.reason}` : `Sandbox settings are out of ${r.file}.`);
  const backups = backupsDir(env.platform, env.paths);
  notes.push(`Backups stay in ${backups}.`);
  if (mode === 'repo') notes.push('The repository files changed in your working tree: review and commit the change for the team.');
  // A Windows user install never registered the daemon anywhere (it starts on demand), so nothing is removed for it.
  if (mode === 'user' && windows) notes.push('governagentsd is started on demand on a Windows user install, with no Run entry or service, so there is nothing of it to remove; a running one ends at sign-out.');
  const localMode = (() => {
    // `init --local`: no agent was registered and there is no login, so the workspace note below would be wrong.
    try { return (JSON.parse((env.fs ?? posixWriterFs).readFile((env.fs ?? posixWriterFs).path.join(stateDir(env.platform, env.paths), 'config.json'))?.toString('utf8') ?? '{}') as { mode?: unknown }).mode === 'local'; } catch { return false; }
  })();
  // On Windows the program has a folder of its own (`%LOCALAPPDATA%\\Programs\\GovernAgents`), outside the state folder.
  const programDir = windows ? path.win32.dirname(userInstallPath(env.platform, env.paths)) : null;
  if (programDir) notes.push(`The program stays in ${programDir}; delete that folder to remove it.`);
  const binary = programDir ? '' : 'binary, the ';
  if (localMode) notes.push(`The ${binary}local mode setting and the local log stay in ${stateDir(env.platform, env.paths)}; delete that folder to remove them too.`);
  else notes.push(`The ${binary}keys, the hook config and the CLI login stay in ${stateDir(env.platform, env.paths)}${windows ? ' (the CLI login in Windows Credential Manager)' : ''}. This machine's agents stay registered; the console shows them as "not seen since" once their heartbeat goes quiet. governagents logout revokes the CLI login.`);
  const managedPath = d.managedConfigPath ?? MANAGED_CONFIG_PATH;
  if ((env.fs ?? posixWriterFs).exists(d.systemPath(managedPath))) notes.push(`A managed install is on this machine (${managedPath}); uninstall does not touch it: your device management (${windows ? 'Intune or Group Policy, with governagents uninstall --managed run elevated' : 'MDM'}) removes it.`);
  if (decoys) notes.push('The decoy credentials stay registered in the workspace; an admin retires them in the console (Settings, Security, Decoy credentials).');
  // The Claude Code plugin is Claude Code's to remove; it keeps running the binary that stays.
  if (mode === 'user') {
    // The writers' file access, read as `node:fs` would: a missing file throws ENOENT.
    const fsx = env.fs ?? posixWriterFs;
    const readFile = (f: string): string => {
      const bytes = fsx.readFile(f);
      if (bytes === null) throw Object.assign(new Error(`ENOENT: ${f}`), { code: 'ENOENT' });
      return bytes.toString('utf8');
    };
    const plugin = scanClaudeCodePlugins({ readFile }, env.paths, env.platform).installs.find((i) => i.ours);
    if (plugin) notes.push(`The Govern Agents Claude Code plugin (${plugin.id}) is still installed, and Claude Code keeps running its hooks with the binary that stays: uninstall does not remove it. Run claude plugin uninstall ${plugin.id}.`);
  }
  const failed = runtimes.some((x) => x.status === 'error' || (x.status === 'removed' && x.result.skipped.length > 0)) || Boolean(decoys?.skipped.length);
  const report: UninstallReport = { uninstall: 1, ok: !failed && remaining.length === 0, mode, projectDir: projectDir ?? null, runtimes, remaining, backupsDir: backups, notes, ...(decoys ? { decoys } : {}) };
  d.out(flags.json ? JSON.stringify(report) : text(report));
  return report.ok ? 0 : 1;
}
