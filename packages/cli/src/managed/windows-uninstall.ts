/**
 * `governagents uninstall --managed` on Windows. Run elevated, by `Uninstall-GovernAgents.ps1` from the deployment or by an administrator. It:
 *
 *   1. refuses unless the process token is elevated and is SYSTEM or holds `BUILTIN\Administrators`;
 *   2. unregisters the `governagentsd` per-user service template (the `unregisterDaemonService`, which stops the
 *      instances first) and the sign-in task `\GovernAgents\EnrollNewAccounts`;
 *   3. Removes the runtimes' managed entries and restores what they replaced, byte for byte (each writer's
 *      `remove`, from the backups under `<ProgramData>\GovernAgents\backups\`): Claude Code's drop-in, Cursor's
 *      enterprise hooks, Codex's `requirements.toml`, Copilot CLI's `policy.d` file, and VS Code's plugin and its
 *      policies under `HKLM\Software\Policies\Microsoft\VSCode` (each value back to what it was, or taken out);
 *   4. removes, from `<ProgramData>\GovernAgents\` (only when it passes the administrator-only check: the contents of a
 *      folder it cannot vouch for are never deleted), the machine config, the keys, the fleet token, the machine id,
 *      the enrollment status and the lock, and from `<ProgramFiles>\GovernAgents\` the binary, its `.old-*` copies and any
 *      leftover copy; a file in use (the binary this runs from, a daemon instance still exiting) and a folder not
 *      empty yet are scheduled for deletion at the next restart;
 *   5. keeps the quarantine folder and any `GovernAgents.untrusted-*` folder an earlier install renamed aside, and says
 *      where they are; a file it does not know is left in place and listed.
 *
 * Links on the way are removed themselves, never followed (`./windows-elevated.ts`). From a governed session the
 * command is `agent.self-tamper` (2.2): the hook denies it before it runs. Pure over `WindowsManagedHost`.
 */
import * as nodePath from 'node:path';
import { unregisterDaemonService } from '../platform/service-windows';
import { adminOnlyProblem, parseSddl } from '../platform/windows-acl';
import { elevatedFs, type ElevatedFs, type ElevatedReport } from './windows-elevated';
import { elevationProblem, type WindowsManagedHost } from './windows-install';
import { removeWindowsRuntimeWriters, windowsManagedWriterEnv } from './windows-runtimes';
import { ENROLL_TASK_NAME, MANAGED_FOLDER, windowsManagedLayout, type WindowsManagedLayout } from './windows-layout';

const W = nodePath.win32;
const problemText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const SID_DIR_RE = /^S-1-\d+(?:-\d+)+$/i;
const KEY_FILE_RE = /^(?:\.pending-)?[a-z][a-z0-9-]{0,63}\.key$/;
const KEY_TEMP_RE = /^\.(?:\.pending-)?[a-z][a-z0-9-]{0,63}\.key\.[0-9a-f]{1,32}\.tmp$/i;
const STATE_FILES = ['config.json', 'fleet-token', 'machine-id', 'enroll-status.json', 'install.lock', 'enroll-task.xml', 'vscode-coverage.json', 'binary.json'];
const STATE_TEMP_RE = /^\.(?:config\.json|fleet-token|machine-id|enroll-status\.json|enroll-task\.xml|vscode-coverage\.json|binary\.json|quarantine\.json)\.[0-9a-f]{1,32}\.tmp$/i;
/** A backup copy, the index, the registry record, a temporary file of theirs. */
const BACKUP_FILE_RE = /^(?:index\.json|registry\.json|\d{8}T\d{6,}Z?-.+|\.(?:index|registry)\.json\.[0-9a-f]{1,32}\.tmp|\.[^\\/]+\.[0-9a-f]{1,32}\.tmp)$/i;
const RUNTIME_NAME_RE = /^[a-z][a-z0-9-]{0,63}$/;
const LOCK_FILE_RE = /^[a-z][a-z0-9-]{0,63}\.lock$/;
/** The binary, its launcher, their `.old-*` copies and a temporary install copy (`swayantra`, the earlier name, too). */
const BINARY_FILE_RE = /^(?:(?:governagents|swayantra)(?:-hook)?\.exe(?:\.old-[0-9A-Za-z][0-9A-Za-z.-]{0,79})?|\.(?:governagents|swayantra)-install-[0-9a-f]{32}\.exe)$/i;

export interface WindowsUninstallSummary {
  uninstall: 1;
  os: 'windows';
  mode: 'managed';
  ok: boolean;
  service: { status: 'removed' | 'not-registered' | 'failed'; stopped: number; detail?: string };
  signInTask: { name: string; status: 'removed' | 'not-registered' | 'failed'; detail?: string };
  /** Each runtime's managed entries taken out, and what they replaced put back. */
  runtimes: Array<{ runtime: string; restored: string[]; deleted: string[]; edited: string[]; untouched: string[]; skipped: Array<{ path: string; reason: string }>; error?: string }>;
  removed: string[];
  /** Files and folders in use or not empty yet: deleted at the next restart. */
  scheduled: string[];
  /** Kept on purpose: the quarantine folder, folders renamed aside, files the managed install does not know. */
  kept: Array<{ path: string; why: string }>;
  failed: Array<{ path: string; detail: string }>;
  found: ElevatedReport;
  notes: string[];
}

/** `governagents uninstall --managed` on Windows; `{ refused }` for a process that may not run it. */
export async function runWindowsManagedUninstall(host: WindowsManagedHost, opts: { now?: () => Date } = {}): Promise<WindowsUninstallSummary | { refused: string }> {
  const t = (() => { try { return host.token(); } catch { return { elevated: false, system: false, administrators: false }; } })();
  const refusal = elevationProblem(t);
  if (refusal) return { refused: refusal.replace('--managed must run', 'uninstall --managed must run').replace('it writes machine-wide files a standard user cannot change', 'it removes machine-wide files a standard user cannot change') };
  let layout: WindowsManagedLayout;
  try { layout = windowsManagedLayout(host.platform.programFilesDir(), host.platform.programDataDir()); } catch (e) { return { refused: `cannot find the Program Files or ProgramData known folder (${problemText(e)})` }; }
  const fs = elevatedFs(host.win32, host.api, host.random ?? (() => Math.random().toString(16).slice(2, 14)));
  const s: WindowsUninstallSummary = {
    uninstall: 1, os: 'windows', mode: 'managed', ok: false,
    service: { status: 'not-registered', stopped: 0 }, signInTask: { name: ENROLL_TASK_NAME, status: 'not-registered' },
    runtimes: [],
    removed: [], scheduled: fs.report.scheduled, kept: [], failed: [], found: fs.report, notes: [],
  };

  // 2. The service template and the sign-in task.
  const svc = unregisterDaemonService({ scm: host.scm });
  s.service = svc.ok ? { status: svc.deleted ? 'removed' : 'not-registered', stopped: svc.stopped.length } : { status: 'failed', stopped: 0, detail: svc.reason };
  const task = host.tasks.remove(ENROLL_TASK_NAME);
  s.signInTask = task.ok ? { name: ENROLL_TASK_NAME, status: task.removed ? 'removed' : 'not-registered' } : { name: ENROLL_TASK_NAME, status: 'failed', detail: task.detail };

  // 3. The runtimes' managed entries out, what they replaced back (the backups are still in the state folder).
  const stateTrusted = fs.kind(layout.stateDir) === 'dir' && adminOnlyProblem(parseSddl(fs.sddl(layout.stateDir) ?? ''), layout.stateDir, { requireProtected: true }) === null;
  if (stateTrusted) {
    const random = host.random ?? (() => Math.random().toString(16).slice(2, 14));
    const env = windowsManagedWriterEnv({ win32: host.win32, api: host.api, fs, registry: host.registry, layout, accounts: [], options: {}, now: opts.now ?? (() => new Date()), random });
    s.runtimes = await removeWindowsRuntimeWriters(env);
    for (const r of s.runtimes) {
      if (r.error) s.failed.push({ path: r.runtime, detail: r.error });
      for (const k of r.skipped) s.kept.push({ path: k.path, why: k.reason });
    }
  } else if (fs.kind(layout.stateDir) !== 'missing') s.notes.push(`The runtimes' managed settings were not taken out: ${layout.stateDir} fails the administrator-only check, so its backups are not trusted to restore from; check the runtimes' managed folders by hand.`);

  // 4. The state folder, then the binary folder.
  const keyFile: Rule = (n) => (KEY_FILE_RE.test(n) || KEY_TEMP_RE.test(n) ? 'file' : null);
  const keys: Rule = (n) => (SID_DIR_RE.test(n) ? { folder: keyFile } : null);
  clean(fs, layout.stateDir, s, (name) => {
    const n = name.toLowerCase();
    if (STATE_FILES.includes(n) || STATE_TEMP_RE.test(name)) return 'file';
    if (n === 'keys') return { folder: keys };
    if (n === 'quarantine') return { keep: 'the quarantine folder (files moved out of managed folders; only SYSTEM and Administrators can read it): restore from it, or delete it, by hand' };
    // What the quarantine holds and where it came from stays beside it.
    if (n === 'quarantine.json') return { keep: 'the record of what is in the quarantine folder and where each file came from' };
    if (n === 'backups') return { folder: (b) => (RUNTIME_NAME_RE.test(b) ? { folder: (f) => (BACKUP_FILE_RE.test(f) ? 'file' : null) } : null) };
    if (n === 'locks') return { folder: (f) => (LOCK_FILE_RE.test(f) ? 'file' : null) };
    return null;
  });
  clean(fs, layout.binaryDir, s, (name) => (BINARY_FILE_RE.test(name) ? 'file' : null));

  // 5. Folders an earlier install renamed aside are the admin's to look at.
  for (const root of [layout.programData, layout.programFiles]) {
    for (const name of fs.list(root)) if (name.toLowerCase().startsWith(`${MANAGED_FOLDER.toLowerCase()}.untrusted-`)) s.kept.push({ path: W.join(root, name), why: 'a folder a managed install found failing the administrator-only check and renamed aside: its contents are as it found them; look through it, then delete it by hand' });
  }
  s.ok = s.failed.length === 0 && s.service.status !== 'failed' && s.signInTask.status !== 'failed';
  if (s.scheduled.length) s.notes.push('Some files are in use (this command runs from the managed binary): they are deleted at the next restart.');
  s.notes.push('The agents stay registered in the workspace; retire them in the console (Agents, Machines) if this machine is leaving the fleet.');
  return s;
}

/** What to do with a name inside a managed folder: delete the file, clean a folder by its own rule, keep it (and why), or (null) leave it as unknown. */
type Rule = (name: string, path: string) => 'file' | { folder: Rule } | { keep: string } | null;

/**
 * Remove what `rule` names in `dir` (a managed folder that passes the administrator-only check), then `dir` itself
 * unless something stays. True when the folder is gone or scheduled for the restart.
 */
function clean(fs: ElevatedFs, dir: string, s: WindowsUninstallSummary, rule: Rule): boolean {
  const kind = fs.kind(dir);
  if (kind === 'missing') return true;
  if (kind === 'link') { fs.removeFolder(dir); return true; }
  if (kind === 'file') { s.kept.push({ path: dir, why: 'a file where a managed folder belongs: not the managed install\'s, left as found' }); return false; }
  const problem = adminOnlyProblem(parseSddl(fs.sddl(dir) ?? ''), dir, { requireProtected: true });
  if (problem) { s.kept.push({ path: dir, why: `it fails the administrator-only check (${problem}), so it is not the managed install's folder as it was left: nothing in it was deleted` }); return false; }
  let stays = false;
  for (const name of fs.list(dir).sort()) {
    const p = W.join(dir, name);
    const what = rule(name, p);
    try {
      if (what === 'file') { if (fs.deleteFile(p) && !s.scheduled.includes(p)) s.removed.push(p); continue; }
      if (what && 'folder' in what) { if (!clean(fs, p, s, what.folder)) stays = true; continue; }
      s.kept.push({ path: p, why: what ? what.keep : 'not a file the managed install writes: left in place' });
      stays = true;
    } catch (e) {
      s.failed.push({ path: p, detail: problemText(e) });
      stays = true;
    }
  }
  if (stays) return false;
  try { if (fs.removeFolder(dir) && !s.scheduled.includes(dir)) s.removed.push(dir); return true; } catch (e) { s.failed.push({ path: dir, detail: problemText(e) }); return false; }
}

export function windowsUninstallLines(s: WindowsUninstallSummary): string[] {
  const out = [s.ok ? 'governagents uninstall --managed: the Windows managed install is removed' : 'governagents uninstall --managed did not finish:'];
  out.push(`- governagentsd service template: ${s.service.status}${s.service.stopped ? ` (${s.service.stopped} running instance${s.service.stopped === 1 ? '' : 's'} stopped)` : ''}${s.service.detail ? `: ${s.service.detail}` : ''}`);
  out.push(`- sign-in task ${s.signInTask.name}: ${s.signInTask.status}${s.signInTask.detail ? `: ${s.signInTask.detail}` : ''}`);
  for (const r of s.runtimes) {
    const parts = [...r.restored.map((p) => `restored ${p}`), ...r.deleted.map((p) => `removed ${p}`), ...r.edited.map((p) => `took Govern Agents' entries out of ${p}`)];
    out.push(`- ${r.runtime} managed settings: ${r.error ? `FAILED: ${r.error}` : parts.length ? parts.join('; ') : 'nothing of Govern Agents\' was there'}`);
  }
  for (const l of s.found.removedLinks) out.push(`- found a link at ${l}: removed it, not what it pointed to`);
  for (const p of s.removed) out.push(`- removed ${p}`);
  for (const p of s.scheduled) out.push(`- ${p}: deleted at the next restart (in use, or not empty yet)`);
  for (const k of s.kept) out.push(`- kept ${k.path}: ${k.why}`);
  for (const f of s.failed) out.push(`- FAILED ${f.path}: ${f.detail}`);
  for (const n of s.notes) out.push(n);
  return out;
}
