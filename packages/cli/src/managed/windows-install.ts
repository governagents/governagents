/**
 * `governagents install --managed` on Windows (and the "Windows
 * track (W)" section). Run elevated by an Intune Win32 app (install behaviour System) or a Group Policy computer
 * startup script, through `Install-GovernAgents.ps1` (`@governagents/connectors`, `windows-deployment.ts`). In order,
 * holding `<ProgramData>\GovernAgents\install.lock`:
 *
 *   1. **Refuses** unless the process token is elevated and is SYSTEM or holds `BUILTIN\Administrators`.
 *   2. **The folders**, by the reparse-point rule (`./windows-elevated.ts`): `<ProgramFiles>\GovernAgents\` and
 *      `<ProgramData>\GovernAgents\` with the DACLs of `./windows-layout.ts`; a link there is removed, a folder that fails
 *      the administrator-only check is renamed aside to `GovernAgents.untrusted-<random>` (its contents kept, never
 *      deleted), and a fresh folder is created. The output says what it found.
 *   3. A `.old-*` file still in use is scheduled for deletion at the next restart, because a standard
 *      user's later runs cannot delete it.
 *   4. **The fleet token** from `--fleet-token-file` (the payloads never put the token on a command line: Intune and
 *      Group Policy record command lines), else `--fleet-token`, else the stored one; kept at
 *      `<ProgramData>\GovernAgents\fleet-token` for SYSTEM and Administrators only. Never printed, logged or sent anywhere
 *      but `POST /fleet/enroll`'s `Authorization` header. The machine id beside it, the same way.
 *   5. **The accounts**: every profile under `HKLM\…\ProfileList` whose SID is a local or Active
 *      Directory user (`S-1-5-21-…`) or an Entra ID user (`S-1-12-1-…`); the well-known service and system SIDs are
 *      skipped. One `POST /fleet/enroll` per account that is not enrolled yet (one token use each), with exactly
 *      5.7.1's fields: the down-level OS user name and git email (once), the runtimes and their public keys, and the
 *      machine. Never the SID. A run with nothing new sends nothing, so it spends no token use.
 *   6. **The keys**: one per account and runtime at `<ProgramData>\GovernAgents\keys\<SID>\<runtime>.key`, for SYSTEM
 *      and Administrators, and read only for that account's SID; written for SYSTEM and Administrators only until the
 *      control plane holds the public half.
 *   7. **The hook configuration** `<ProgramData>\GovernAgents\config.json` in 1.4's managed format, its `agents` map keyed
 *      by the account SID (which the hook takes from its process token), checked with the hook's own parser for
 *      every account first.
 *   8. **The daemon**: the `registerDaemonService` with the quoted machine-wide image (a per-user service).
 *   9. **The sign-in task** `\GovernAgents\EnrollNewAccounts`: `governagents.exe install --managed --enroll-new` as SYSTEM at
 *      any user's sign-in, which runs steps 4 to 7 for accounts that have no agent yet, with the stored token.
 *
 *  10. The summary
 *      names a tier only from a `GUARANTEE_MATRIX` row that is `matches` on Windows (`./tier-summary.ts`), else
 *      "expected, unconfirmed" or "measured, not claimed". Claude Code that needs an admin step exits 3, as on POSIX.
 *
 * The developer then runs `governagents init` (5.7.1's claim).
 *
 * Pure: the machine is injected (`WindowsManagedHost`); `./windows-managed-ffi.ts` builds the real one on a Windows host
 * (dynamic import), and the tests use a fake Windows machine. Open source (`packages/cli`): HTTP only.
 */
import { createHash, randomBytes } from 'node:crypto';
import type { CapabilitiesFile } from '@governagents/connectors';
import * as nodePath from 'node:path';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { isSwyToken } from '@governagents/agent-identity/token-family';
import { machineKeyHash, publicKeyFromPem } from '../agent/keys';
import { parseHookConfig } from '../hook/config';
import { deviceBaseUrl } from '../login/device';
import { renameAside } from '../release/update-windows';
import { LEGACY_WINDOWS_HOOK_LAUNCHER, WINDOWS_HOOK_LAUNCHER, windowsHookLauncherPath } from '../release/windows-hook-launcher';
import type { RegistryApi } from '../platform/registry-windows';
import type { ScmApi } from '../platform/service-windows';
import { registerDaemonService } from '../platform/service-windows';
import type { Win32, WindowsPlatform } from '../platform/windows';
import { sameWindowsPath } from '../platform/windows-paths';
import { gitEmailOf } from './accounts';
import { existingAccountAgents, renderManagedConfig, sameWorkspace, type ManagedAccountAgents, type ManagedRuntimeAgent } from './config';
import { bundleSigningKey, fleetEnroll, type TransportOptions } from './enroll';
import { elevatedFs, sameDacl, type ElevatedApi, type ElevatedFs, type ElevatedReport } from './windows-elevated';
import { tierSummary, tierSummaryLines, type TierSummary, type TierSummaryRuntime } from './tier-summary';
import { parseVscodeBlock } from './vscode';
import { detectVscodeWindows, readVscodeCoverageWindows, runWindowsRuntimeWriters, storeVscodeCoverageWindows, windowsManagedWriterEnv, WINDOWS_MANAGED_WRITER_RUNTIMES, type WindowsRuntimeSummary } from './windows-runtimes';
import type { VscodeCoverageOptions, VscodePresence } from '../writers/managed/common';
import {
  accountKeyDir, accountKeyDirSddl, accountKeyPath, accountKeySddl, BINARY_DIR_SDDL, BINARY_FILE_SDDL, ENROLL_TASK_NAME, enrollableSid, enrollTaskBytes, enrollTaskXml,
  KEYS_DIR_SDDL, osUserName, pendingKeyPath, PUBLIC_FILE_SDDL, SECRET_FILE_SDDL, STATE_DIR_SDDL, windowsManagedLayout, type WindowsManagedLayout,
} from './windows-layout';

const W = nodePath.win32;

/** The runtimes a Windows managed install enrolls; this adds VS Code (`copilot-vscode`) where VS Code is installed. */
export const WINDOWS_MANAGED_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli'] as const;
export type WindowsManagedRuntime = (typeof WINDOWS_MANAGED_RUNTIMES)[number] | 'copilot-vscode';
export const isWindowsManagedRuntime = (v: string): v is WindowsManagedRuntime => (WINDOWS_MANAGED_WRITER_RUNTIMES as readonly string[]).includes(v);
/** The exit code when Claude Code needs an admin step (server-managed settings, the policy registry value): 5.7.2's `EXIT_CLAUDE_SERVER_MANAGED`. */
export const WINDOWS_EXIT_ADMIN_STEP = 3;

const MAX_BINARY_BYTES = 1024 * 1024 * 1024;
const MAX_TOKEN_BYTES = 4096;
const MAX_CONFIG_BYTES = 1024 * 1024;
const MACHINE_ID_RE = /^[0-9a-f]{64}\n?$/;
const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const LOCK_WAIT_MS = 30_000;

/** The task scheduler, through `schtasks.exe` from `FOLDERID_System`. */
export interface EnrollTaskApi {
  /** `schtasks /Create /TN <name> /XML <file> /RU SYSTEM /F`. */
  register(name: string, xmlFile: string): { ok: true } | { ok: false; detail: string };
  /** `schtasks /Delete /TN <name> /F`; `removed: false` when there was none. */
  remove(name: string): { ok: true; removed: boolean } | { ok: false; detail: string };
  /** `schtasks /Query /TN <name> /XML`: the registered definition, or null when there is none. */
  query(name: string): string | null;
}

/** The Windows machine the managed installer runs on. */
export interface WindowsManagedHost {
  win32: Win32;
  /** The platform over `win32`: the known folders and `isAdminOnly`. */
  platform: WindowsPlatform;
  api: ElevatedApi;
  /** `TokenElevation`, the token's user (SYSTEM), and `CheckTokenMembership` for `BUILTIN\Administrators`. */
  token(): { elevated: boolean; system: boolean; administrators: boolean };
  /** The profiles under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList` (`ProfileImagePath` expanded). */
  profiles(): Array<{ sid: string; profilePath: string | null }>;
  /** `LookupAccountSidW`: the account's name and domain (the computer's name for a local account). */
  lookupSid(sid: string): { name: string; domain: string } | null;
  scm: ScmApi;
  tasks: EnrollTaskApi;
  /** The registry (VS Code's policies, Claude Code's policy value). */
  registry: RegistryApi;
  /** Hex for temporary and aside names. */
  random?: () => string;
  /** Actual Authenticode verification with the compiled publisher pin, before copying either release component. */
  authenticateReleaseFile?(file: string): string | null;
}

export interface WindowsInstallOptions {
  /** `--url` (an origin); not needed with `enrollNew`. */
  url: string | null;
  tenant: string | null;
  fleetToken: string | null;
  /** `--fleet-token-file`: read here, never echoed. */
  fleetTokenFile: string | null;
  runtimes: string[] | null;
  gitEmail: boolean;
  proxy: string | null;
  caFile: string | null;
  offlineMode: 'bounded' | 'fail-closed' | null;
  offlineStale: 'reads' | 'deny-all' | null;
  /** `--enroll-new`: the sign-in task's run (only accounts with no agent yet; no binary, service or task). */
  enrollNew: boolean;
}

export interface WindowsInstallDeps {
  fetch: typeof fetch;
  /** The running release binary (`process.execPath` of a compiled build); null in a source run. */
  sourceBinary: string | null;
  hostname: string;
  arch: string;
  now: () => Date;
  /** Reads `--fleet-token-file` and `--ca-file` (the package folder may be a UNC share): at most `max` bytes. */
  readFile: (file: string, max: number) => string;
  /** Whether a plain-http url is accepted in the written config (default: only for a loopback host, as on POSIX). */
  allowHttp?: boolean;
  /** This build's version (the VS Code plugin's `plugin.json` version). */
  buildVersion?: string;
  /** The capabilities record the Windows managed locations come from (default the committed one; tests pass a fixture). */
  record?: CapabilitiesFile;
}

export interface WindowsAccountSummary {
  osUser: string;
  status: 'enrolled' | 'already-enrolled' | 'failed';
  agents: Array<{ runtime: string; agentId: string; slug: string | null; created: boolean }>;
  detail?: string;
  upgradeUrl?: string;
}

export interface WindowsInstallSummary {
  install: 1;
  os: 'windows';
  mode: 'install' | 'enroll-new';
  ok: boolean;
  exitCode: number;
  tenant: string | null;
  url: string | null;
  machineId: string | null;
  binary: { path: string; status: 'installed' | 'unchanged' | 'failed' | 'not-touched'; detail?: string; aside?: string };
  config: { path: string; status: 'written' | 'unchanged' | 'failed' | 'not-written'; detail?: string };
  accounts: WindowsAccountSummary[];
  /** Profiles skipped by their SID class (counted, never listed by SID). */
  skippedProfiles: number;
  service: { status: 'registered' | 'updated' | 'failed' | 'not-touched'; commandLine?: string; detail?: string };
  signInTask: { name: string; status: 'registered' | 'failed' | 'not-touched'; detail?: string };
  /** Each runtime's managed settings. */
  runtimes: WindowsRuntimeSummary[];
  /** VS Code on this machine, and the workspace's coverage options the plugin's policies follow. */
  vscode?: { found: boolean; version: string | null; detail: string; notes: string[]; coverage: VscodeCoverageOptions | null; refused: Array<{ osUser: string; detail: string; upgradeUrl?: string }> };
  /** The tier per runtime, as the guarantee matrix in this release measured it on Windows. */
  tiers?: TierSummary;
  found: ElevatedReport;
  /** What the runtimes' folders held that a user could change (links removed, folders re-secured, files quarantined). */
  runtimeFolders?: { resecured: string[]; created: string[]; quarantined: Array<{ from: string; to: string; why: string }> };
  notes: string[];
}

const problemText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const utf8 = (b: Uint8Array) => Buffer.from(b).toString('utf8');
const hex = (n: number) => randomBytes(n).toString('hex');
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Closing notes on every Windows summary (the honesty lines). */
export const WINDOWS_INSTALL_CLOSING_NOTES: readonly string[] = Object.freeze([
  'Each developer runs `governagents init` as their own account to become the owner of their agents on this machine; until then the agents cannot raise approvals, and their gated calls are denied.',
  'A local administrator can remove a managed install: withhold admin rights from the accounts it covers.',
  'Every account with a user profile on this machine is enrolled; one that signs in later is enrolled by the sign-in task, and until then its governed calls are denied.',
  'No runtime tier is claimed on Windows until the 0.8 matrix measures it there and section 3 takes it up: each runtime says "expected, unconfirmed" until then, or "measured, not claimed" once measured.',
]);

/** Why the process may not run the managed install, or null. */
export function elevationProblem(t: { elevated: boolean; system: boolean; administrators: boolean }): string | null {
  if (!t.elevated) return '--managed must run elevated (your deployment runs it as SYSTEM; by hand, from an elevated PowerShell): it writes machine-wide files a standard user cannot change';
  if (!t.system && !t.administrators) return '--managed must run as SYSTEM or as a member of BUILTIN\\Administrators';
  return null;
}

/** The enrollment status file: the last run's outcome per account SID (local only, read by `doctor`). */
export interface EnrollStatusFile {
  version: 1;
  updatedAt: string;
  accounts: Record<string, { status: 'enrolled' | 'failed'; at: string; detail?: string }>;
}

export function parseEnrollStatus(text: string | null): EnrollStatusFile | null {
  if (!text) return null;
  try {
    const doc = JSON.parse(text.replace(/^﻿/, '')) as unknown;
    if (!isObject(doc) || doc.version !== 1 || !isObject(doc.accounts)) return null;
    return doc as unknown as EnrollStatusFile;
  } catch { return null; }
}

/* ------------------------------------------------------------------ binary */

function installBinary(host: WindowsManagedHost, fs: ElevatedFs, layout: WindowsManagedLayout, source: string | null, random: () => string): WindowsInstallSummary['binary'] {
  const target = layout.binary;
  const current = fs.readFile(target, MAX_BINARY_BYTES);
  if (current && !(current instanceof Uint8Array)) {
    // A link or a file an ordinary user could change, in a folder that just passed the check: replaced below.
    if (fs.kind(target) === 'link') fs.deleteFile(target);
  }
  if (!source) {
    if (current instanceof Uint8Array) return { path: target, status: 'unchanged', detail: 'run from source: the installed binary was kept' };
    return { path: target, status: 'failed', detail: 'run this from the released governagents.exe (a source run has no binary to install)' };
  }
  if (sameWindowsPath(source, target)) return { path: target, status: 'unchanged' };
  let bytes: Uint8Array | null;
  try { bytes = host.win32.readFile(source, MAX_BINARY_BYTES, false); } catch (e) { return { path: target, status: 'failed', detail: `cannot read ${source}: ${problemText(e)}` }; }
  if (!bytes) return { path: target, status: 'failed', detail: `cannot read ${source}` };
  const want = sha(bytes);
  if (current instanceof Uint8Array && sha(current) === want) {
    fs.setFileDacl(target, BINARY_FILE_SDDL);
    return { path: target, status: 'unchanged' };
  }
  const tmp = W.join(layout.binaryDir, `.governagents-install-${hex(16)}.exe`);
  fs.createNew(tmp, bytes, BINARY_FILE_SDDL);
  const copy = host.win32.readFile(tmp, MAX_BINARY_BYTES, false);
  if (!copy || sha(copy) !== want) { fs.deleteFile(tmp); return { path: target, status: 'failed', detail: `the copy at ${tmp} does not hash to ${source}` }; }
  const signatureProblem = host.authenticateReleaseFile?.(tmp) ?? null;
  if (signatureProblem) { fs.deleteFile(tmp); return { path: target, status: 'failed', detail: `the staged release file is refused: ${signatureProblem}` }; }
  const moves = { moveNoReplace: (a: string, b: string) => host.win32.moveNoReplace(a, b), sleep: (ms: number) => host.win32.sleep(ms) };
  let aside: string | undefined;
  if (fs.kind(target) === 'file') {
    // The rename-aside: a running governagents.exe (a hook, governagentsd) cannot be replaced, but it can be renamed.
    const r = renameAside(moves, target, 'managed', random);
    if (!r.ok) { fs.deleteFile(tmp); return { path: target, status: 'failed', detail: `the current ${target} could not be renamed aside (${r.detail})` }; }
    aside = r.path;
  }
  try {
    host.win32.moveNoReplace(tmp, target);
  } catch (e) {
    if (aside) { try { host.win32.moveNoReplace(aside, target); } catch { /* left as .old-*: the next run tries again */ } }
    fs.deleteFile(tmp);
    return { path: target, status: 'failed', detail: `the new binary could not be moved into place (${problemText(e)})` };
  }
  // The old binary, and any earlier `.old-*`: deleted, or (in use) scheduled for the next restart.
  for (const name of /\\(?:governagents|swayantra)-hook\.exe$/i.test(target) ? [] : fs.list(layout.binaryDir)) {
    if (!/^(?:governagents|swayantra)(?:-hook)?\.exe\.old-[0-9A-Za-z][0-9A-Za-z.-]{0,79}$/i.test(name) && !/^\.(?:governagents|swayantra)-install-[0-9a-f]{32}\.exe$/i.test(name)) continue;
    const p = W.join(layout.binaryDir, name);
    if (sameWindowsPath(p, tmp)) continue;
    try { fs.deleteFile(p); } catch { /* left for a later run */ }
  }
  return { path: target, status: 'installed', ...(aside ? { aside } : {}) };
}

function installRelease(host: WindowsManagedHost, fs: ElevatedFs, layout: WindowsManagedLayout, source: string | null, random: () => string): WindowsInstallSummary['binary'] {
  if (!source) return { path: layout.binary, status: 'failed', detail: 'run from the released governagents.exe with its signed native governagents-hook.exe; a source run cannot install the release pair' };
  // The launcher beside the source by its name (`governagents-hook.exe` beside `governagents.exe`, `swayantra-hook.exe`
  // beside `swayantra.exe`), else whichever of the two is there (the deployment folder's `governagents-windows-x64.exe`).
  const sourceDir = W.dirname(source);
  const sourceLauncher = [windowsHookLauncherPath(source), W.join(sourceDir, WINDOWS_HOOK_LAUNCHER), W.join(sourceDir, LEGACY_WINDOWS_HOOK_LAUNCHER)]
    .find((p) => { try { return fs.kind(p) === 'file'; } catch { return false; } }) ?? windowsHookLauncherPath(source);
  for (const file of [source, sourceLauncher]) {
    const problem = host.authenticateReleaseFile ? host.authenticateReleaseFile(file) : 'no trusted Authenticode verifier is available';
    if (problem) return { path: layout.binary, status: 'failed', detail: `${file}: ${problem}; neither executable was installed` };
  }
  const targetLauncher = windowsHookLauncherPath(layout.binary);
  const launcher = installBinary(host, fs, { ...layout, binary: targetLauncher }, sourceLauncher, random);
  if (launcher.status === 'failed') return { ...launcher, path: layout.binary };
  const binary = installBinary(host, fs, layout, source, random);
  if (binary.status === 'failed' && launcher.status === 'installed') {
    try {
      const moved = renameAside({ moveNoReplace: (a, b) => host.win32.moveNoReplace(a, b), sleep: (ms) => host.win32.sleep(ms) }, targetLauncher, 'rollback', random);
      if (!moved.ok) throw new Error(moved.detail);
      if (launcher.aside) host.win32.moveNoReplace(launcher.aside, targetLauncher);
      fs.deleteFile(moved.path);
    } catch (e) { binary.detail += `; launcher rollback failed (${problemText(e)})`; }
  }
  return binary;
}

/* -------------------------------------------------------------- the run */

interface KeyPlan { runtime: string; publicKey: string; pem: string | null; existing: ManagedRuntimeAgent | null; pending: string | null; final: string }

/** `governagents install --managed [--enroll-new]` on Windows: the summary (never throws for a refusal of the machine). */
export async function runWindowsManagedInstall(host: WindowsManagedHost, d: WindowsInstallDeps, o: WindowsInstallOptions): Promise<WindowsInstallSummary | { refused: string }> {
  const t = (() => { try { return host.token(); } catch { return { elevated: false, system: false, administrators: false }; } })();
  const refusal = elevationProblem(t);
  if (refusal) return { refused: refusal };
  let layout: WindowsManagedLayout;
  try { layout = windowsManagedLayout(host.platform.programFilesDir(), host.platform.programDataDir()); } catch (e) { return { refused: `cannot find the Program Files or ProgramData known folder (${problemText(e)})` }; }
  if (o.runtimes && !o.runtimes.every(isWindowsManagedRuntime)) return { refused: `--runtime on Windows names ${WINDOWS_MANAGED_WRITER_RUNTIMES.join(', ')}` };
  if (o.proxy && !/^http:\/\/[^/@\s]+:\d+\/?$/.test(o.proxy)) return { refused: '--proxy must be an http://host:port origin, without credentials' };
  if (o.caFile && !W.isAbsolute(o.caFile)) return { refused: '--ca-file must be an absolute path' };
  const random = host.random ?? (() => hex(6));
  const fs = elevatedFs(host.win32, host.api, random);
  const summary: WindowsInstallSummary = {
    install: 1, os: 'windows', mode: o.enrollNew ? 'enroll-new' : 'install', ok: false, exitCode: 1, tenant: o.tenant, url: null, machineId: null,
    binary: { path: layout.binary, status: 'not-touched' }, config: { path: layout.config, status: 'not-written' }, accounts: [], skippedProfiles: 0,
    service: { status: 'not-touched' }, signInTask: { name: ENROLL_TASK_NAME, status: 'not-touched' }, runtimes: [], found: fs.report, notes: [],
  };
  const finish = (): WindowsInstallSummary => {
    const failed = summary.binary.status === 'failed' || summary.config.status === 'failed' || (summary.mode === 'install' && summary.config.status === 'not-written') || summary.accounts.some((a) => a.status === 'failed') || summary.service.status === 'failed' || summary.signInTask.status === 'failed' || summary.runtimes.some((r) => r.status === 'failed');
    summary.ok = !failed;
    // Claude Code that needs an admin step is not a failure, but the run says so in its exit code (as on POSIX).
    summary.exitCode = failed ? 1 : summary.runtimes.some((r) => r.status === 'admin-step') ? WINDOWS_EXIT_ADMIN_STEP : 0;
    if (summary.mode === 'install') summary.notes.push(...WINDOWS_INSTALL_CLOSING_NOTES);
    return summary;
  };

  // 2. The folders (the state folder first: the lock lives in it).
  try {
    fs.secureFolder(layout.stateDir, STATE_DIR_SDDL);
  } catch (e) {
    summary.config = { path: layout.config, status: 'failed', detail: problemText(e) };
    return finish();
  }
  return fs.withLock(layout.lock, () => runLocked(host, d, o, fs, layout, summary, random, finish), LOCK_WAIT_MS).catch((e: unknown) => {
    summary.notes.push(problemText(e));
    summary.config = summary.config.status === 'not-written' ? { path: layout.config, status: 'failed', detail: problemText(e) } : summary.config;
    return finish();
  });
}

async function runLocked(host: WindowsManagedHost, d: WindowsInstallDeps, o: WindowsInstallOptions, fs: ElevatedFs, layout: WindowsManagedLayout, summary: WindowsInstallSummary, random: () => string, finish: () => WindowsInstallSummary): Promise<WindowsInstallSummary> {
  // The existing configuration (an administrator-only file in the folder that just passed), for its workspace and agents.
  let existing: Record<string, unknown> | null = null;
  const cur = fs.readFile(layout.config, MAX_CONFIG_BYTES);
  if (cur instanceof Uint8Array) { try { const v = JSON.parse(utf8(cur).replace(/^﻿/, '')) as unknown; existing = isObject(v) ? v : null; } catch { existing = null; } }
  else if (cur) summary.notes.push(`${layout.config} was not trusted (${cur.untrusted}); it is replaced.`);

  // The workspace: --url and --tenant, or (the sign-in task) the configuration's own.
  let origin: string | null;
  let tenant: string | null;
  if (o.enrollNew) {
    tenant = existing && typeof existing.tenant === 'string' ? existing.tenant : null;
    const via = existing ? (typeof existing.enrollOrigin === 'string' ? existing.enrollOrigin : typeof existing.url === 'string' ? existing.url : null) : null;
    origin = via ? deviceBaseUrl(via) : null;
    if (!tenant || !origin) {
      summary.config = { path: layout.config, status: 'failed', detail: `there is no managed install on this machine to enroll new accounts into (${layout.config} is missing or unreadable); the deployment runs governagents install --managed first` };
      return finish();
    }
  } else {
    origin = o.url ? deviceBaseUrl(o.url) : null;
    tenant = o.tenant;
    if (!origin) { summary.config = { path: layout.config, status: 'failed', detail: 'pass --url https://<your Govern Agents address> (https; plain http only to localhost)' }; return finish(); }
    if (!tenant || !SLUG_RE.test(tenant)) { summary.config = { path: layout.config, status: 'failed', detail: 'pass --tenant <workspace slug>' }; return finish(); }
  }
  summary.tenant = tenant;
  const same = sameWorkspace(existing, tenant, origin);
  if (existing && !same) summary.notes.push(`${layout.config} was for another workspace or host (${String(existing.tenant)} at ${String(existing.pinnedHost)}); it is replaced, and its accounts' agents are not kept.`);

  // The CA bundle (the admin's file) for the installer's own requests and the hook's caFile.
  let ca: string[] = [];
  if (o.caFile) {
    try {
      ca = d.readFile(o.caFile, 1024 * 1024).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
      if (!ca.length) { summary.config = { path: layout.config, status: 'failed', detail: `${o.caFile} holds no PEM certificate` }; return finish(); }
    } catch (e) { summary.config = { path: layout.config, status: 'failed', detail: `cannot read ${o.caFile}: ${problemText(e)}` }; return finish(); }
  }
  const transport: TransportOptions = { ca, proxy: o.proxy };

  // 4. The fleet token: the file, the flag, or the stored one. It goes only into the Authorization header.
  let token: string | null = null;
  if (o.fleetTokenFile) {
    try { token = d.readFile(o.fleetTokenFile, MAX_TOKEN_BYTES).trim() || null; } catch (e) { summary.config = { path: layout.config, status: 'failed', detail: `cannot read the fleet token file ${o.fleetTokenFile} (${problemText(e).replace(/swyf_[A-Za-z0-9_-]+/g, 'swyf_…')})` }; return finish(); }
  } else if (o.fleetToken) token = o.fleetToken;
  else {
    const stored = fs.readFile(layout.fleetToken, MAX_TOKEN_BYTES, { secret: true });
    token = stored instanceof Uint8Array ? utf8(stored).trim() || null : null;
    if (stored && !(stored instanceof Uint8Array)) summary.notes.push(`The stored fleet token was not used: ${stored.untrusted}.`);
  }
  if (!token) { summary.config = { path: layout.config, status: 'failed', detail: o.enrollNew ? 'no fleet token is stored on this machine, so new accounts cannot be enrolled; the next package version carries a new one' : 'pass --fleet-token-file <path> (an admin makes a fleet token in the console: Agents, Machines)' }; return finish(); }
  if (!isSwyToken(token, 'fleet')) { summary.config = { path: layout.config, status: 'failed', detail: 'the fleet token is not a Govern Agents fleet token (swyf_…); nothing was written' }; return finish(); }

  // 2 and 3. The binary folder and the binary (not on the sign-in task's run).
  if (!o.enrollNew) {
    try {
      fs.secureFolder(layout.binaryDir, BINARY_DIR_SDDL);
      summary.binary = installRelease(host, fs, layout, d.sourceBinary, random);
    } catch (e) {
      summary.binary = { path: layout.binary, status: 'failed', detail: problemText(e) };
    }
    if (summary.binary.status === 'failed') return finish();
  }

  try {
    const stored = fs.readFile(layout.fleetToken, MAX_TOKEN_BYTES, { secret: true });
    if (!(stored instanceof Uint8Array) || utf8(stored).trim() !== token) fs.writeFile(layout.fleetToken, Buffer.from(`${token}\n`), SECRET_FILE_SDDL);
    else if (!sameDacl(fs.sddl(layout.fleetToken) ?? '', SECRET_FILE_SDDL)) fs.setFileDacl(layout.fleetToken, SECRET_FILE_SDDL);
  } catch (e) { summary.config = { path: layout.config, status: 'failed', detail: `the fleet token could not be stored (${problemText(e)})` }; return finish(); }
  let machineHash: string;
  try {
    const m = fs.readFile(layout.machineId, 256, { secret: true });
    let id: string;
    if (m instanceof Uint8Array && MACHINE_ID_RE.test(utf8(m))) id = utf8(m).trim();
    else {
      if (m && !(m instanceof Uint8Array)) summary.notes.push(`${layout.machineId} was not trusted (${m.untrusted}); a new machine id was made, so the control plane sees a new machine.`);
      id = hex(32);
      fs.writeFile(layout.machineId, Buffer.from(`${id}\n`), SECRET_FILE_SDDL);
    }
    machineHash = machineKeyHash(id);
  } catch (e) { summary.config = { path: layout.config, status: 'failed', detail: `the machine id could not be kept (${problemText(e)})` }; return finish(); }

  // 5. The accounts.
  let profiles: Array<{ sid: string; profilePath: string | null }>;
  try { profiles = host.profiles(); } catch (e) { summary.config = { path: layout.config, status: 'failed', detail: `the user profiles could not be read (${problemText(e)})` }; return finish(); }
  const accounts: Array<{ sid: string; home: string | null }> = [];
  for (const p of profiles) {
    if (!enrollableSid(p.sid)) { summary.skippedProfiles += 1; continue; }
    if (!accounts.some((a) => a.sid.toUpperCase() === p.sid.toUpperCase())) accounts.push({ sid: p.sid.toUpperCase(), home: p.profilePath });
  }
  // VS Code (the table on Windows, machine-wide): a VS Code agent per account, and the plugin, where it is installed.
  const roots = { programFiles: layout.programFiles, programData: layout.programData };
  const vscode: VscodePresence = (() => { try { return detectVscodeWindows(fs, roots, accounts); } catch (e) { return { installed: false, version: null, found: [], notes: [`VS Code could not be looked for (${problemText(e)})`] }; } })();
  if (!o.enrollNew || vscode.installed) summary.vscode = { found: vscode.installed, version: vscode.version, detail: vscode.installed ? `found (${vscode.found.join(', ')}), version ${vscode.version ?? 'unknown'}` : 'not installed (no system or per-user VS Code install and no VS Code settings folder in any profile): no VS Code agent is enrolled and no plugin is written', notes: [...vscode.notes], coverage: null, refused: [] };
  const wanted: string[] = [...(o.runtimes ?? [...WINDOWS_MANAGED_RUNTIMES, 'copilot-vscode'])];
  const runtimes = wanted.filter((r) => r !== 'copilot-vscode' || vscode.installed);
  if (wanted.includes('copilot-vscode') && !vscode.installed && o.runtimes) summary.notes.push('--runtime names copilot-vscode, and VS Code is not installed on this machine: no VS Code agent is enrolled.');
  if (runtimes.length === 0) { summary.config = { path: layout.config, status: 'failed', detail: '--runtime names only copilot-vscode, and VS Code is not installed on this machine (no system or per-user install, no settings folder in any profile): there is nothing to enroll' }; return finish(); }
  let vscodeAnswer: unknown;
  /** Each account's down-level name, as the loop reads it (the writers' accounts). */
  const osUsers = new Map<string, string>();
  try { fs.secureFolder(layout.keysDir, KEYS_DIR_SDDL); } catch (e) { summary.config = { path: layout.config, status: 'failed', detail: problemText(e) }; return finish(); }

  let machineId: string | null = same && typeof existing?.machineId === 'string' ? existing.machineId : null;
  let apiBase: string | null = same && typeof existing?.url === 'string' ? deviceBaseUrl(existing.url) : null;
  const entries: ManagedAccountAgents[] = [];
  let firstSigner: { agentId: string; keyId: string | null; pem: string } | null = null;
  const status: EnrollStatusFile['accounts'] = {};
  const at = d.now().toISOString();
  const keptAgents = same && existing && isObject(existing.agents) ? Object.keys(existing.agents).map((k) => k.toUpperCase()) : [];

  for (const account of accounts) {
    const had = same ? existingAccountAgents(existing, account.sid) : {};
    if (o.enrollNew && keptAgents.includes(account.sid)) {
      // The sign-in task enrolls only accounts with no agent yet.
      entries.push({ osUser: account.sid, runtimes: Object.entries(had).map(([runtime, agent]) => ({ runtime, agent })) });
      continue;
    }
    const named = (() => { try { return host.lookupSid(account.sid); } catch { return null; } })();
    const osUser = named ? osUserName(named) : null;
    if (osUser) osUsers.set(account.sid, osUser);
    const label = osUser ?? 'an account whose name cannot be read';
    if (!osUser) {
      summary.accounts.push({ osUser: label, status: 'failed', agents: [], detail: 'the account name of this profile cannot be read (LookupAccountSidW), so it is not enrolled' });
      status[account.sid] = { status: 'failed', at, detail: 'the account name could not be read' };
      if (Object.keys(had).length) entries.push({ osUser: account.sid, runtimes: Object.entries(had).map(([runtime, agent]) => ({ runtime, agent })) });
      continue;
    }
    const plans: KeyPlan[] = [];
    try {
      fs.secureFolder(accountKeyDir(layout, account.sid), accountKeyDirSddl(account.sid));
      for (const runtime of runtimes) plans.push(planKey(fs, layout, account.sid, runtime, had[runtime] ?? null));
    } catch (e) {
      for (const k of plans) if (k.pending) fs.deleteFile(k.pending);
      summary.accounts.push({ osUser, status: 'failed', agents: [], detail: `the keys could not be written: ${problemText(e)}` });
      status[account.sid] = { status: 'failed', at, detail: 'the keys could not be written' };
      continue;
    }
    if (machineId && plans.every((k) => k.existing)) {
      const now = plans.map((k) => ({ runtime: k.runtime, agent: k.existing! }));
      entries.push({ osUser: account.sid, runtimes: merged(had, now) });
      const signer = plans.find((k) => k.pem);
      if (signer) firstSigner ??= { agentId: signer.existing!.agentId, keyId: signer.existing!.keyId ?? null, pem: signer.pem! };
      summary.accounts.push({ osUser, status: 'already-enrolled', agents: now.map((r) => ({ runtime: r.runtime, agentId: r.agent.agentId, slug: null, created: false })) });
      continue;
    }
    // The account's other enrolled runtimes go in the same call with their own keys: one person, one seat.
    for (const [runtime, prev] of Object.entries(had)) {
      if (plans.some((k) => k.runtime === runtime)) continue;
      try { const k = planKey(fs, layout, account.sid, runtime, prev); if (k.existing) plans.push(k); else if (k.pending) fs.deleteFile(k.pending); } catch { /* kept as it is */ }
    }
    const gitEmail = o.gitEmail && account.home ? readGitEmailWindows(host, account.home, account.sid) : null;
    const enroll = () => fleetEnroll(d.fetch, { origin, tenant, token, machine: { machineKeyHash: machineHash, hostname: d.hostname || null, os: 'win32', arch: d.arch }, osUser, gitEmail, runtimes: plans.map((k) => ({ runtime: k.runtime, publicKey: k.publicKey })) }, transport);
    let r = await enroll();
    // As on POSIX: a plan without VS Code answers 402 naming copilot-vscode (or the agents limit): VS Code
    // is skipped for this account, and said so; its other runtimes are enrolled without it (one more token use).
    const vscodeAt = plans.findIndex((k) => k.runtime === 'copilot-vscode' && k.pending);
    if (!r.ok && r.status === 402 && vscodeAt >= 0 && (r.runtime === 'copilot-vscode' || r.limit === 'agents')) {
      fs.deleteFile(plans[vscodeAt]!.pending!);
      plans.splice(vscodeAt, 1);
      summary.vscode?.refused.push({ osUser, detail: `the plan refused VS Code (${r.reason}): ${r.detail} No VS Code agent was enrolled for this account; a later run tries again`, ...(r.upgradeUrl ? { upgradeUrl: r.upgradeUrl } : {}) });
      if (plans.length > 0) r = await enroll();
    }
    if (!r.ok) {
      for (const k of plans) if (k.pending) fs.deleteFile(k.pending);
      const why = r.status === 402 ? `the plan refused it (${r.reason}): ${r.detail}` : r.reason === 'key-rotation-required' ? `${r.detail} An agent of this account already has another key (its key file is gone): retire it in the console (Agents, Agents), then deploy again.` : `${r.detail} (${r.reason})`;
      summary.accounts.push({ osUser, status: 'failed', agents: [], detail: why, ...(r.upgradeUrl ? { upgradeUrl: r.upgradeUrl } : {}) });
      status[account.sid] = { status: 'failed', at, detail: r.status === 401 || r.status === 403 ? `the fleet token was refused (${r.reason}): it may have expired, been revoked or used up; a new package version carries a new one` : why };
      if (same && Object.keys(had).length) entries.push({ osUser: account.sid, runtimes: Object.entries(had).map(([runtime, agent]) => ({ runtime, agent })) });
      continue;
    }
    if (machineId && machineId !== r.machineId) summary.notes.push(`The control plane answered machine ${r.machineId}, where ${layout.config} named ${machineId}; the new id is written.`);
    machineId = r.machineId;
    if (r.vscode !== undefined) vscodeAnswer = r.vscode;
    if (r.apiBase) apiBase = deviceBaseUrl(r.apiBase) ?? apiBase;
    const now: Array<{ runtime: string; agent: ManagedRuntimeAgent }> = [];
    try {
      for (const k of plans) {
        const a = r.agents.find((y) => y.runtime === k.runtime)!;
        if (k.pending) {
          // Only now does the account get read on its key: the control plane holds the public half.
          fs.setFileDacl(k.pending, accountKeySddl(account.sid));
          fs.moveReplace(k.pending, k.final);
        }
        now.push({ runtime: k.runtime, agent: { agentId: a.id, keyPath: k.final, ...(a.keyId ? { keyId: a.keyId } : k.existing?.keyId ? { keyId: k.existing.keyId } : {}) } });
        if (k.pem) firstSigner ??= { agentId: a.id, keyId: a.keyId ?? k.existing?.keyId ?? null, pem: k.pem };
      }
    } catch (e) {
      for (const k of plans) if (k.pending) { try { fs.deleteFile(k.pending); } catch { /* gone */ } }
      summary.accounts.push({ osUser, status: 'failed', agents: [], detail: `enrolled, but the keys could not be put in place: ${problemText(e)}; deploy again` });
      status[account.sid] = { status: 'failed', at, detail: 'the keys could not be put in place' };
      continue;
    }
    entries.push({ osUser: account.sid, runtimes: merged(had, now) });
    summary.accounts.push({ osUser, status: 'enrolled', agents: r.agents.map((a) => ({ runtime: a.runtime, agentId: a.id, slug: a.slug, created: a.created })) });
    status[account.sid] = { status: 'enrolled', at };
  }
  // Accounts in the configuration whose profile is not listed now keep their entries (the same workspace).
  if (same && existing && isObject(existing.agents)) {
    for (const sid of Object.keys(existing.agents)) {
      if (entries.some((e) => e.osUser.toUpperCase() === sid.toUpperCase())) continue;
      const had = existingAccountAgents(existing, sid);
      if (Object.keys(had).length) entries.push({ osUser: sid, runtimes: Object.entries(had).map(([runtime, agent]) => ({ runtime, agent })) });
    }
  }
  summary.machineId = machineId;
  const url = apiBase ?? origin;
  summary.url = url;
  writeStatus(fs, layout, status, at, summary);
  if (o.enrollNew && !summary.accounts.some((a) => a.status === 'enrolled')) {
    // Nothing new: the configuration stays as it is.
    summary.config = { path: layout.config, status: 'unchanged' };
    return finish();
  }
  if (!machineId || entries.length === 0) {
    summary.config = { path: layout.config, status: 'not-written', detail: 'no account is enrolled, so no configuration was written (the hook then denies every call on this machine)' };
    return finish();
  }
  if (new URL(url).host.toLowerCase() !== new URL(origin).host.toLowerCase()) summary.notes.push(`The workspace's API address is ${url} (its region), so the hook is pinned to ${new URL(url).host}.`);

  // 7. The hook configuration.
  let bundleKeys: string[] = same && Array.isArray(existing?.bundlePublicKeys) ? (existing!.bundlePublicKeys as unknown[]).filter((k): k is string => typeof k === 'string' && k !== '') : [];
  if (firstSigner && (!o.enrollNew || bundleKeys.length === 0)) {
    const b = await bundleSigningKey(d.fetch, new URL(url).origin, tenant, { agentId: firstSigner.agentId, keyId: firstSigner.keyId, privateKeyPem: firstSigner.pem }, transport);
    if (b.keys) bundleKeys = b.keys;
    if (b.note) summary.notes.push(b.note);
  }
  const keep = (k: 'caFile' | 'proxy') => (same && typeof existing?.[k] === 'string' ? (existing[k] as string) : null);
  const keptOffline = same && existing && isObject(existing.offline) ? (existing.offline as { mode?: string; stale?: string }) : null;
  const doc = renderManagedConfig({
    url, tenant, machineId, bundlePublicKeys: bundleKeys, accounts: entries,
    caFile: o.caFile ?? keep('caFile'), proxy: o.proxy ? new URL(o.proxy).origin : keep('proxy'), enrollOrigin: origin,
    offline: o.offlineMode || o.offlineStale ? { ...(keptOffline ?? {}), ...(o.offlineMode ? { mode: o.offlineMode } : {}), ...(o.offlineStale ? { stale: o.offlineStale } : {}) } : keptOffline,
  });
  try {
    // As on POSIX (`managedConfigText`): a plain-http url is written only for a loopback host (a stub control plane).
    const u = new URL(url);
    const text = windowsManagedConfigText(doc, layout, accounts, d.allowHttp ?? (u.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)));
    const now = fs.readFile(layout.config, MAX_CONFIG_BYTES);
    if (now instanceof Uint8Array && utf8(now) === text && sameDacl(fs.sddl(layout.config) ?? '', PUBLIC_FILE_SDDL)) summary.config = { path: layout.config, status: 'unchanged' };
    else { fs.writeFile(layout.config, Buffer.from(text, 'utf8'), PUBLIC_FILE_SDDL); summary.config = { path: layout.config, status: 'written' }; }
  } catch (e) {
    summary.config = { path: layout.config, status: 'failed', detail: problemText(e) };
    return finish();
  }
  if (o.enrollNew) return finish();

  // 8. The daemon as a per-user service.
  const reg = registerDaemonService(layout.binary, { scm: host.scm, programFiles: layout.programFiles, isAdminOnly: (p) => host.platform.isAdminOnly(p) });
  summary.service = reg.ok ? { status: reg.created ? 'registered' : 'updated', commandLine: reg.commandLine } : { status: 'failed', detail: reg.reason };

  // 9. The sign-in task.
  try {
    fs.writeFile(layout.taskXml, enrollTaskBytes(enrollTaskXml(layout.binary)), SECRET_FILE_SDDL);
    const r = host.tasks.register(ENROLL_TASK_NAME, layout.taskXml);
    summary.signInTask = r.ok ? { name: ENROLL_TASK_NAME, status: 'registered' } : { name: ENROLL_TASK_NAME, status: 'failed', detail: r.detail };
  } catch (e) {
    summary.signInTask = { name: ENROLL_TASK_NAME, status: 'failed', detail: problemText(e) };
  } finally {
    try { fs.deleteFile(layout.taskXml); } catch { /* left for the next run */ }
  }
  if (summary.service.status !== 'failed') summary.notes.push('governagentsd runs as a per-user Windows service: Windows starts an instance for each user at sign-in. A user who was signed in during this install has none until they sign out and in once; until then the credential helpers are refused, and governagents doctor says so.');

  // 10. The binary's hash for doctor (what the deployment pinned and this run installed), then the runtimes.
  try {
    const bin = host.win32.readFile(layout.binary, MAX_BINARY_BYTES, false);
    if (bin) fs.writeFile(layout.binaryRecord, Buffer.from(`${JSON.stringify({ version: 1, sha256: sha(bin), size: bin.length, buildVersion: d.buildVersion ?? null, at }, null, 2)}\n`, 'utf8'), PUBLIC_FILE_SDDL);
  } catch (e) { summary.notes.push(`${layout.binaryRecord} could not be written (${problemText(e)}); doctor then cannot compare the binary's hash.`); }
  const ws = { tenant: tenant!, pinnedHost: new URL(url).host.toLowerCase() };
  const now = parseVscodeBlock(vscodeAnswer, at);
  if (now) { try { storeVscodeCoverageWindows(fs, layout, ws, now); } catch (e) { summary.notes.push(`The VS Code coverage options could not be kept for the next run: ${problemText(e)}`); } }
  const coverage = now ?? readVscodeCoverageWindows(fs, layout, ws);
  if (summary.vscode) summary.vscode.coverage = coverage;
  const env = windowsManagedWriterEnv({
    win32: host.win32, api: host.api, fs, registry: host.registry, layout, now: d.now, random, ...(d.record ? { record: d.record } : {}),
    accounts: accounts.filter((a) => osUsers.has(a.sid)).map((a) => ({ osUser: osUsers.get(a.sid)!, home: a.home })),
    // No Copilot managed-settings file on Windows, so the Copilot coverage opt-in is not applied here.
    options: { ...(vscode.installed ? { vscode: { presence: vscode, pluginVersion: d.buildVersion ?? '0.0.0', coverage } } : {}), copilotCoverage: false },
  });
  const withAgent = new Set(entries.flatMap((e) => e.runtimes.map((x) => x.runtime)));
  summary.runtimes = await runWindowsRuntimeWriters(env, WINDOWS_MANAGED_WRITER_RUNTIMES.filter((r) => runtimes.includes(r)), withAgent, (runtime) => entries.filter((e) => !e.runtimes.some((x) => x.runtime === runtime)).map((e) => e.osUser));
  summary.runtimeFolders = { resecured: env.io.found.resecured, created: env.io.found.created, quarantined: env.io.found.quarantined };
  if (coverage?.copilotCoverage) summary.notes.push('The workspace opted into Copilot coverage: on Windows it is not applied, because the Copilot managed-settings file is not written there; Copilot CLI has its policy.d hooks and no T2 floor, and VS Code has no Agent Host route.');
  summary.tiers = windowsInstallTiers(summary.runtimes, vscode);
  return finish();
}

/** The tier lines for the runtimes this run wrote, as the guarantee matrix measured them on Windows. */
export function windowsInstallTiers(runtimes: readonly WindowsRuntimeSummary[], vscode: VscodePresence | null): TierSummary {
  const done = runtimes.filter((r) => r.status === 'written' || r.status === 'unchanged' || r.status === 'admin-step' || r.status === 'user-install');
  const lines: TierSummaryRuntime[] = done.map((r) => (r.runtime === 'copilot-vscode'
    ? { runtime: r.runtime, version: vscode?.version ?? null, vscodeRoutes: ['plugin'] as const }
    : { runtime: r.runtime, version: null, covered: r.status !== 'admin-step', ...(r.status === 'user-install' ? { windowsUserInstall: true } : {}) }));
  return tierSummary({ platform: 'win32', runtimes: lines });
}

function merged(had: Record<string, ManagedRuntimeAgent>, now: ReadonlyArray<{ runtime: string; agent: ManagedRuntimeAgent }>) {
  const out = new Map<string, ManagedRuntimeAgent>(Object.entries(had));
  for (const r of now) out.set(r.runtime, r.agent);
  return [...out.entries()].map(([runtime, agent]) => ({ runtime, agent }));
}

/** An account's key for a runtime: the existing one (re-secured when its DACL drifted), else a new one written for administrators only. */
function planKey(fs: ElevatedFs, layout: WindowsManagedLayout, sid: string, runtime: string, prev: ManagedRuntimeAgent | null): KeyPlan {
  const final = accountKeyPath(layout, sid, runtime);
  if (prev && sameWindowsPath(prev.keyPath, final)) {
    const cur = fs.readFile(final, 16 * 1024);
    if (cur instanceof Uint8Array) {
      const pem = utf8(cur);
      let pub: string | null = null;
      try { pub = publicKeyFromPem(pem); } catch { pub = null; }
      if (pub) {
        // A drifted DACL is set back (and reported: if another account could read the key, retire its agent and redeploy).
        if (!sameDacl(fs.sddl(final) ?? '', accountKeySddl(sid))) { fs.setFileDacl(final, accountKeySddl(sid)); fs.report.resecured.push(final); }
        return { runtime, publicKey: pub, pem, existing: prev, pending: null, final };
      }
    }
  }
  const kp = generateAgentKeypair();
  const pending = pendingKeyPath(layout, sid, runtime);
  fs.writeFile(pending, Buffer.from(kp.privateKeyPem, 'utf8'), SECRET_FILE_SDDL);
  return { runtime, publicKey: kp.publicKey, pem: kp.privateKeyPem, existing: null, pending, final };
}

/** The account's git email from `<profile>\.gitconfig`: a regular file the account owns, never through a link. */
function readGitEmailWindows(host: WindowsManagedHost, home: string, sid: string): string | null {
  const file = W.join(home, '.gitconfig');
  try {
    const h = host.win32.open(file, 'query');
    if (h === null) return null;
    let ok = false;
    try {
      const i = host.win32.info(h);
      const owner = /^O:([^:]*?)(?=[GDS]:|$)/.exec(i.sddl)?.[1] ?? '';
      ok = (i.attributes & 0x400) === 0 && (i.attributes & 0x10) === 0 && i.links === 1 && i.size <= 64 * 1024 && owner.toUpperCase() === sid.toUpperCase();
    } finally { host.win32.close(h); }
    if (!ok) return null;
    const bytes = host.win32.readFile(file, 64 * 1024, false);
    return bytes ? gitEmailOf(utf8(bytes)) : null;
  } catch {
    return null;
  }
}

/** The file as text, after the hook's parser accepted it for every account it names (each keyed by its SID). */
export function windowsManagedConfigText(doc: Record<string, unknown>, layout: WindowsManagedLayout, accounts: ReadonlyArray<{ sid: string; home: string | null }>, allowHttp: boolean): string {
  const text = `${JSON.stringify(doc, null, 2)}\n`;
  const named = isObject(doc.agents) ? Object.keys(doc.agents) : [];
  if (named.length === 0) throw new Error('refusing to write a managed configuration with no agent');
  for (const sid of named) {
    const home = accounts.find((a) => a.sid === sid)?.home ?? layout.stateDir;
    const parsed = parseHookConfig(text, { source: 'managed', account: { name: sid, uid: -1, home: home && /^[A-Za-z]:\\/.test(home) ? home : layout.stateDir, sid }, path: layout.config, allowHttp });
    if (!parsed.ok) throw new Error(`refusing to write a managed configuration the hook would refuse: ${parsed.reason}`);
  }
  return text;
}

function writeStatus(fs: ElevatedFs, layout: WindowsManagedLayout, status: EnrollStatusFile['accounts'], at: string, summary: WindowsInstallSummary): void {
  if (Object.keys(status).length === 0) return;
  const prev = fs.readFile(layout.enrollStatus, MAX_CONFIG_BYTES);
  const old = prev instanceof Uint8Array ? parseEnrollStatus(utf8(prev)) : null;
  const doc: EnrollStatusFile = { version: 1, updatedAt: at, accounts: { ...(old?.accounts ?? {}), ...status } };
  try { fs.writeFile(layout.enrollStatus, Buffer.from(`${JSON.stringify(doc, null, 2)}\n`, 'utf8'), PUBLIC_FILE_SDDL); } catch (e) { summary.notes.push(`${layout.enrollStatus} could not be written (${problemText(e)}).`); }
}

/* ---------------------------------------------------------------- output */

export function windowsSummaryLines(s: WindowsInstallSummary): string[] {
  const lines: string[] = [];
  const what = s.mode === 'enroll-new' ? 'Govern Agents managed install, accounts that signed in since' : 'Govern Agents managed install';
  lines.push(s.ok ? `${what} for ${s.tenant ?? '?'}${s.url ? ` at ${new URL(s.url).host}` : ''}:` : `${what} for ${s.tenant ?? '?'} did not finish:`);
  for (const l of s.found.removedLinks) lines.push(`- found a link at ${l} (a junction, symbolic link or mount point): removed it, not what it pointed to`);
  for (const a of s.found.renamedAside) lines.push(`- found ${a.from} failing the administrator-only check (a folder a user could change): renamed it to ${a.to}, its contents kept as they were, and made a fresh one`);
  for (const r of s.found.resecured) lines.push(`- ${r}: its permissions were set to the managed install's`);
  if (s.binary.status !== 'not-touched') lines.push(`- binary ${s.binary.path}: ${s.binary.status}${s.binary.detail ? ` (${s.binary.detail})` : ''}`);
  lines.push(`- configuration ${s.config.path}: ${s.config.status}${s.machineId ? `, machine ${s.machineId}` : ''}${s.config.detail ? ` (${s.config.detail})` : ''}`);
  for (const a of s.accounts) lines.push(`- account ${a.osUser}: ${a.status === 'failed' ? `failed: ${a.detail}` : `${a.status} (${a.agents.map((x) => `${x.runtime} ${x.slug ?? x.agentId}`).join(', ')})`}${a.upgradeUrl ? ` (${a.upgradeUrl})` : ''}`);
  if (s.skippedProfiles) lines.push(`- ${s.skippedProfiles} service or system profile${s.skippedProfiles === 1 ? '' : 's'} skipped (only local, Active Directory and Entra ID user accounts are enrolled)`);
  if (s.service.status !== 'not-touched') lines.push(`- governagentsd per-user service: ${s.service.status}${s.service.commandLine ? ` (${s.service.commandLine})` : ''}${s.service.detail ? `: ${s.service.detail}` : ''}`);
  if (s.signInTask.status !== 'not-touched') lines.push(`- sign-in task ${s.signInTask.name}: ${s.signInTask.status}${s.signInTask.detail ? `: ${s.signInTask.detail}` : ''}`);
  for (const p of s.found.scheduled) lines.push(`- ${p} is in use: it is deleted at the next restart`);
  // The runtimes' managed settings, what their folders held, and the tiers.
  if (s.vscode) {
    lines.push(`- VS Code on this machine: ${s.vscode.detail}`);
    for (const n of s.vscode.notes) lines.push(`    note: ${n}`);
    for (const x of s.vscode.refused) lines.push(`    skipped for ${x.osUser}: ${x.detail}${x.upgradeUrl ? ` (${x.upgradeUrl})` : ''}`);
  }
  for (const f of s.runtimeFolders?.created ?? []) lines.push(`- ${f}: created, writable by administrators only`);
  for (const f of s.runtimeFolders?.resecured ?? []) lines.push(`- found ${f} failing the administrator-only check (a folder a user could change): Administrators made its owner and its permissions reset`);
  for (const q of s.runtimeFolders?.quarantined ?? []) lines.push(`- moved ${q.from} (${q.why}) to the quarantine folder: ${q.to} (only SYSTEM and Administrators can read it; restore it from there if it was your administrator's)`);
  for (const r of s.runtimes) {
    lines.push(`- ${r.label}: ${r.status === 'user-install' ? r.detail : `${r.status}${r.files.length ? ` (${r.files.join(', ')})` : ''}${r.detail ? `: ${r.detail}` : ''}`}`);
    if (r.coverage?.state === 'admin-step') { lines.push(`    admin step: ${r.coverage.detail}`); for (const step of r.coverage.steps) lines.push(`    - ${step}`); }
    for (const p of r.problems) lines.push(`    problem: ${p}`);
    for (const n of r.notes) lines.push(`    note: ${n}`);
  }
  if (s.tiers) lines.push(...tierSummaryLines(s.tiers));
  for (const n of s.notes) lines.push(n);
  return lines;
}
