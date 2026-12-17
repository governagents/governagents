/**
 * What `governagents doctor` checks on a Windows managed install, run as the developer (`./checks/windows-managed.ts`):
 *
 *   - the binary folder, `<ProgramData>\GovernAgents`, the machine config, this account's key folder and every managed
 *     runtime folder pass the administrator-only check (`adminOnlyProblem`), and this account has an entry in the
 *     `agents` map. On a managed install an untrusted machine config is `fail` (the hook then ignores it), not `warn`;
 *   - this account's keys grant access to SYSTEM, `BUILTIN\Administrators` and this account (read) only, and to no other
 *     user or group (`isAdminOnly` looks at write rights only, so this read check is its own);
 *   - the quarantine folder: each file the installer moved there, with where it came from (`quarantine.json`; the folder
 *     itself is readable by administrators only);
 *   - the binary's Authenticode signature is `Valid` with the pinned publisher (`WINDOWS_PUBLISHER_SUBJECT`, null until
 *     Then it is not checked, and doctor says so), and its SHA-256 is the one the installer recorded
 *     for the binary the deployment pinned (`binary.json`);
 *   - each runtime's managed entries are present as the installer writes them, with the fail-closed flags 5.7.2 sets
 *     (Claude Code `onFailure: "block"` and `allowManagedHooksOnly`, Cursor `failClosed: true`, Codex
 *     `allow_managed_hooks_only` and `[features] hooks`, Copilot CLI's `powershell` entries in `policy.d`), and no file
 *     we do not know sits in `policy.d` or Cursor's folder (a stray `policy.d` file is a hook that runs);
 *   - the VS Code policy values under `HKLM\Software\Policies\Microsoft\VSCode`; a value for the same policy under HKCU
 *     is reported, because which hive VS Code prefers is the Windows capture's to record, not assumed;
 *   - Copilot CLI: "policy.d hooks, no T2 floor"; Codex without a machine-wide location: "user install
 *     (T5); hooks are written by governagents init".
 *
 * The `governagentsd` template and this user's instance are the `daemon` check's, the sign-in task's enrollment
 * result `hook-config`'s. Read only. Pure over `WindowsManagedDoctorHost`; the Windows host builds the real one
 * (`../windows-host.ts`), tests a fake. Open source (`packages/cli`).
 */
import { createHash } from 'node:crypto';
import * as nodePath from 'node:path';
import { connector, vscodeWindowsMarketplace, type CapabilitiesFile } from '@governagents/connectors';
import type { AuthenticodeCheck } from '../release/update-windows';
import { authenticodeProblem } from '../release/update-windows';
import { MANAGED_EXE, MANAGED_FOLDER } from '../managed/windows-layout';
import type { RegistryApi, RegValue } from '../platform/registry-windows';
import { regValueEqual, regValueText } from '../platform/registry-windows';
import { adminOnlyProblem, grants, parseSddl, principalName, RIGHT, SID, WRITE_RIGHTS } from '../platform/windows-acl';
import { FILE_ATTRIBUTE, type Win32FileInfo } from '../platform/windows';
import { windowsManagedPath, type WindowsKnownRoots } from '../platform/windows-managed-table';
import { parseToml } from '../writers/toml-edit';
import { hookChecks, managedSpecFor } from '../writers/managed/common';
import type { JsonObject } from '../writers/common';
import { parseQuarantineRecord } from '../writers/managed/windows-io';
import { vscodePolicyValues } from '../vscode/plugin';
import { windowsRegistry } from '../vscode/policy-payloads';
import type { VscodeCoverageOptions } from '../writers/managed/common';
import { parseVscodeBlock } from '../managed/vscode';
import type { DoctorFinding } from './types';

const W = nodePath.win32;
const MAX = 16 * 1024 * 1024;
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const ADMINS: ReadonlySet<string> = new Set([SID.SYSTEM, SID.ADMINISTRATORS, SID.TRUSTED_INSTALLER]);
const ADMIN_FIX = 'ask your device management admin to run the managed installer again (governagents install --managed, elevated)';

/** What the Windows managed checks read, as the developer (no link followed, nothing written). */
export interface WindowsManagedDoctorHost {
  roots: WindowsKnownRoots;
  /** This account's SID (the process token's). */
  sid: string;
  /** A path's attributes, link count and owner and DACL, opened without following a link; null when it is missing or cannot be opened. */
  inspect(path: string): Win32FileInfo | null;
  /** The names in a folder this account can list; null when it cannot. */
  list(dir: string): string[] | null;
  /** A file's bytes this account can read; null when it cannot. */
  read(path: string, max: number): Uint8Array | null;
  /** Windows PowerShell's `Get-AuthenticodeSignature`, by its absolute path (the check). */
  authenticode: AuthenticodeCheck;
  /** The Authenticode publisher this build pins (`WINDOWS_PUBLISHER_SUBJECT`); null for now. */
  publisher: string | null;
}

export interface WindowsManagedLayoutView {
  binaryDir: string;
  binary: string;
  stateDir: string;
  config: string;
  keysDir: string;
  quarantineRecord: string;
  binaryRecord: string;
  vscodeCoverage: string;
}

export function windowsManagedView(roots: WindowsKnownRoots): WindowsManagedLayoutView {
  const binaryDir = W.join(roots.programFiles, MANAGED_FOLDER);
  const stateDir = W.join(roots.programData, MANAGED_FOLDER);
  return {
    binaryDir, binary: W.join(binaryDir, MANAGED_EXE), stateDir, config: W.join(stateDir, 'config.json'), keysDir: W.join(stateDir, 'keys'),
    quarantineRecord: W.join(stateDir, 'quarantine.json'), binaryRecord: W.join(stateDir, 'binary.json'), vscodeCoverage: W.join(stateDir, 'vscode-coverage.json'),
  };
}

const isLink = (i: Win32FileInfo) => (i.attributes & FILE_ATTRIBUTE.REPARSE_POINT) !== 0;
const isDir = (i: Win32FileInfo) => (i.attributes & FILE_ATTRIBUTE.DIRECTORY) !== 0;
const text = (b: Uint8Array | null) => (b === null ? null : Buffer.from(b).toString('utf8'));

/** Why a path is not one only administrators can change, or null (`requireProtected` for Govern Agents' own folders, as set them). */
export function pathTrustProblem(host: Pick<WindowsManagedDoctorHost, 'inspect'>, p: string, want: 'file' | 'dir', opts: { requireProtected?: boolean } = {}): string | null {
  const i = host.inspect(p);
  if (!i) return `${p} does not exist (or this account cannot open it)`;
  if (isLink(i)) return `${p} is a link (a junction, symbolic link or mount point)`;
  if (isDir(i) !== (want === 'dir')) return `${p} is not a ${want === 'dir' ? 'folder' : 'regular file'}`;
  if (want === 'file' && i.links > 1) return `${p} has more than one link`;
  return adminOnlyProblem(parseSddl(i.sddl), p, opts);
}

/** The folders between the known folder and `file`, and the file: why one is not administrator-only, or null. */
export function chainTrustProblem(host: Pick<WindowsManagedDoctorHost, 'inspect'>, file: string, root: string): string | null {
  const dirs: string[] = [];
  for (let d = W.dirname(file); d.toLowerCase() !== root.toLowerCase() && W.dirname(d) !== d; d = W.dirname(d)) dirs.unshift(d);
  for (const d of dirs) { const p = pathTrustProblem(host, d, 'dir'); if (p) return p; }
  return pathTrustProblem(host, file, 'file');
}

/**
 * Why an account's key is readable by someone else, or null: only SYSTEM, Administrators (and TrustedInstaller) may
 * hold any right, and the account's own SID only read rights (no write-type right).
 */
export function accountKeyReadProblem(sddl: string, sid: string, where: string): string | null {
  const sd = parseSddl(sddl);
  if (!sd?.dacl) return `${where} has no DACL, so everyone can read it`;
  for (const ace of sd.dacl.aces) {
    if (!grants(ace) || ace.mask === 0 || ADMINS.has(ace.sid)) continue;
    if (ace.sid.toUpperCase() === sid.toUpperCase()) {
      if ((ace.mask & WRITE_RIGHTS) !== 0) return `${where} is writable by this account (the managed install gives it read only)`;
      continue;
    }
    return `${where} can be read by ${principalName(ace.sid)}${(ace.mask & (RIGHT.FILE_READ_DATA | RIGHT.GENERIC_READ | RIGHT.GENERIC_ALL)) === 0 ? ' (or changed)' : ''}`;
  }
  return null;
}

/** Whether this machine has a Windows managed install (the machine-wide binary or the machine config). */
export function isWindowsManagedInstall(host: Pick<WindowsManagedDoctorHost, 'inspect' | 'roots'>): boolean {
  const v = windowsManagedView(host.roots);
  return host.inspect(v.binary) !== null || host.inspect(v.config) !== null;
}

interface RuntimeFile { runtime: 'claude-code' | 'cursor' | 'codex' | 'copilot-cli'; label: string; id: string; root: 'programFiles' | 'programData'; strays: boolean; format: 'json' | 'toml' }
const RUNTIME_FILES: readonly RuntimeFile[] = [
  { runtime: 'claude-code', label: 'Claude Code', id: 'claude-code.managed-dropin.managed', root: 'programFiles', strays: false, format: 'json' },
  { runtime: 'cursor', label: 'Grok Build (Cursor)', id: 'cursor.hooks.managed', root: 'programData', strays: true, format: 'json' },
  { runtime: 'codex', label: 'ChatGPT (Codex)', id: 'codex.requirements.managed', root: 'programData', strays: false, format: 'toml' },
  { runtime: 'copilot-cli', label: 'Copilot CLI', id: 'copilot-cli.policy.managed', root: 'programData', strays: true, format: 'json' },
];

export interface WindowsManagedDoctorOptions {
  record: CapabilitiesFile;
  registry: RegistryApi | null;
  /** This build's version (the plugin and the policy values). */
  version: string;
  /** The installed VS Code's version, when doctor read it. */
  vscodeVersion: string | null;
}

/** The workspace's VS Code coverage options the installer kept on this machine, or null. */
export function keptVscodeCoverageWindows(host: Pick<WindowsManagedDoctorHost, 'read' | 'roots'>): VscodeCoverageOptions | null {
  const t = text(host.read(windowsManagedView(host.roots).vscodeCoverage, 64 * 1024));
  if (!t) return null;
  try { const doc = JSON.parse(t.replace(/^﻿/, '')) as Record<string, unknown>; return doc.version === 1 ? parseVscodeBlock(doc, typeof doc.receivedAt === 'string' ? doc.receivedAt : '') : null; } catch { return null; }
}

/** The findings for this machine; empty when it has no Windows managed install. */
export function windowsManagedFindings(host: WindowsManagedDoctorHost, o: WindowsManagedDoctorOptions): DoctorFinding[] {
  if (!isWindowsManagedInstall(host)) return [];
  const v = windowsManagedView(host.roots);
  const out: DoctorFinding[] = [];
  const fail = (path: string, message: string, fix = ADMIN_FIX, runtime?: string): void => { out.push({ status: 'fail', path, message, fix, ...(runtime ? { runtime } : {}) }); };

  // The folders and the files the hook trusts.
  for (const [p, want, protect] of [[v.binaryDir, 'dir', true], [v.binary, 'file', false], [v.stateDir, 'dir', true], [v.config, 'file', false]] as const) {
    const problem = pathTrustProblem(host, p, want, { requireProtected: protect });
    if (problem) fail(p, `${problem}: on a managed install every Govern Agents folder and file must be one only administrators can change${p === v.config ? ', and the hook ignores a machine configuration that is not (so it denies every call here)' : ''}`);
  }
  // This account's entry in the agents map, and its keys.
  const cfgText = text(host.read(v.config, 1024 * 1024));
  let agents: Record<string, { keyPath?: unknown }> | null = null;
  try { const doc = cfgText ? JSON.parse(cfgText.replace(/^﻿/, '')) as { agents?: unknown } : null; agents = doc && typeof doc.agents === 'object' && doc.agents !== null ? doc.agents as Record<string, { keyPath?: unknown }> : null; } catch { agents = null; }
  const mine = agents ? Object.entries(agents).find(([k]) => k.toUpperCase() === host.sid.toUpperCase())?.[1] ?? null : null;
  if (!agents) fail(v.config, `${v.config} cannot be read as the managed configuration, so this account has no agent on this machine`);
  else if (!mine) fail(v.config, `${v.config} has no agent for this account (${host.sid}): the sign-in task has not enrolled it yet (hook-config says why), and until then its governed calls are denied`, 'sign out and in once (the sign-in task enrolls a new account), or ask your admin to deploy again');
  const keyDir = W.join(v.keysDir, host.sid.toUpperCase());
  const keys = (host.list(keyDir) ?? []).filter((n) => n.toLowerCase().endsWith('.key'));
  if (mine && keys.length === 0) fail(keyDir, `this account has no managed key in ${keyDir}, so its hook cannot sign a call`);
  for (const n of keys) {
    const p = W.join(keyDir, n);
    const i = host.inspect(p);
    if (!i || isLink(i) || isDir(i)) { fail(p, `${p} is not a regular file`); continue; }
    const problem = adminOnlyProblem(parseSddl(i.sddl), p) ?? accountKeyReadProblem(i.sddl, host.sid, p);
    if (problem) fail(p, `${problem}: a managed key is for SYSTEM, Administrators and this account (read) only`);
  }
  if (out.length === 0) out.push({ status: 'ok', path: v.stateDir, message: `the managed install's folders, configuration and this account's ${keys.length} key${keys.length === 1 ? '' : 's'} can be changed by administrators only, and each key is readable by this account, SYSTEM and Administrators only` });

  // The quarantine folder.
  const q = parseQuarantineRecord(text(host.read(v.quarantineRecord, MAX)));
  for (const e of q?.entries ?? []) out.push({ status: 'warn', path: e.to, message: `the managed install moved ${e.from} (${e.why}) to the quarantine folder on ${e.at}: ${e.to}`, fix: 'if it was your administrator\'s, an administrator can restore it from there after checking it; otherwise delete it' });

  // The binary: Authenticode with the pinned publisher, and the hash the installer recorded.
  if (host.inspect(v.binary)) {
    if (!host.publisher) out.push({ status: 'warn', path: v.binary, message: `${v.binary}'s Authenticode signature is not checked: this build pins no Windows publisher yet`, fix: 'update governagents once a signed Windows release is out' });
    else {
      const problem = authenticodeProblem(host.authenticode(v.binary), host.publisher);
      out.push(problem ? { status: 'fail', path: v.binary, message: `${v.binary}: ${problem}`, fix: ADMIN_FIX } : { status: 'ok', path: v.binary, message: `${v.binary} is signed (Authenticode Valid) by ${host.publisher}` });
    }
    const rec = (() => { try { return JSON.parse(text(host.read(v.binaryRecord, 64 * 1024)) ?? 'null') as { sha256?: unknown } | null; } catch { return null; } })();
    const bytes = host.read(v.binary, 1024 * 1024 * 1024);
    if (!rec || typeof rec.sha256 !== 'string') out.push({ status: 'warn', path: v.binaryRecord, message: `${v.binaryRecord} records no hash for the installed binary, so it is not compared`, fix: ADMIN_FIX });
    else if (bytes && sha(bytes) !== rec.sha256) fail(v.binary, `${v.binary} does not hash to what the managed install recorded (${rec.sha256.slice(0, 12)}…): it was replaced after the install`);
    else if (bytes) out.push({ status: 'ok', path: v.binary, message: `${v.binary} hashes to what the managed install recorded for the binary the deployment pinned` });
  }

  // Each runtime's managed entries, folders and strays.
  const enrolled = new Set<string>();
  for (const a of Object.values(agents ?? {})) if (a && typeof a === 'object') for (const r of Object.keys((a as { runtimeAgents?: Record<string, unknown> }).runtimeAgents ?? {})) enrolled.add(r);
  for (const rf of RUNTIME_FILES) {
    const file = windowsManagedPath(rf.id, host.roots, o.record);
    if (!file) {
      // No machine-wide location recorded.
      if (rf.runtime === 'codex') out.push({ status: 'ok', runtime: rf.runtime, message: 'ChatGPT (Codex): user install (T5); hooks are written by governagents init (no machine-wide location for it is recorded on Windows)' });
      continue;
    }
    const root = rf.root === 'programFiles' ? host.roots.programFiles : host.roots.programData;
    const i = host.inspect(file);
    if (!i) {
      if (enrolled.size === 0 || enrolled.has(rf.runtime)) fail(file, `${rf.label}: ${file} does not exist, so the managed install does not govern ${rf.label} on this machine`, ADMIN_FIX, rf.runtime);
      continue;
    }
    const trust = chainTrustProblem(host, file, root);
    if (trust) fail(file, `${rf.label}: ${trust}, so a user could change the managed hooks`, ADMIN_FIX, rf.runtime);
    const body = text(host.read(file, MAX));
    const spec0 = connector(rf.runtime)?.hookInstall?.managed;
    if (!spec0 || body === null) { fail(file, `${rf.label}: ${file} cannot be read`, ADMIN_FIX, rf.runtime); continue; }
    let doc: JsonObject;
    try { doc = (rf.format === 'toml' ? parseToml(body) : JSON.parse(body.replace(/^﻿/, ''))) as JsonObject; } catch { fail(file, `${rf.label}: ${file} cannot be parsed, so ${rf.label} may refuse it`, ADMIN_FIX, rf.runtime); continue; }
    const spec = managedSpecFor(spec0, v.binary);
    const failing = hookChecks(spec, v.binary, doc, [], file).filter((c) => !c.ok);
    for (const c of failing) fail(file, `${rf.label}: ${c.detail}`, ADMIN_FIX, rf.runtime);
    if (!trust && failing.length === 0) out.push({ status: 'ok', runtime: rf.runtime, path: file, message: `${rf.label}: ${file} holds the Govern Agents managed entries as the installer writes them (${rf.runtime === 'claude-code' ? 'onFailure "block", allowManagedHooksOnly' : rf.runtime === 'cursor' ? 'failClosed on every pre-execution event' : rf.runtime === 'codex' ? 'allow_managed_hooks_only, features.hooks' : 'the powershell command'}), in folders only administrators can change${rf.runtime === 'copilot-cli' ? '; Copilot CLI: policy.d hooks, no T2 floor (the Copilot managed-settings file is not written on Windows)' : ''}` });
    if (rf.strays) {
      const dir = W.dirname(file);
      for (const n of (host.list(dir) ?? []).sort()) {
        if (n.toLowerCase() === W.basename(file).toLowerCase()) continue;
        const p = W.join(dir, n);
        const pi = host.inspect(p);
        const writable = pi ? adminOnlyProblem(parseSddl(pi.sddl), p) : null;
        out.push(writable || (pi && isLink(pi))
          ? { status: 'fail', runtime: rf.runtime, path: p, message: `${rf.label}: ${p} is ${pi && isLink(pi) ? 'a link' : 'a file a user can change'} in a managed folder${rf.runtime === 'copilot-cli' ? ': a policy.d file is a hook that runs' : ''}`, fix: `${ADMIN_FIX}: it moves the file to the quarantine folder` }
          : { status: 'warn', runtime: rf.runtime, path: p, message: `${rf.label}: ${p} is in a managed folder and is not Govern Agents'${rf.runtime === 'copilot-cli' ? ': a policy.d file is a hook that runs' : ''}`, fix: 'check it is your administrator\'s' });
      }
    }
  }

  // The VS Code policies in HKLM, and any HKCU value for the same policy.
  if (o.registry && host.inspect(W.join(v.binaryDir, 'vscode-marketplace'))) {
    const kept = keptVscodeCoverageWindows(host);
    const values = vscodePolicyValues({ managedHooksOnly: kept?.managedHooksOnly === true, controlledMcp: kept?.controlledMcp === true, mcpUrl: kept?.mcpUrl ?? null, binaryPath: v.binary, marketplaceUri: vscodeWindowsMarketplace(host.roots.programFiles).uri }, o.vscodeVersion, o.record);
    const r = windowsRegistry(values);
    const missing: string[] = [];
    for (const x of r.values) {
      const want: RegValue = x.type === 'REG_DWORD' ? { type: 'REG_DWORD', data: x.data as number } : { type: 'REG_MULTI_SZ', data: x.data as string[] };
      const have = o.registry.get('HKLM', r.key, x.name);
      if (!regValueEqual(have, want)) missing.push(`${x.name} is ${regValueText(have)}, not ${regValueText(want)}`);
      const user = o.registry.get('HKCU', r.key, x.name);
      if (user !== null) out.push({ status: 'warn', runtime: 'copilot-vscode', path: `HKCU\\${r.key}`, message: `VS Code: HKCU\\${r.key} also sets ${x.name} (${regValueText(user)}${regValueEqual(user, want) ? ', the same value' : `, where HKLM's is ${regValueText(want)}`}); which hive VS Code applies when both set a policy is not assumed (capabilities.json copilot-vscode windows-policy-hive)`, fix: `remove ${x.name} from HKCU\\${r.key} unless your administrator set it` });
    }
    out.push(missing.length
      ? { status: 'fail', runtime: 'copilot-vscode', path: `HKLM\\${r.key}`, message: `VS Code: the policies that force-enable the Govern Agents plugin are not in HKLM\\${r.key} as the installer writes them: ${missing.join('; ')}`, fix: ADMIN_FIX }
      : { status: 'ok', runtime: 'copilot-vscode', path: `HKLM\\${r.key}`, message: `VS Code: HKLM\\${r.key} holds the policies that force-enable the Govern Agents plugin (${r.values.map((x) => x.name).join(', ')})` });
  }
  return out;
}

/** The host over the `Win32` and platform (the real one on a Windows host, `FakeWin32` in the tests). */
export function windowsManagedDoctorHostOver(w: import('../platform/windows').Win32, win: import('../platform/windows').WindowsPlatform, x: { list: (dir: string) => string[] | null; authenticode: AuthenticodeCheck; publisher: string | null }): WindowsManagedDoctorHost {
  return {
    roots: { programFiles: win.programFilesDir(), programData: win.programDataDir() },
    sid: win.userSid(),
    inspect(p) {
      try {
        const h = w.open(p, 'query');
        if (h === null) return null;
        try { return w.info(h); } finally { w.close(h); }
      } catch { return null; }
    },
    list: x.list,
    read(p, max) { try { return w.readFile(p, max, false); } catch { return null; } },
    authenticode: x.authenticode,
    publisher: x.publisher,
  };
}
