/**
 * Claude Code   `<ProgramFiles>\ClaudeCode\managed-settings.d\50-governagents.json`: the hooks in the exec form with
 *                 `onFailure: "block"` (PreToolUse 600 s), `allowManagedHooksOnly`, `disableBypassPermissionsMode`, and
 *                 the T2 native rules (`permissions.deny` with `allowManagedPermissionRulesOnly`). The managed-source
 *                 rule of 5.7.2 holds: server-managed settings (a profile's `.claude\remote-settings.json`) or the policy
 *                 registry value (`HKLM\SOFTWARE\Policies\ClaudeCode` `Settings`) without `"merge"` hide the drop-in,
 *                 so the summary prints the admin step and the install exits 3 (`EXIT_CLAUDE_SERVER_MANAGED`).
 *   Cursor        `<ProgramData>\Cursor\hooks.json`, `failClosed: true` on every pre-execution event.
 *   Codex         `<ProgramData>\OpenAI\Codex\requirements.toml` (the location Codex documents),
 *                 `allow_managed_hooks_only`, `[features] hooks = true`, the hooks and `prefix_rules`. With no recorded
 *                 location, nothing is written: Codex is a user install (T5) there and `governagents init` writes its hooks.
 *   Copilot CLI   `<ProgramData>\GitHub\Copilot\policy.d\governagents.json` with the `powershell` key; no T2 floor (the
 *                 Copilot managed-settings file is not written on Windows).
 *   VS Code       the plugin at `<ProgramFiles>\GovernAgents\vscode-marketplace\` and the policies under
 *                 `HKLM\Software\Policies\Microsoft\VSCode` (`../writers/managed/vscode-windows.ts`), when VS Code is
 *                 on the machine (`detectVscodeWindows`).
 *
 * A runtime's files are written only when an account has an agent of it (managed hooks with no agent would deny every
 * call). Nothing here runs a program: the installer runs as SYSTEM, and a program a user could replace is never started.
 *
 * Pure over the injected machine; the tests use the fake Windows machine. Open source (`packages/cli`).
 */
import * as nodePath from 'node:path';
import type { CapabilitiesFile } from '@governagents/connectors';
import type { DoctorFs } from '../doctor/context';
import type { RegistryApi } from '../platform/registry-windows';
import { FILE_ATTRIBUTE, type Win32 } from '../platform/windows';
import { windowsManagedTable, type WindowsKnownRoots } from '../platform/windows-managed-table';
import { WriterError } from '../writers/common';
import { MANAGED_LABELS, managedWriterFor, type ManagedRuntime } from '../writers/managed/index';
import type { ManagedCoverage, ManagedInstallOptions, ManagedIo, ManagedWriterEnv, VscodeCoverageOptions, VscodePresence } from '../writers/managed/common';
import { windowsManagedIo } from '../writers/managed/windows-io';
import type { VerifyCheck } from '../writers/types';
import { parseVscodeBlock } from './vscode';
import type { ElevatedApi, ElevatedFs } from './windows-elevated';
import { PUBLIC_FILE_SDDL, type WindowsManagedLayout } from './windows-layout';

const W = nodePath.win32;

/** The runtimes the Windows managed install writes, in order (VS Code only where it is installed). */
export const WINDOWS_MANAGED_WRITER_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode'] as const satisfies readonly ManagedRuntime[];

/** What happened to one runtime's managed settings. */
export interface WindowsRuntimeSummary {
  runtime: ManagedRuntime;
  label: string;
  /** `user-install`: Codex with no machine-wide location: nothing written, `init` writes its hooks. */
  status: 'written' | 'unchanged' | 'admin-step' | 'failed' | 'skipped' | 'user-install';
  files: string[];
  coverage: ManagedCoverage | null;
  problems: string[];
  notes: string[];
  detail?: string;
}

/** The machine-wide reads the managed writers make through doctor's readers (`DoctorFs`), over the elevated calls: no link followed. */
export function elevatedDoctorFs(fs: ElevatedFs, w: Win32): DoctorFs {
  const enoent = (p: string) => Object.assign(new Error(`ENOENT: no such file or directory, '${p}'`), { code: 'ENOENT' });
  const facts = (p: string) => {
    const i = fs.info(p);
    if (!i) throw enoent(p);
    const link = (i.attributes & FILE_ATTRIBUTE.REPARSE_POINT) !== 0;
    const dir = (i.attributes & FILE_ATTRIBUTE.DIRECTORY) !== 0;
    return { isFile: !dir && !link, isDirectory: dir && !link, isSymlink: link, uid: -1, mode: 0, size: i.size };
  };
  return {
    lstat: facts,
    // A link is never followed here: what it points at is judged as the link itself.
    stat: facts,
    readFile(p) {
      const f = facts(p);
      if (!f.isFile) throw Object.assign(new Error(`${p} is not a regular file`), { code: f.isDirectory ? 'EISDIR' : 'ELOOP' });
      const b = w.readFile(p, 16 * 1024 * 1024, false);
      if (b === null) throw enoent(p);
      return Buffer.from(b).toString('utf8');
    },
    readdir(p) { if (!fs.info(p)) throw enoent(p); return fs.list(p); },
    realpath: (p) => p,
  };
}

/** Removes a folder of ours and everything in it, never following a link (a link is removed itself). */
export function removeTree(fs: ElevatedFs, dir: string): void {
  const k = fs.kind(dir);
  if (k === 'missing') return;
  if (k === 'link') { fs.deleteFile(dir); return; }
  if (k === 'file') { fs.deleteFile(dir); return; }
  for (const name of fs.list(dir)) removeTree(fs, W.join(dir, name));
  fs.removeFolder(dir);
}

/** The VS Code a Windows machine has: a system install, each profile's per-user install, each profile's settings folder. */
export function detectVscodeWindows(fs: ElevatedFs, roots: WindowsKnownRoots, profiles: ReadonlyArray<{ home: string | null }>): VscodePresence {
  // code.visualstudio.com/docs/setup/windows (read 2026-10-20): the system setup installs under Program Files, the user
  // setup under the user's Local AppData (Programs\Microsoft VS Code), and the user's settings live in %APPDATA%\Code.
  const found: string[] = [];
  const notes: string[] = [];
  const system = W.join(roots.programFiles, 'Microsoft VS Code');
  if (fs.kind(W.join(system, 'Code.exe')) === 'file') found.push(W.join(system, 'Code.exe'));
  let version: string | null = null;
  if (found.length) {
    // The system install's own package.json, under Program Files (administrators only): no program is run to read it.
    const b = fs.readFile(W.join(system, 'resources', 'app', 'package.json'), 1024 * 1024);
    if (b instanceof Uint8Array) {
      try { const v = (JSON.parse(Buffer.from(b).toString('utf8')) as { version?: unknown }).version; if (typeof v === 'string' && /^\d+\.\d+(?:\.\d+)?$/.test(v)) version = v; } catch { /* unknown */ }
    }
    if (!version) notes.push(`${system}\\resources\\app\\package.json gave no version, so VS Code's version is not known`);
  }
  let perUser = false;
  for (const p of profiles) {
    if (!p.home) continue;
    const exe = W.join(p.home, 'AppData', 'Local', 'Programs', 'Microsoft VS Code', 'Code.exe');
    if (fs.kind(exe) === 'file') { found.push(exe); perUser = true; }
    const settings = W.join(p.home, 'AppData', 'Roaming', 'Code');
    if (fs.kind(settings) === 'dir') found.push(settings);
  }
  if (perUser && !version) notes.push('a per-user VS Code install\'s files belong to that user, so the installer reads no version from them (it runs as SYSTEM)');
  return { installed: found.length > 0, version, found, notes };
}

/** The workspace's VS Code coverage options the last enrolling run kept (`<ProgramData>\GovernAgents\vscode-coverage.json`). */
export function readVscodeCoverageWindows(fs: ElevatedFs, layout: WindowsManagedLayout, workspace: { tenant: string; pinnedHost: string }): VscodeCoverageOptions | null {
  const b = fs.readFile(layout.vscodeCoverage, 64 * 1024);
  if (!(b instanceof Uint8Array)) return null;
  try {
    const doc = JSON.parse(Buffer.from(b).toString('utf8').replace(/^﻿/, '')) as Record<string, unknown>;
    if (doc.version !== 1 || doc.tenant !== workspace.tenant || doc.pinnedHost !== workspace.pinnedHost) return null;
    return parseVscodeBlock(doc, typeof doc.receivedAt === 'string' ? doc.receivedAt : '');
  } catch { return null; }
}

/** Keeps the options for the next run (readable by every account: doctor reads them; nothing secret). */
export function storeVscodeCoverageWindows(fs: ElevatedFs, layout: WindowsManagedLayout, workspace: { tenant: string; pinnedHost: string }, o: VscodeCoverageOptions): void {
  const text = `${JSON.stringify({ version: 1, tenant: workspace.tenant, pinnedHost: workspace.pinnedHost, receivedAt: o.receivedAt, managedHooksOnly: o.managedHooksOnly, controlledMcp: o.controlledMcp, copilotCoverage: o.copilotCoverage, mcpUrl: o.mcpUrl }, null, 2)}\n`;
  const prev = readVscodeCoverageWindows(fs, layout, workspace);
  if (prev && prev.managedHooksOnly === o.managedHooksOnly && prev.controlledMcp === o.controlledMcp && prev.copilotCoverage === o.copilotCoverage && prev.mcpUrl === o.mcpUrl) return;
  fs.writeFile(layout.vscodeCoverage, Buffer.from(text, 'utf8'), PUBLIC_FILE_SDDL);
}

export interface WindowsWriterEnvInput {
  win32: Win32;
  api: ElevatedApi;
  fs: ElevatedFs;
  registry: RegistryApi;
  layout: WindowsManagedLayout;
  /** Each enrolled account (its down-level name and profile). */
  accounts: ReadonlyArray<{ osUser: string; home: string | null }>;
  options: ManagedInstallOptions;
  now: () => Date;
  random: () => string;
  record?: CapabilitiesFile;
}

/** The managed writers' environment on this Windows machine. */
export function windowsManagedWriterEnv(x: WindowsWriterEnvInput): ManagedWriterEnv & { io: ManagedIo } {
  const roots: WindowsKnownRoots = { programFiles: x.layout.programFiles, programData: x.layout.programData };
  const io = windowsManagedIo({ win32: x.win32, api: x.api, fs: x.fs, layout: x.layout, roots, now: x.now, random: x.random });
  return {
    root: '',
    platform: windowsManagedTable(roots, x.record),
    binary: x.layout.binary,
    fs: elevatedDoctorFs(x.fs, x.win32),
    exec: () => ({ status: null, stdout: '', stderr: 'the managed installer runs no program on Windows' }),
    accounts: x.accounts.map((a) => ({ name: a.osUser, home: a.home ?? '' })),
    options: x.options,
    now: x.now,
    io,
    windows: { registry: x.registry, roots, list: (d) => x.fs.list(d), kind: (p) => x.fs.kind(p), removeTree: (d) => removeTree(x.fs, d) },
  };
}

/** Whether the table has a managed location for the runtime's managed file. */
export function hasWindowsManagedLocation(env: Pick<ManagedWriterEnv, 'platform'>, runtime: ManagedRuntime): boolean {
  const ids: Record<ManagedRuntime, string | null> = { 'claude-code': 'claude-code.managed-dropin.managed', cursor: 'cursor.hooks.managed', codex: 'codex.requirements.managed', 'copilot-cli': 'copilot-cli.policy.managed', 'copilot-vscode': null };
  const id = ids[runtime];
  return id === null || env.platform.configFiles[id] !== undefined;
}

/** Writes each runtime's managed settings (plan, apply, verify), as the POSIX installer's step 6 does. */
export async function runWindowsRuntimeWriters(env: ManagedWriterEnv, runtimes: readonly ManagedRuntime[], withAgent: ReadonlySet<string>, missingAgents: (runtime: string) => string[]): Promise<WindowsRuntimeSummary[]> {
  const out: WindowsRuntimeSummary[] = [];
  for (const runtime of runtimes) {
    const label = MANAGED_LABELS[runtime];
    const rs: WindowsRuntimeSummary = { runtime, label, status: 'failed', files: [], coverage: null, problems: [], notes: [] };
    out.push(rs);
    if (!hasWindowsManagedLocation(env, runtime)) {
      rs.status = 'user-install';
      rs.detail = `${label}: user install (T5); hooks are written by governagents init. capabilities.json records no machine-wide ${label} location on Windows, so the installer writes nothing for it, and never into a user profile`;
      continue;
    }
    if (!withAgent.has(runtime)) { rs.status = 'skipped'; rs.detail = `no account has a ${label} agent, so its managed settings were not written (they would deny every call)`; continue; }
    const missing = missingAgents(runtime);
    if (missing.length) rs.notes.push(`${missing.join(', ')} ha${missing.length === 1 ? 's' : 've'} no ${label} agent: their ${label} calls are signed as their own first agent until the installer enrolls one`);
    try {
      const w = managedWriterFor(runtime, env);
      const plan = await w.plan();
      const applied = await w.apply(plan);
      const v = await w.verify();
      rs.files = plan.files.map((f) => f.path);
      rs.coverage = v.coverage;
      rs.notes.push(...plan.notes);
      const failing = v.checks.filter((c: VerifyCheck) => !c.ok);
      const real = v.coverage.state === 'admin-step' ? failing.filter((c) => !c.id.startsWith('applied')) : failing;
      rs.problems = failing.map((c) => c.detail);
      rs.status = real.length ? 'failed' : v.coverage.state === 'admin-step' ? 'admin-step' : applied.written.length || applied.deleted?.length ? 'written' : 'unchanged';
      if (rs.status === 'failed') rs.detail = 'written, but verify found problems (below)';
    } catch (e) {
      rs.status = 'failed';
      rs.detail = e instanceof WriterError ? e.message : e instanceof Error ? e.message : String(e);
    }
  }
  return out;
}

/** `uninstall --managed`: each runtime's managed entries out, what they replaced restored byte for byte (VS Code's registry values too). */
export async function removeWindowsRuntimeWriters(env: ManagedWriterEnv): Promise<Array<{ runtime: ManagedRuntime; restored: string[]; deleted: string[]; edited: string[]; untouched: string[]; skipped: Array<{ path: string; reason: string }>; error?: string }>> {
  const out: Array<{ runtime: ManagedRuntime; restored: string[]; deleted: string[]; edited: string[]; untouched: string[]; skipped: Array<{ path: string; reason: string }>; error?: string }> = [];
  // VS Code first: its policies name the plugin, which goes with them.
  for (const runtime of ['copilot-vscode', 'claude-code', 'cursor', 'codex', 'copilot-cli'] as const) {
    if (!hasWindowsManagedLocation(env, runtime)) continue;
    try {
      const r = await managedWriterFor(runtime, env).remove();
      out.push({ runtime, restored: r.restored, deleted: r.deleted, edited: r.edited, untouched: r.untouched, skipped: r.skipped });
    } catch (e) {
      out.push({ runtime, restored: [], deleted: [], edited: [], untouched: [], skipped: [], error: e instanceof Error ? e.message : String(e) });
    }
  }
  return out;
}
