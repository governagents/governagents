/**
 * `codex-hooks-trusted` ("`doctor` detects an
 * untrusted hook"; the "untrusted Codex hook"). Codex runs a user hook only after
 * the one-time `/hooks` trust step, which no installer can persist, and skips a hook that is new,
 * changed or untrusted: the call then runs unchecked (learn.chatgpt.com/docs/hooks, read 2026-10-16).
 *
 *   - It finds the Govern Agents entries in Codex's user hook file (`codex.hookInstall.user`,
 *     through the path table: `~/.codex/hooks.json`). No entry of ours: no finding.
 *   - It reads Codex's version (`codex --version`) and, from `capabilitiesFor('codex', version)`,
 *     where that version keeps hook trust (`hookTrust.store`, recorded by the harness's trust-store
 *     diff). A recorded readable file: our hooks are trusted when the file names each of their
 *     commands, `ok`; a hook present but untrusted, or the file missing, is `fail` with "open Codex,
 *     run `/hooks` and trust the Govern Agents hooks".
 *   - Where no readable record is recorded (the version keeps none, it is `unverified`, the version
 *     is not in the record or cannot be read), or the record cannot be read: the heartbeat. A Codex
 *     hook event that reached Govern Agents after the hook file last changed shows Codex ran the hooks:
 *     `ok`. Anything else is `warn`, "not verified" (no event since install, an older one, or no way
 *     to ask: the event evidence needs the CLI login, which wires; `ctx.lastHookEvent`).
 *   - Managed hooks (`/etc/codex/requirements.toml`) are trusted by policy: `ok`, noted.
 *
 * `codexHookTrustState(paths, version)` is the local half, exported so the Codex writer `verify`
 * reads trust exactly as this check does. It reads local files only; the check adds the one
 * login-only answer. Open source: it imports nothing outside `packages/cli` and
 * `@governagents/connectors` (`pnpm lint:oss`).
 *
 * The same reading over the Windows path table (`<profile>\.codex\hooks.json`),
 * the trust record's path joined by Windows's rules (`windowsTrustStoreFilePath`), and Codex's version
 * from the Codex writer's `detect` (PATHEXT, a `.cmd` shim through cmd.exe). The committed record says
 * nothing about where Codex keeps trust on Windows either, so until a capture records it the answer
 * there is the heartbeat, as on macOS and Linux.
 */
import * as nodePath from 'node:path';
import { capabilitiesFor, CAPABILITIES, connector, hookTrustName, trustStoreFilePath, trustedHookNames, type CapabilitiesFile, type HookInstallModeSpec, type HookTrustStoreFile, type HookTrustStoreRecord } from '@governagents/connectors';
import { expandHome, platformFor, resolveInstallFile, windowsEnvGet, type PathContext, type PlatformTable } from '../../platform/index';
import { isWindowsPath } from '../../platform/windows-paths';
import { findExecutable, readVersion } from '../../writers/common';
import type { ExecFn } from '../../writers/index';
import { realDoctorFs, type DoctorContext, type DoctorFs, type HookEventEvidence } from '../context';
import { readJsonFile, swayantraCommands } from '../hook-files';
import type { DoctorCheck, DoctorFinding } from '../types';
import { windowsManagedPath } from '../../platform/windows-managed-table';
import { WRITER_LABELS } from '../../writers/types';

const CODEX = WRITER_LABELS.codex;

export const CODEX_TRUST_FIX = 'open ChatGPT (Codex), run `/hooks` and trust the Govern Agents hooks';

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');

/** Where the Govern Agents Codex hooks stand on trust, from local files only. */
export type CodexHookTrustState =
  /** No Govern Agents entry in the user hook file (or no file). */
  | { state: 'no-hook'; hooksFile: string }
  /** The hook file exists but cannot be read as JSON: what Codex loads from it is unknown. */
  | { state: 'hooks-unreadable'; hooksFile: string; reason: string }
  /** The recorded trust file names every Govern Agents command. */
  | { state: 'trusted'; hooksFile: string; commands: string[]; trustFile: string; store: HookTrustStoreRecord; version: string }
  /** The recorded trust file is missing, or does not name some Govern Agents commands: Codex skips them. */
  | { state: 'untrusted'; hooksFile: string; commands: string[]; untrusted: string[]; trustFile: string; trustFileMissing: boolean; store: HookTrustStoreRecord; version: string }
  /** No readable trust record to check: recorded as none or unverified, an unrecorded or unreadable version, or a record doctor cannot read. */
  | { state: 'unknown'; hooksFile: string; commands: string[]; why: string; store: HookTrustStoreRecord | null; version: string | null; trustFile?: string };

export interface CodexHookTrustOptions {
  platform?: PlatformTable;
  fs?: DoctorFs;
  /** The capabilities record (tests pass their own). */
  record?: CapabilitiesFile;
  /** The user install's entries (default `connector('codex').hookInstall.user`). */
  spec?: HookInstallModeSpec;
}

/**
 * `trustStoreFilePath` by Windows's rules: the record's `~/` path under the profile, joined with
 * `path.win32`; the override variable looked up by Windows's case rule, and only a drive or UNC path counts.
 */
export function windowsTrustStoreFilePath(file: HookTrustStoreFile, paths: Pick<PathContext, 'home' | 'env'>): string {
  if (!isWindowsPath(paths.home)) throw new Error(`the home directory must be a Windows path, not ${JSON.stringify(paths.home)}`);
  const over = file.env ? windowsEnvGet(paths.env, file.env.name) : undefined;
  if (file.env && over && isWindowsPath(over)) return nodePath.win32.join(over, file.env.path);
  return nodePath.win32.join(paths.home, file.path.replace(/^~[\\/]/, ''));
}

function parseRecord(text: string, format: 'json' | 'toml'): unknown {
  if (format === 'json') return JSON.parse(text);
  const toml = (globalThis as { Bun?: { TOML?: { parse(s: string): unknown } } }).Bun?.TOML;
  if (!toml) throw new Error('this runtime has no TOML parser');
  return toml.parse(text);
}

/**
 * Whether Codex trusts the Govern Agents hooks of the user install, as far as local files say.
 * `version` is Codex's own (`codex --version`), or null when it could not be read: where trust is
 * kept is recorded per version, and a version's location is never read for another (the
 * capabilities rule: behaviour is claimed only for a version that was observed).
 */
export function codexHookTrustState(paths: PathContext, version: string | null, opts: CodexHookTrustOptions = {}): CodexHookTrustState {
  const platform = opts.platform ?? platformFor();
  const fs = opts.fs ?? realDoctorFs;
  const spec = opts.spec ?? connector('codex')?.hookInstall?.user;
  if (!spec) throw new Error('the codex connector has no user hookInstall data (packages/connectors/src/kinds/codex.ts)');
  const hooksFile = resolveInstallFile(platform, spec.file, paths);
  const json = readJsonFile({ fs }, hooksFile);
  if (json.state === 'absent') return { state: 'no-hook', hooksFile };
  if (json.state === 'error') return { state: 'hooks-unreadable', hooksFile, reason: json.reason };
  let commands: string[];
  try { commands = [...new Set([...swayantraCommands(json.doc, spec.shape).values()].flat())]; } catch { commands = []; }
  if (commands.length === 0) return { state: 'no-hook', hooksFile };
  const unknown = (why: string, store: HookTrustStoreRecord | null = null, trustFile?: string): CodexHookTrustState => ({ state: 'unknown', hooksFile, commands, why, store, version, ...(trustFile ? { trustFile } : {}) });
  if (!version) return unknown(`the ${CODEX} version could not be read (\`codex --version\`), and where it keeps hook trust is recorded per version`);
  const entry = capabilitiesFor('codex', version, opts.record ?? CAPABILITIES);
  if (!entry) return unknown(`${CODEX} ${version} is not in the capabilities record, so where it keeps hook trust has not been observed`);
  const store = entry.hookTrust?.store ?? null;
  if (!store) return unknown(`the capabilities record does not say where ${CODEX} ${version} keeps hook trust`);
  if (store.value !== 'file' || !store.file || !store.entries) {
    return unknown(store.value === 'none' ? `${CODEX} ${version} keeps no hook-trust record doctor can read (${store.reason})` : `where ${CODEX} ${version} keeps hook trust has not been observed yet`, store);
  }
  const trustFile = platform.os === 'win32' ? windowsTrustStoreFilePath(store.file, paths) : trustStoreFilePath(store.file, paths);
  let text: string;
  try { text = fs.readFile(trustFile); } catch (e) {
    const code = errCode(e);
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'untrusted', hooksFile, commands, untrusted: commands, trustFile, trustFileMissing: true, store, version };
    return unknown(`cannot read the trust record ${trustFile} (${code || 'error'})`, store, trustFile);
  }
  let doc: unknown;
  try { doc = parseRecord(text, store.file.format); } catch (e) { return unknown(`the trust record ${trustFile} is not valid ${store.file.format.toUpperCase()} (${(e as Error).message})`, store, trustFile); }
  const names = trustedHookNames(doc, store.entries);
  if (!names) return unknown(`the trust record ${trustFile} does not have the shape the capabilities record gives for ${CODEX} ${version} (${store.entries.key.join('.') || 'its root'})`, store, trustFile);
  const untrusted = commands.filter((c) => !names.has(hookTrustName(c, store.entries!.match)));
  return untrusted.length === 0
    ? { state: 'trusted', hooksFile, commands, trustFile, store, version }
    : { state: 'untrusted', hooksFile, commands, untrusted, trustFile, trustFileMissing: false, store, version };
}

/** Codex's version from its own `--version` (`codex-cli 0.162.1`), the way the writers' `detect` reads one; null when it is not found or prints none. */
export function codexVersion(ctx: Pick<DoctorContext, 'platform' | 'paths' | 'exec'>, exec: ExecFn = ctx.exec): { path: string | null; version: string | null } {
  const loc = ctx.platform.runtimes.codex;
  if (!loc) return { path: null, version: null };
  const extra = loc.searchDirs.map((d) => expandHome(d, ctx.paths));
  for (const name of loc.binaries) {
    const p = findExecutable(name, ctx.paths.env.PATH, extra);
    if (p) return { path: p, version: readVersion(exec, p, loc.versionArgs, { PATH: ctx.paths.env.PATH, HOME: ctx.paths.home }).version };
  }
  return { path: null, version: null };
}

/** Govern Agents hook commands in Codex's managed `requirements.toml` (trusted by policy), or none. */
function managedCommands(ctx: DoctorContext): { file: string; commands: string[] } | null {
  const spec = ctx.hookInstall('codex', 'managed');
  if (!spec) return null;
  let file: string;
  // On Windows, `<ProgramData>\OpenAI\Codex\requirements.toml` from the known folder and capabilities.json.
  if (ctx.platform.os === 'win32') {
    const w = ctx.windows;
    if (!w) return null;
    let p: string | null = null;
    try { p = windowsManagedPath('codex.requirements.managed', { programFiles: w.programFilesDir(), programData: w.programDataDir() }, ctx.capabilities); } catch { p = null; }
    if (!p) return null;
    file = p;
  } else {
    try { file = ctx.systemPath(resolveInstallFile(ctx.platform, spec.file, ctx.paths)); } catch { return null; }
  }
  let doc: unknown;
  try { doc = parseRecord(ctx.fs.readFile(file), 'toml'); } catch { return null; }
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) return null;
  let commands: string[] = [];
  try { commands = [...new Set([...swayantraCommands(doc as never, spec.shape).values()].flat())]; } catch { commands = []; }
  return commands.length ? { file: ctx.platform.os === 'win32' ? file : spec.file.path, commands } : null;
}

function heartbeatFinding(hooksFile: string, why: string, ev: HookEventEvidence, changedAt: number | null): DoctorFinding {
  const base = { runtime: 'codex', path: hooksFile };
  if (ev.state === 'seen' && changedAt !== null && Date.parse(ev.at) >= changedAt) {
    return { status: 'ok', ...base, message: `${CODEX}: a Govern Agents hook event from it reached the control plane at ${ev.at}, after ${hooksFile} last changed, so it ran the hooks as they are now (trusted, or started with --dangerously-bypass-hook-trust)` };
  }
  const evidence = ev.state === 'unavailable' ? `no ${CODEX} hook event could be checked (${ev.reason})`
    : ev.state === 'never' ? `no ${CODEX} hook event has reached Govern Agents since install`
    : changedAt === null ? `a ${CODEX} hook event reached Govern Agents at ${ev.at}, but when ${hooksFile} last changed is unknown`
    : `the last ${CODEX} hook event (${ev.at}) is older than the last change to ${hooksFile} (${new Date(changedAt).toISOString()}), and it asks for trust again after a change`;
  return { status: 'warn', ...base, message: `${CODEX}: whether it trusts the Govern Agents hooks in ${hooksFile} is not verified: ${why}, and ${evidence}`, fix: `${CODEX_TRUST_FIX}, then start a ${CODEX} session; doctor confirms it once a ${CODEX} hook event reaches Govern Agents (sign in with governagents init)` };
}

export const codexHooksTrusted: DoctorCheck = {
  id: 'codex-hooks-trusted',
  title: 'ChatGPT (Codex) runs the Govern Agents hooks: the one-time /hooks trust step was done',
  // Local files, and (only where no readable trust record exists) the hook-event evidence the CLI login reads.
  network: 'login',
  step: '3.2b',
  async run(ctx) {
    // On Windows the same check, over the Windows path table (`<profile>\.codex\hooks.json`) and doctor's reads;
    // The Codex managed file there is `<ProgramData>\OpenAI\Codex\requirements.toml`, trusted by policy too.
    const out: DoctorFinding[] = [];
    const managed = managedCommands(ctx);
    if (managed) out.push({ status: 'ok', runtime: 'codex', path: managed.file, message: `${CODEX}: the managed Govern Agents hooks in ${managed.file} are trusted by policy, with no /hooks step` });
    // The version is read only when a hook of ours is there (no `codex --version` on a machine without one).
    const local = codexHookTrustState(ctx.paths, null, { platform: ctx.platform, fs: ctx.fs });
    if (local.state === 'no-hook') return out;
    const base = { runtime: 'codex', path: local.hooksFile };
    if (local.state === 'hooks-unreadable') {
      out.push({ status: 'warn', ...base, message: `${CODEX}: ${local.reason}; which hooks it loads from that file, and whether it trusts them, is unknown`, fix: `fix the JSON in ${local.hooksFile}, then ${CODEX_TRUST_FIX}` });
      return out;
    }
    // On Windows the version comes from the Codex writer's `detect` (`PATHEXT`, a `.cmd` shim run through cmd.exe).
    const version = ctx.platform.os === 'win32' ? (await ctx.detect('codex')).version : codexVersion(ctx).version;
    const s = codexHookTrustState(ctx.paths, version, { platform: ctx.platform, fs: ctx.fs, record: ctx.capabilities });
    if (s.state === 'no-hook' || s.state === 'hooks-unreadable') return out;
    if (s.state === 'trusted') {
      out.push({ status: 'ok', ...base, message: `${CODEX} ${s.version}: the Govern Agents hooks in ${s.hooksFile} are trusted (${s.trustFile} names ${s.commands.length === 1 ? 'the hook command' : `all ${s.commands.length} hook commands`})` });
    } else if (s.state === 'untrusted') {
      const which = s.trustFileMissing ? `${s.trustFile} does not exist` : `${s.trustFile} has no entry for ${s.untrusted.length === s.commands.length ? 'them' : `${s.untrusted.length} of the ${s.commands.length} hook commands`}`;
      out.push({ status: 'fail', ...base, message: `${CODEX} ${s.version}: the Govern Agents hooks in ${s.hooksFile} are not trusted (${which}), so it skips them and runs every call unchecked (untrusted hook)`, fix: CODEX_TRUST_FIX });
    } else {
      let changedAt: number | null = null;
      try { changedAt = ctx.fs.mtimeMs ? ctx.fs.mtimeMs(s.hooksFile) : null; } catch { changedAt = null; }
      out.push(heartbeatFinding(s.hooksFile, s.why, await ctx.lastHookEvent('codex'), changedAt));
    }
    return out;
  },
};
