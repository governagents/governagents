/**
 * What `doctor` reads about VS Code on this machine, for the `vscode-harness` check
 * (`./checks/vscode-harness.ts`):
 *
 *   - **The device policies in force**, where `capabilities.json` `copilot-vscode` `enterprisePolicies.locations.<os>.read`
 *     says VS Code keeps them: `/etc/vscode/policy.json` on Linux (read as JSON; one that does not parse is no policy, as
 *     VS Code reads it), and on macOS the `com.microsoft.VSCode` managed preferences, computer-level and account-level,
 *     converted with `/usr/bin/plutil -convert json` as doctor reads Claude Code's. Each value is decoded with the
 *     location's recorded encoding (`valueEncoding`): an object policy on macOS is a string holding JSON, and anything
 *     else there is a value VS Code does not apply. Windows: the values under
 *     `HKLM` and `HKCU\Software\Policies\Microsoft\VSCode` (`read.registry`, HKLM first, as VS Code's policy watcher
 *     reads them), each decoded as VS Code reads it: a boolean only as `REG_DWORD` (non-zero is true), an object from a
 *     `REG_SZ` or `REG_MULTI_SZ` string holding its JSON. A policy both hives set is read from both, so a different
 *     HKCU value makes it not in force: which hive VS Code applies is the Windows capture's to record.
 *   - **The workspace's VS Code coverage options** the managed installer kept (`/etc/governagents/vscode-coverage.json`), for this workspace and pinned host only.
 *   - **The escape hatch** `vscode.temporaryDefaultToLocalHarness` wherever this machine can read it: its device-policy
 *     form (the `enterprisePolicies` policy with role `escape-hatch`), the Copilot managed-settings file and Copilot's
 *     user settings (`~/.copilot/settings.json`). A value delivered by server-managed settings cannot be read here.
 *
 * Read only; local files and `plutil`. Open source (`packages/cli`): no tenant or database code.
 */
import { enterprisePoliciesFor, type CapabilitiesFile, type VscodeEnterprisePolicies, type VscodeEnterprisePolicy, type VscodePolicyLocation } from '@governagents/connectors';
import { parseVscodeBlock, VSCODE_COVERAGE_STATE_PATH } from '../managed/vscode';
import { resolveConfigFile } from '../platform/index';
import { jsonEqual, type JsonObject } from '../writers/common';
import { regString, type RegValue } from '../platform/registry-windows';
import type { VscodeCoverageOptions } from '../writers/managed/common';
import type { DoctorContext } from './context';
import { copilotManagedSettings } from './copilot';
import { readJsonFile } from './hook-files';

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');
const missing = (e: unknown) => errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR';

/** One file the device policies were read from. */
export interface DevicePolicySource {
  /** The path as VS Code reads it (never the test root). */
  path: string;
  doc: Record<string, unknown>;
  /** When it last changed (ms since the epoch), or null when that cannot be read. */
  mtimeMs: number | null;
}

/** The device policies on this machine, as doctor could read them. */
export type DevicePolicies =
  | { state: 'read'; location: VscodePolicyLocation; files: string[]; sources: DevicePolicySource[]; errors: string[] }
  | { state: 'unreadable'; reason: string };

/** The `enterprisePolicies` record for the installed VS Code (its version's, else the newest at or before it, else the newest). */
export function vscodePolicyRecord(ctx: Pick<DoctorContext, 'capabilities'>, version: string | null): { version: string; policies: VscodeEnterprisePolicies } | null {
  try { return enterprisePoliciesFor(version, ctx.capabilities as CapabilitiesFile); } catch { return null; }
}

/** The device policies in force on this machine, read where `enterprisePolicies.locations.<os>.read` says. */
export function readVscodeDevicePolicies(ctx: DoctorContext, record: VscodeEnterprisePolicies): DevicePolicies {
  const os = ctx.platform.os;
  // The record names Windows `windows`; the path table names it `win32`.
  const loc = record.locations[os === 'win32' ? 'windows' : os];
  if (!loc || !loc.read) return { state: 'unreadable', reason: `capabilities.json records nowhere doctor reads VS Code's device policies on ${os}` };
  // The registry, HKLM then HKCU, each value as VS Code reads it.
  if (loc.kind === 'registry') {
    const keys = loc.read.registry ?? [];
    if (!ctx.registry) return { state: 'unreadable', reason: 'the registry could not be read here (the Windows platform layer did not load)' };
    const sources: DevicePolicySource[] = [];
    const errors: string[] = [];
    for (const k of keys) {
      const where = `${k.hive}\\${k.key}`;
      let names: string[] | null;
      try { names = ctx.registry.names(k.hive, k.key); } catch (e) { errors.push(`cannot read ${where} (${(e as Error).message})`); continue; }
      if (names === null) continue;
      const doc: Record<string, unknown> = {};
      for (const n of names) { try { const v = ctx.registry.get(k.hive, k.key, n); if (v !== null) doc[n] = v; } catch (e) { errors.push(`cannot read ${where} ${n} (${(e as Error).message})`); } }
      sources.push({ path: where, doc, mtimeMs: null });
    }
    return { state: 'read', location: loc, files: keys.map((k) => `${k.hive}\\${k.key}`), sources, errors };
  }
  const account = ctx.hookConfig().account.name;
  const files = loc.read.files.flatMap((f) => (f.includes('{{account}}') ? (account ? [f.replace('{{account}}', account)] : []) : [f]));
  const sources: DevicePolicySource[] = [];
  const errors: string[] = [];
  for (const f of files) {
    const at = ctx.systemPath(f);
    try { ctx.fs.lstat(at); } catch (e) {
      if (!missing(e)) errors.push(`cannot read ${f} (${errCode(e) || 'error'})`);
      continue;
    }
    let mtimeMs: number | null = null;
    try { mtimeMs = ctx.fs.mtimeMs ? ctx.fs.mtimeMs(at) : null; } catch { mtimeMs = null; }
    let parsed: unknown = null;
    if (loc.kind === 'file') {
      try { parsed = JSON.parse(ctx.fs.readFile(at)); } catch (e) {
        errors.push(`${f} ${e instanceof SyntaxError ? 'is not valid JSON, so VS Code applies no policy from it' : `cannot be read (${errCode(e) || 'error'})`}`);
        continue;
      }
      if (!isObject(parsed)) { errors.push(`${f} is not a JSON object, so VS Code applies no policy from it`); continue; }
    } else if (loc.kind === 'configuration-profile') {
      let r: { status: number | null; stdout: string; stderr: string };
      try { r = ctx.exec('/usr/bin/plutil', ['-convert', 'json', '-o', '-', at], { timeoutMs: 5_000, env: { PATH: '/usr/bin:/bin' } }); } catch (e) {
        errors.push(`cannot run plutil on ${f} (${(e as Error).message})`);
        continue;
      }
      try { parsed = r.status === 0 ? JSON.parse(r.stdout) : null; } catch { parsed = null; }
      if (!isObject(parsed)) { errors.push(`${f} could not be read as a property list (plutil: ${(r.stderr || r.stdout).trim().slice(0, 200) || `exit ${r.status}`})`); continue; }
    } else {
      return { state: 'unreadable', reason: `doctor does not read ${loc.kind} policies from files` };
    }
    sources.push({ path: f, doc: parsed, mtimeMs });
  }
  return { state: 'read', location: loc, files, sources, errors };
}

/** A policy's value in one source, decoded with the location's encoding: the value VS Code applies, or why it applies none. */
export type DecodedPolicy = { ok: true; value: unknown } | { ok: false; why: string };

export function decodePolicyValue(raw: unknown, policy: Pick<VscodeEnterprisePolicy, 'name' | 'valueType'>, loc: VscodePolicyLocation): DecodedPolicy {
  if (policy.valueType === 'unverified') return { ok: true, value: raw };
  if (loc.kind === 'file') return { ok: true, value: raw };
  const type = policy.valueType;
  const enc = type === 'boolean' || type === 'object' || type === 'array' ? loc.valueEncoding?.[type] : undefined;
  if (enc === 'plist-boolean') return typeof raw === 'boolean' ? { ok: true, value: raw } : { ok: false, why: `${policy.name} is not a boolean there, and VS Code reads a boolean policy only as one` };
  // The registry, as vscode-policy-watcher reads it (BooleanPolicy.cc, StringPolicy.cc).
  if (enc === 'reg-dword') {
    const r = raw as RegValue | null;
    return r && r.type === 'REG_DWORD' ? { ok: true, value: r.data !== 0 } : { ok: false, why: `${policy.name} is not a REG_DWORD there, and VS Code reads a boolean policy only as one` };
  }
  if (enc === 'reg-multi-sz-json') {
    const s = regString(raw as RegValue | null);
    if (s === null) return { ok: false, why: `${policy.name} is not a REG_SZ or REG_MULTI_SZ there: VS Code reads an ${policy.valueType} policy only as a string holding JSON` };
    try { return { ok: true, value: JSON.parse(s) }; } catch { return { ok: false, why: `${policy.name} is a string that is not JSON, so VS Code applies no value` }; }
  }
  if (enc === 'plist-string-json') {
    if (typeof raw !== 'string') return { ok: false, why: `${policy.name} is not a string there: VS Code reads an ${policy.valueType} policy on macOS only as a string holding JSON` };
    try { return { ok: true, value: JSON.parse(raw) }; } catch { return { ok: false, why: `${policy.name} is a string that is not JSON, so VS Code applies no value` }; }
  }
  return { ok: false, why: `capabilities.json records no ${policy.valueType} encoding for ${loc.kind} locations` };
}

/** `have` holds every key of `want` at its value (an object), or equals it (anything else). */
export function holdsPolicyValue(have: unknown, want: unknown): boolean {
  if (isObject(want)) return isObject(have) && Object.entries(want).every(([k, v]) => jsonEqual(have[k], v));
  return jsonEqual(have, want);
}

/** One policy across the sources that set it. */
export interface PolicyReading {
  name: string;
  /** Each source that sets it, with its decoded value. */
  set: Array<{ path: string; decoded: DecodedPolicy; raw: unknown }>;
}

export function readPolicy(p: DevicePolicies, policy: Pick<VscodeEnterprisePolicy, 'name' | 'valueType'>): PolicyReading {
  if (p.state !== 'read') return { name: policy.name, set: [] };
  const set = p.sources.filter((s) => Object.prototype.hasOwnProperty.call(s.doc, policy.name)).map((s) => ({ path: s.path, raw: s.doc[policy.name], decoded: decodePolicyValue(s.doc[policy.name], policy, p.location) }));
  return { name: policy.name, set };
}

/** In force at `want`: set by at least one source, and every source that sets it applies a value holding `want`. */
export function policyInForce(r: PolicyReading, want: unknown): boolean {
  return r.set.length > 0 && r.set.every((s) => s.decoded.ok && holdsPolicyValue(s.decoded.value, want));
}

/** Set to true by any source (decoded), for a boolean switch such as ChatAllowManagedHooksOnly. */
export function policySetTrue(r: PolicyReading): boolean {
  return r.set.some((s) => s.decoded.ok && s.decoded.value === true);
}

// ------------------------------------------------------------------ options

/** The coverage options the managed installer kept for this machine's workspace and pinned host, or why there are none. */
export type KeptCoverage = { state: 'kept'; options: VscodeCoverageOptions } | { state: 'none'; reason: string };

export function keptVscodeCoverage(ctx: DoctorContext): KeptCoverage {
  const cfg = ctx.hookConfig().result;
  let text: string;
  try { text = ctx.fs.readFile(ctx.systemPath(VSCODE_COVERAGE_STATE_PATH)); } catch (e) {
    return { state: 'none', reason: missing(e) ? `the managed installer has kept no workspace options (${VSCODE_COVERAGE_STATE_PATH})` : `${VSCODE_COVERAGE_STATE_PATH} cannot be read (${errCode(e) || 'error'})` };
  }
  let doc: unknown;
  try { doc = JSON.parse(text); } catch { return { state: 'none', reason: `${VSCODE_COVERAGE_STATE_PATH} is not valid JSON` }; }
  if (!isObject(doc) || doc.version !== 1) return { state: 'none', reason: `${VSCODE_COVERAGE_STATE_PATH} is not a file this build reads` };
  if (cfg.ok && (doc.tenant !== cfg.config.tenant || doc.pinnedHost !== cfg.config.pinnedHost)) return { state: 'none', reason: `${VSCODE_COVERAGE_STATE_PATH} is for another workspace or host than this machine's hook configuration` };
  const options = parseVscodeBlock(doc, typeof doc.receivedAt === 'string' ? doc.receivedAt : '');
  return options ? { state: 'kept', options } : { state: 'none', reason: `${VSCODE_COVERAGE_STATE_PATH} holds no options` };
}

// -------------------------------------------------------------- escape hatch

/** Where the escape hatch was found set, and where doctor looked. */
export interface EscapeHatchReading {
  key: string;
  /** The device-policy form's name, when `enterprisePolicies` records one. */
  policyName: string | null;
  /** Each place it is set (to anything but false), with the value. */
  set: Array<{ where: string; path: string; value: unknown; note?: string }>;
  /** Each place doctor read, in words. */
  looked: string[];
}

/** The key in a settings document: the dotted key itself, or the nested path it names. */
function settingIn(doc: JsonObject, key: string): unknown {
  if (Object.prototype.hasOwnProperty.call(doc, key)) return doc[key];
  let at: unknown = doc;
  for (const k of key.split('.')) {
    if (!isObject(at) || !Object.prototype.hasOwnProperty.call(at, k)) return undefined;
    at = at[k];
  }
  return at;
}

export function readEscapeHatch(ctx: DoctorContext, record: VscodeEnterprisePolicies, policies: DevicePolicies): EscapeHatchReading {
  const key = record.copilotManagedSettings.escapeHatch.key;
  const policy = record.policies.find((p) => p.role === 'escape-hatch') ?? null;
  const out: EscapeHatchReading = { key, policyName: policy?.name ?? null, set: [], looked: [] };
  const isSet = (v: unknown) => v !== undefined && v !== null && v !== false;
  if (policy) {
    if (policies.state === 'read') {
      out.looked.push(`the device policy ${policy.name} (${policies.files.join(', ')})`);
      for (const s of readPolicy(policies, policy).set) if (isSet(s.raw)) out.set.push({ where: `the device policy ${policy.name}`, path: s.path, value: s.raw });
    } else out.looked.push(`not the device policy ${policy.name} (${policies.reason})`);
  }
  const ms = copilotManagedSettings(ctx);
  if (ms) {
    out.looked.push(`the Copilot managed-settings file (${ms.file})`);
    const f = readJsonFile(ctx, ctx.systemPath(ms.file));
    if (f.state === 'ok') { const v = settingIn(f.doc, key); if (isSet(v)) out.set.push({ where: 'the Copilot managed-settings file', path: ms.file, value: v }); }
  }
  let user: string | null = null;
  try { user = resolveConfigFile(ctx.platform, 'copilot-cli.settings.user', ctx.paths); } catch { user = null; }
  if (user) {
    out.looked.push(`Copilot's user settings (${user})`);
    const f = readJsonFile(ctx, user);
    if (f.state === 'ok') {
      const v = settingIn(f.doc, key);
      if (isSet(v)) out.set.push({ where: 'Copilot\'s user settings', path: user, value: v, note: 'GitHub ranks user settings below every managed source, and no page says whether VS Code reads this key there' });
    }
  }
  return out;
}

/** The latest change time of these files (machine-wide paths are read under the test root), or null when one cannot be read. */
export function latestChange(ctx: DoctorContext, files: readonly string[], opts: { system: boolean }): number | null {
  if (!ctx.fs.mtimeMs) return null;
  let latest = 0;
  for (const f of files) {
    try { latest = Math.max(latest, ctx.fs.mtimeMs(opts.system ? ctx.systemPath(f) : f)); } catch { return null; }
  }
  return latest;
}
