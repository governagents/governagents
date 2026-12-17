/**
 * - **The plugin** (the `vscodePluginFiles`, its Windows form) is laid down as a `file:///` marketplace at
 *     `<ProgramFiles>\GovernAgents\vscode-marketplace\`, beside `governagents.exe` and under that folder's DACL. Its `hooks.json` commands name the quoted machine-wide
 *     `governagents.exe`. The folder is ours as a whole: an entry that is not one of the plugin's files is taken out.
 *   - **The policies**: `windowsRegistry(vscodePolicyValues(options, vscodeVersion))` unchanged, with the Windows
 *     marketplace URL and binary, written under `HKLM\Software\Policies\Microsoft\VSCode`, which a standard user
 *     cannot write: `ChatHooks` and `ChatPluginsEnabled` on, the plugin force-enabled (`ChatEnabledPlugins`) from our
 *     marketplace (`ChatExtraMarketplaces`). Names, types and data come from `capabilities.json` `enterprisePolicies`
 *     and its Windows `valueEncoding`: a boolean as `REG_DWORD` 1 or 0, an object as `REG_MULTI_SZ`
 *     holding its JSON. `ChatAllowManagedHooksOnly` is written only when the workspace opted in (`managedHooksOnly`),
 *     and a value of ours the options no longer want is taken out (what it replaced put back). Each value we set is
 *     recorded with what it was before (type and data, or absent) in `<ProgramData>\GovernAgents\backups\copilot-vscode\
 *     registry.json`, so `remove` puts back exactly what it replaced; a value an administrator changed since is left.
 *   - **No Copilot managed-settings file** on Windows, so no Agent Host route there.
 *
 * Until the policies are in force VS Code does not load the plugin. No output states a tier: the Windows row
 * (`vscode-windows`) is per 0.8 and not measured yet ("expected, unconfirmed").
 *
 * Open source (`packages/cli`): no network, no tenant or database code.
 */
import * as nodePath from 'node:path';
import { compareRuntimeVersions } from '@governagents/connectors';
import { regValueEqual, regValueText, keySddlProblem, type RegValue } from '../../platform/registry-windows';
import { vscodePluginFiles, vscodePolicyValues, type VscodePluginBuild, type VscodePolicyValues } from '../../vscode/plugin';
import { windowsRegistry, type VscodeWindowsRegistry } from '../../vscode/policy-payloads';
import { unifiedDiff, WriterError } from '../common';
import type { VerifyCheck } from '../types';
import {
  binaryChecks,
  managedStore,
  readSystemFile,
  refuseUnsafeDirectories,
  rootOwnedChain,
  withManagedLock,
  writeSystemFile,
  type ManagedApplyResult,
  type ManagedCoverage,
  type ManagedPlan,
  type ManagedPlannedFile,
  type ManagedRemoveResult,
  type ManagedStoreHandle,
  type ManagedVerifyResult,
  type ManagedWriter,
  type ManagedWriterEnv,
} from './common';
import { vscodePlanNotes, VSCODE_MANAGED_LABEL } from './vscode';

const W = nodePath.win32;
const RUNTIME = 'copilot-vscode' as const;
/** The planned registry change, recognised by this id in `apply`. */
export const VSCODE_REGISTRY_ID = 'copilot-vscode.device-policy.windows';

/** One registry value the managed install set, and what it replaced. */
export interface RegistryRecordEntry {
  hive: 'HKLM';
  key: string;
  name: string;
  value: RegValue;
  /** What the value was before our first write (null: it was not set). */
  original: RegValue | null;
}

/** `registry.json` beside the copilot-vscode backups. */
export interface RegistryRecord {
  version: 1;
  /** Whether the key existed before our first write (so `remove` deletes it once it is empty). */
  createdKey: boolean;
  values: RegistryRecordEntry[];
}

const recordPath = (st: ManagedStoreHandle) => W.join(st.store.dir, 'registry.json');

function loadRecord(st: ManagedStoreHandle): RegistryRecord | null {
  const b = st.store.fs.readFile(recordPath(st));
  if (b === null) return null;
  try {
    const v = JSON.parse(b.toString('utf8')) as RegistryRecord;
    return v?.version === 1 && Array.isArray(v.values) ? v : null;
  } catch { return null; }
}

function saveRecord(st: ManagedStoreHandle, rec: RegistryRecord): void {
  st.store.fs.ensurePrivateDir(st.store.dir);
  st.store.fs.atomicWrite(recordPath(st), `${JSON.stringify(rec, null, 2)}\n`);
}

/** The plugin a Windows managed install lays down, or null when VS Code was not found. */
export function vscodeWindowsBuildFor(env: Pick<ManagedWriterEnv, 'binary' | 'options' | 'windows'>): VscodePluginBuild | null {
  const v = env.options?.vscode;
  if (!v || !v.presence.installed || !env.windows) return null;
  return vscodePluginFiles({ binaryPath: env.binary, version: v.pluginVersion, windows: { programFiles: env.windows.roots.programFiles } });
}

/** The device-policy values for this run's options, naming the Windows marketplace and binary. */
export function vscodeWindowsPoliciesFor(env: Pick<ManagedWriterEnv, 'binary' | 'options'>, b: VscodePluginBuild): VscodePolicyValues {
  const v = env.options!.vscode!;
  const c = v.coverage;
  return vscodePolicyValues({ managedHooksOnly: c?.managedHooksOnly === true, controlledMcp: c?.controlledMcp === true, mcpUrl: c?.mcpUrl ?? null, binaryPath: env.binary, marketplaceUri: b.marketplaceUri }, v.presence.version);
}

const lineOf = (name: string, v: RegValue | null) => `${name} = ${regValueText(v)}`;

export function managedVscodeWindowsWriter(env: ManagedWriterEnv): ManagedWriter {
  const reg = () => {
    if (!env.windows) throw new WriterError('unsupported', 'the Windows VS Code writer needs the registry (the Windows managed install builds it)');
    return env.windows.registry;
  };
  const st = () => managedStore(env, RUNTIME);
  const coverage = (b: VscodePluginBuild | null, r: VscodeWindowsRegistry | null): ManagedCoverage => (b
    ? { state: 'covered', detail: `${b.marketplaceDir} holds the Govern Agents plugin for every account on this machine, and the policies under ${r ? `${r.hive}\\${r.key}` : 'HKLM\\Software\\Policies\\Microsoft\\VSCode'} force-enable it (VS Code reads them from ${r?.minimumVersion ?? '1.69'} on)` }
    : { state: 'covered', detail: 'VS Code is not installed on this machine: nothing to cover' });

  /** Every entry under the marketplace that is not one of the plugin's files or their folders; never follows a link. */
  const strays = (b: VscodePluginBuild): string[] => {
    const w = env.windows!;
    const keep = new Set(b.files.map((f) => f.path.toLowerCase()));
    for (const f of b.files) for (let d = W.dirname(f.path); d.toLowerCase() !== b.marketplaceDir.toLowerCase() && W.dirname(d) !== d; d = W.dirname(d)) keep.add(d.toLowerCase());
    const out: string[] = [];
    const walk = (dir: string) => {
      for (const name of [...w.list(dir)].sort()) {
        const p = W.join(dir, name);
        if (!keep.has(p.toLowerCase())) { out.push(p); continue; }
        if (w.kind(p) === 'dir') walk(p);
      }
    };
    if (w.kind(b.marketplaceDir) === 'dir') walk(b.marketplaceDir);
    return out;
  };

  /** The registry as it is and as this run wants it (our values, and ours to take out). */
  const registryPlan = (r: VscodeWindowsRegistry) => {
    const rec = loadRecord(st());
    const want = new Map(r.values.map((v) => [v.name, (v.type === 'REG_DWORD' ? { type: 'REG_DWORD', data: v.data as number } : { type: 'REG_MULTI_SZ', data: v.data as string[] }) as RegValue] as const));
    const names = [...new Set([...want.keys(), ...(rec?.values ?? []).map((x) => x.name)])].sort();
    const ops = names.map((name) => {
      const have = reg().get('HKLM', r.key, name);
      const ours = rec?.values.find((x) => x.name === name) ?? null;
      const target = want.get(name) ?? null;
      // A value of ours the options no longer want goes back to what it replaced, while it still holds ours.
      const next = target ?? (ours && regValueEqual(have, ours.value) ? ours.original : have);
      return { name, have, next, ours, wanted: target !== null };
    });
    return { rec, ops };
  };

  const plan = async (): Promise<ManagedPlan> => {
    const b = vscodeWindowsBuildFor(env);
    if (!b) {
      const p = env.options?.vscode?.presence;
      return { runtime: RUNTIME, mode: 'managed', binary: env.binary, files: [], changed: false, notes: [`VS Code is not installed on this machine (no system or per-user VS Code install and no VS Code settings folder in any profile${p?.notes.length ? `; ${p.notes.join('; ')}` : ''}): no plugin and no VS Code policy is written`], coverage: coverage(null, null) };
    }
    const files: ManagedPlannedFile[] = b.files.map((f) => {
      const cur = readSystemFile(env, f.path);
      const changed = cur.text !== f.text;
      return { id: `copilot-vscode.plugin:${f.relative}`, path: f.path, roles: [f.role === 'hooks' ? 'hooks' : 'settings'], before: cur.text, after: f.text, changed, diff: changed ? unifiedDiff(cur.text, f.text, f.path) : '', commands: f.role === 'hooks' ? b.commands.map((x) => x.command) : [], replaced: [], denyRules: { owned: [], added: [], dropped: [] }, settings: [] };
    });
    const policies = vscodeWindowsPoliciesFor(env, b);
    const r = windowsRegistry(policies);
    const { ops } = registryPlan(r);
    const before = ops.filter((o) => o.have !== null).map((o) => lineOf(o.name, o.have)).join('\n');
    const after = ops.filter((o) => o.next !== null).map((o) => lineOf(o.name, o.next)).join('\n');
    const regChanged = ops.some((o) => !regValueEqual(o.have, o.next));
    const where = `${r.hive}\\${r.key}`;
    files.push({ id: VSCODE_REGISTRY_ID, path: where, roles: ['settings'], before: before || null, after, changed: regChanged, diff: regChanged ? unifiedDiff(before || null, after, where) : '', commands: [], replaced: [], denyRules: { owned: [], added: [], dropped: [] }, settings: [] });
    // The notes, less the POSIX lines (where the policies go; the T5 line, which Windows has no row for).
    const notes = vscodePlanNotes(env, b, policies).filter((n) => !n.startsWith('this install writes no VS Code device policy') && !n.startsWith('on macOS') && !n.startsWith('these device policies are written to') && !n.startsWith('Tier: T5'));
    notes.push(`the VS Code device policies are written to ${where} (${r.values.map((v) => v.name).join(', ')}), typed as the vscode.admx types them; ${where} is writable by administrators only, and every value replaced is put back by governagents uninstall --managed`);
    for (const w of r.withheld) notes.push(`${w.name} is not written to ${where}: ${w.reason}`);
    for (const o of ops) if (o.have !== null && o.wanted && !o.ours && !regValueEqual(o.have, o.next)) notes.push(`${where}: ${o.name} was ${regValueText(o.have)}, set by your organization; it is set to ${regValueText(o.next)} and put back if the managed install is removed`);
    for (const o of ops) if (!o.wanted && o.ours && regValueEqual(o.have, o.ours.value)) notes.push(`${where}: ${o.name} is taken out, because the workspace's options no longer set it${o.ours.original ? ` (its earlier value ${regValueText(o.ours.original)} is put back)` : ''}`);
    if (r.minimumVersion && policies.vscodeVersion && compareRuntimeVersions(policies.vscodeVersion, r.minimumVersion) < 0) notes.push(`VS Code ${policies.vscodeVersion} reads ${where} only from ${r.minimumVersion} on: until it is updated, nothing force-enables the plugin on this machine`);
    notes.push('the Copilot managed-settings file is not written on Windows, so VS Code\'s Copilot Agent Host route and Copilot CLI\'s T2 floor are macOS and Linux only');
    notes.push('Tier: none claimed for VS Code on Windows (the vscode-windows row is per 0.8 and not measured yet: expected, unconfirmed)');
    const stray = strays(b);
    if (stray.length) notes.push(`takes out ${stray.length} entr${stray.length === 1 ? 'y' : 'ies'} in ${b.marketplaceDir} that ${stray.length === 1 ? 'is' : 'are'} not the plugin's: ${stray.join(', ')}`);
    return { runtime: RUNTIME, mode: 'managed', binary: env.binary, files, changed: files.some((f) => f.changed) || stray.length > 0, notes, coverage: coverage(b, r) };
  };

  const apply = (p: ManagedPlan): Promise<ManagedApplyResult> => withManagedLock(env, RUNTIME, () => {
    if (p.runtime !== RUNTIME || p.mode !== 'managed') throw new WriterError('conflict', `this plan is for ${p.runtime} ${p.mode}, not ${RUNTIME} managed`);
    if (p.binary !== env.binary) throw new WriterError('conflict', `the plan names ${p.binary}, not ${env.binary}`);
    const result: ManagedApplyResult = { runtime: RUNTIME, mode: 'managed', written: [], unchanged: [], backups: [] };
    const b = vscodeWindowsBuildFor(env);
    if (!b || p.files.length === 0) return result;
    const files = p.files.filter((f) => f.id !== VSCODE_REGISTRY_ID);
    for (const f of files) if (readSystemFile(env, f.path).text !== f.before) throw new WriterError('conflict', `${f.path} changed since the plan was made; run the command again`);
    // Every folder is secured before the first change (a link removed, a folder a user made re-secured).
    for (const f of files) refuseUnsafeDirectories(env, f.path);
    for (const s of strays(b)) env.windows!.removeTree(s);
    for (const f of files) {
      if (!f.changed) { result.unchanged.push(f.path); continue; }
      writeSystemFile(env, f.path, f.after);
      result.written.push(f.path);
    }
    // The policies, after the plugin they name.
    const r = windowsRegistry(vscodeWindowsPoliciesFor(env, b));
    const { rec, ops } = registryPlan(r);
    const where = `${r.hive}\\${r.key}`;
    if (!ops.some((o) => !regValueEqual(o.have, o.next))) { result.unchanged.push(where); return result; }
    const record: RegistryRecord = { version: 1, createdKey: rec ? rec.createdKey : reg().names('HKLM', r.key) === null, values: [] };
    for (const o of ops) {
      if (!o.wanted) continue;
      // Ours from before keeps its original; a value already at ours that we never set stays the organization's.
      if (o.ours) record.values.push({ ...o.ours, value: o.next! });
      else if (!regValueEqual(o.have, o.next)) record.values.push({ hive: 'HKLM', key: r.key, name: o.name, value: o.next!, original: o.have });
    }
    // Recorded before the writes, so a crash after them still knows what is ours.
    const store = st();
    saveRecord(store, { ...record, values: [...record.values, ...ops.filter((o) => !o.wanted && o.ours && !regValueEqual(o.have, o.next)).map((o) => o.ours!)] });
    for (const o of ops) {
      if (regValueEqual(o.have, o.next)) continue;
      if (o.next === null) reg().delete('HKLM', r.key, o.name);
      else reg().set('HKLM', r.key, o.name, o.next);
    }
    saveRecord(store, record);
    result.written.push(where);
    return result;
  });

  const remove = (): Promise<ManagedRemoveResult> => withManagedLock(env, RUNTIME, () => {
    const result: ManagedRemoveResult = { runtime: RUNTIME, mode: 'managed', restored: [], deleted: [], edited: [], untouched: [], skipped: [] };
    // The policies first, so VS Code never names a plugin that is gone.
    const store = st();
    const rec = loadRecord(store);
    if (rec) {
      const key = rec.values[0]?.key ?? 'Software\\Policies\\Microsoft\\VSCode';
      const where = `HKLM\\${key}`;
      const left: RegistryRecordEntry[] = [];
      let changed = 0;
      for (const v of rec.values) {
        const have = reg().get('HKLM', v.key, v.name);
        if (!regValueEqual(have, v.value)) { result.skipped.push({ path: `${where} (value ${v.name})`, reason: `it is ${regValueText(have)} now, not the ${regValueText(v.value)} the managed install set, so it was left as it is` }); continue; }
        try {
          if (v.original === null) reg().delete('HKLM', v.key, v.name);
          else reg().set('HKLM', v.key, v.name, v.original);
          changed += 1;
        } catch (e) { left.push(v); result.skipped.push({ path: `${where} (value ${v.name})`, reason: (e as Error).message }); }
      }
      if (rec.createdKey && left.length === 0) reg().deleteKeyIfEmpty('HKLM', key);
      if (left.length) saveRecord(store, { ...rec, values: left });
      else { try { store.store.fs.unlink(recordPath(store)); } catch { /* gone */ } }
      if (changed) result.restored.push(where);
      else if (!left.length && result.skipped.length === 0) result.untouched.push(where);
    }
    const programFiles = env.windows?.roots.programFiles;
    if (!programFiles) return result;
    const dir = vscodePluginFiles({ binaryPath: env.binary, version: env.options?.vscode?.pluginVersion ?? '0', windows: { programFiles } }).marketplaceDir;
    if (env.windows!.kind(dir) === 'missing') { result.untouched.push(dir); return result; }
    env.windows!.removeTree(dir);
    result.deleted.push(dir);
    return result;
  });

  const verify = async (): Promise<ManagedVerifyResult> => {
    const b = vscodeWindowsBuildFor(env);
    if (!b) return { runtime: RUNTIME, mode: 'managed', ok: true, checks: [{ id: 'vscode', ok: true, detail: 'VS Code is not installed on this machine: no plugin to check' }], coverage: coverage(null, null) };
    const checks: VerifyCheck[] = [...binaryChecks(env)];
    for (const f of b.files) {
      const o = rootOwnedChain(env, f.path);
      if (o.missing) { checks.push({ id: `file:${f.relative}`, ok: false, detail: `${f.path} does not exist: VS Code has no Govern Agents plugin to load`, path: f.path }); continue; }
      const text = readSystemFile(env, f.path).text;
      const detail = o.problems.length ? `${o.problems[0]!.path} is ${o.problems[0]!.problem}: a user could change what VS Code runs (${o.problems[0]!.fix})` : text !== f.text ? `${f.path} differs from the plugin this installer writes${f.role === 'hooks' ? ': its hooks are not Govern Agents\' as installed' : ''}` : null;
      checks.push({ id: `file:${f.relative}`, ok: detail === null, detail: detail ?? `${f.path} is the plugin's ${f.role === 'hooks' ? 'hooks file' : f.role === 'manifest' ? 'manifest' : 'marketplace manifest'}, and it and its folders pass the administrator-only check`, path: f.path });
    }
    const stray = strays(b);
    if (stray.length) checks.push({ id: 'stray', ok: false, detail: `${stray[0]} is in the marketplace but is not the plugin's: VS Code may read it (run governagents install --managed again to take it out)${stray.length > 1 ? `, and ${stray.length - 1} more` : ''}`, path: stray[0] });
    const r = windowsRegistry(vscodeWindowsPoliciesFor(env, b));
    const where = `${r.hive}\\${r.key}`;
    const keyProblem = keySddlProblem(reg().keySddl('HKLM', r.key), where);
    checks.push({ id: 'policy-key', ok: keyProblem === null, detail: keyProblem ? `${keyProblem}: a user could change VS Code's policies` : `${where} is writable by administrators only`, path: where });
    for (const v of r.values) {
      const want: RegValue = v.type === 'REG_DWORD' ? { type: 'REG_DWORD', data: v.data as number } : { type: 'REG_MULTI_SZ', data: v.data as string[] };
      const have = reg().get('HKLM', r.key, v.name);
      checks.push({ id: `policy:${v.name}`, ok: regValueEqual(have, want), detail: regValueEqual(have, want) ? `${v.name} is ${regValueText(want)}` : `${where} sets ${v.name} to ${regValueText(have)}; the managed install needs ${regValueText(want)}`, path: where });
    }
    return { runtime: RUNTIME, mode: 'managed', ok: checks.every((c) => c.ok), checks, coverage: coverage(b, r) };
  };

  return { runtime: RUNTIME, mode: 'managed', plan, apply, remove, verify };
}

export { VSCODE_MANAGED_LABEL };
