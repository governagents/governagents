/**
 * Lays the Govern Agents VS Code agent plugin down as a `file:///` marketplace at `/usr/local/lib/governagents/vscode-marketplace/`
 * (`VSCODE_MARKETPLACE_DIR`), beside the managed binary: the files `vscodePluginFiles` (`../../vscode/plugin.ts`) gives,
 * owned by root, directories 0755 and files 0644, nothing writable by group or others, so no account can change the
 * hook the plugin runs. The directory is ours as a whole: `apply` makes it hold exactly the plugin's files (an entry that
 * is not one of them is taken out), `verify` checks owner, modes and content against `vscodePluginFiles`, and `remove`
 * deletes that directory and nothing else.
 *
 * It writes only when the runtime table found VS Code on the machine (`options.vscode.presence`, from
 * `../../managed/vscode.ts`); otherwise its plan is empty and says so. The plan lists the device-policy values
 * `vscodePolicyValues` gives for the tenant's options and the installed VS Code. - **Linux**: it merges our keys (`linuxPolicyJson`, `../../vscode/policy-payloads.ts`) into `/etc/vscode/policy.json`,
 *     root-owned, 0644, a regular file, and keeps every other key. The first change backs the file up
 *     (`/etc/governagents/backups/copilot-vscode`), and the keys we set are recorded with what each held before
 *     (`owned.ownedKeys`): a key the organization had set differently is put back on `remove`, a key it already had at our
 *     value stays its own, and a key of ours the options no longer want (managedHooksOnly turned off) is taken out.
 *     `remove` takes out only our keys, and deletes the file only when we created it and nothing else is left. A file
 *     that is not JSON, a link or not a regular file is refused, and nothing is written.
 *   - **macOS**: no profile. Installing a configuration profile is the MDM's job: the notes say where to download the
 *     `com.microsoft.VSCode` profile (`--print-mdm vscode.macos-mobileconfig`, the console's Machines page), and doctor
 *     reports whether the policy is in force.
 *   Until the policies are in force, VS Code does not load the plugin. No output here states a tier: VS Code is T5 until
 * the plugin leg measures this plugin with these policies installed.
 *
 * Open source (`packages/cli`): no network, no tenant or database code.
 */
import { rmSync, unlinkSync } from 'node:fs';
import * as path from 'node:path';
import { VSCODE_COVERAGE_EFFECTS, VSCODE_COVERAGE_SETTING_OPTIONS, compareRuntimeVersions } from '@governagents/connectors';
import { vscodePluginFiles, vscodePolicyValues, type VscodePluginBuild, type VscodePolicyValues } from '../../vscode/plugin';
import { linuxPolicyJson } from '../../vscode/policy-payloads';
import { jsonEqual, parseJsonObject, serializeJson, sha256Of, unifiedDiff, WriterError, type JsonObject } from '../common';
import type { VerifyCheck } from '../types';
import {
  applyOwnedKeys,
  binaryChecks,
  directoryChain,
  jsonGet,
  MANAGED_DIR_MODE,
  MANAGED_FILE_MODE,
  managedStore,
  readSystemFile,
  recordOriginal,
  refuseUnsafeDirectories,
  restoreOwnedKey,
  ROOT,
  rootOwnedChain,
  sysPath,
  withManagedLock,
  writeSystemFile,
  type ManagedApplyResult,
  type ManagedCoverage,
  type ManagedPlan,
  type ManagedOwnedKey,
  type ManagedPlannedFile,
  type ManagedRemoveResult,
  type ManagedVerifyResult,
  type ManagedWriter,
  type ManagedWriterEnv,
} from './common';

const RUNTIME = 'copilot-vscode' as const;
export const VSCODE_MANAGED_LABEL = 'VS Code';

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');
const absent = (e: unknown) => errCode(e) === 'ENOENT' || errCode(e) === 'ENOTDIR';
const octal = (mode: number) => `0${(mode & 0o777).toString(8)}`;

/** The plugin for this run, or null when VS Code was not found (or the installer passed nothing). */
export function vscodeBuildFor(env: Pick<ManagedWriterEnv, 'binary' | 'options'>): VscodePluginBuild | null {
  const v = env.options?.vscode;
  if (!v || !v.presence.installed) return null;
  return vscodePluginFiles({ binaryPath: env.binary, version: v.pluginVersion });
}

/** The device-policy values for this run's options and VS Code. */
export function vscodePoliciesFor(env: Pick<ManagedWriterEnv, 'binary' | 'options'>): VscodePolicyValues | null {
  const v = env.options?.vscode;
  if (!v || !v.presence.installed) return null;
  const c = v.coverage;
  return vscodePolicyValues({ managedHooksOnly: c?.managedHooksOnly === true, controlledMcp: c?.controlledMcp === true, mcpUrl: c?.mcpUrl ?? null, binaryPath: env.binary }, v.presence.version);
}

/** The directories inside the marketplace the plugin's files need (relative, parents first). */
function innerDirs(b: VscodePluginBuild): string[] {
  const dirs = new Set<string>();
  for (const f of b.files) for (let d = path.posix.dirname(f.relative); d !== '.'; d = path.posix.dirname(d)) dirs.add(d);
  return [...dirs].sort((a, c) => a.split('/').length - c.split('/').length || a.localeCompare(c));
}

/** Every entry under the marketplace that is not one of the plugin's files or their directories (real paths); never follows a link. */
function strayEntries(env: ManagedWriterEnv, b: VscodePluginBuild): string[] {
  const keep = new Set<string>([...b.files.map((f) => f.relative), ...innerDirs(b)]);
  const out: string[] = [];
  const walk = (rel: string) => {
    const real = rel ? path.posix.join(b.marketplaceDir, rel) : b.marketplaceDir;
    let names: string[];
    try { names = env.fs.readdir(sysPath(env, real)); } catch { return; }
    for (const name of [...names].sort()) {
      const r = rel ? `${rel}/${name}` : name;
      const p = path.posix.join(b.marketplaceDir, r);
      if (!keep.has(r)) { out.push(p); continue; }
      let f;
      try { f = env.fs.lstat(sysPath(env, p)); } catch { continue; }
      if (f.isDirectory && !f.isSymlink) walk(r);
    }
  };
  try {
    const top = env.fs.lstat(sysPath(env, b.marketplaceDir));
    if (top.isDirectory && !top.isSymlink) walk('');
  } catch { /* not there yet */ }
  return out;
}

/** The marketplace directory itself: absent, or a real directory (a link or a file there is refused). */
function marketplaceState(env: ManagedWriterEnv, dir: string): 'absent' | 'directory' | 'other' {
  try {
    const f = env.fs.lstat(sysPath(env, dir));
    return f.isDirectory && !f.isSymlink ? 'directory' : 'other';
  } catch (e) {
    if (absent(e)) return 'absent';
    throw e;
  }
}

/** A file whose owner or mode is not what the writer leaves (root, 0644) is rewritten, so a repeat run repairs it. */
function factsWrong(env: ManagedWriterEnv, p: string): boolean {
  try {
    const f = env.fs.lstat(sysPath(env, p));
    return !f.isFile || f.isSymlink || f.uid !== ROOT || (f.mode & 0o777) !== MANAGED_FILE_MODE;
  } catch {
    return false;
  }
}



/** The planned `/etc/vscode/policy.json` (Linux), recognised by this id in `apply`. */
export const VSCODE_POLICY_FILE_ID = 'copilot-vscode.device-policy.linux';

/** The Linux policy file's path, as `capabilities.json` records it (`enterprisePolicies.locations.linux`). */
function policyFilePath(policies: VscodePolicyValues): string {
  const l = policies.locations.linux;
  if (!l || l.kind !== 'file') throw new WriterError('unsupported', `capabilities.json records no Linux policy file for VS Code (copilot-vscode ${policies.recordedFor})`);
  return l.path;
}

/**
 * Linux: our keys merged into `/etc/vscode/policy.json`, every other key kept, and keys of ours the options no longer
 * want taken out (what they replaced put back). Null off Linux, or when there is nothing of ours to write or take out.
 */
export function planVscodePolicyFile(env: ManagedWriterEnv, policies: VscodePolicyValues): { file: ManagedPlannedFile; notes: string[] } | null {
  if (env.platform.os !== 'linux') return null;
  const linux = linuxPolicyJson(policies);
  const p = policyFilePath(policies);
  const prev = managedStore(env, RUNTIME).load().entries[p]?.owned.ownedKeys ?? [];
  const cur = readSystemFile(env, p);
  if (Object.keys(linux.policies).length === 0 && prev.length === 0) return null;
  const doc: JsonObject = cur.text === null ? {} : parseJsonObject(cur.text, p);
  const before = structuredClone(doc);
  const named = new Set(Object.keys(linux.policies));
  const wanted: ManagedOwnedKey[] = [
    ...Object.entries(linux.policies).map(([key, value]) => ({ key, value: value as JsonObject[string] })),
    ...prev.filter((r) => !named.has(r.key)).map((r) => ({ key: r.key, remove: true as const })),
  ];
  const ownedKeys = applyOwnedKeys(doc, wanted, prev);
  const contentChanged = cur.text === null || !jsonEqual(before, doc);
  const changed = contentChanged || factsWrong(env, p);
  const after = contentChanged ? serializeJson(doc, cur.text) : cur.text!;
  const notes: string[] = [];
  const loc = policies.locations.linux!;
  notes.push(`${p} gets ${[...named].join(', ') || 'no key of ours'} (root, ${octal(MANAGED_FILE_MODE)}; every other key in it is kept, and the first change is backed up)`);
  for (const r of ownedKeys) if (r.existed && !jsonEqual(r.original, r.value)) notes.push(`${p}: ${r.key} was ${JSON.stringify(r.original)}, set by your organization; it is set to ${JSON.stringify(r.value)} and put back if the managed install is removed`);
  for (const r of prev) if (!named.has(r.key) && jsonEqual(jsonGet(before, r.key), r.value)) notes.push(`${p}: ${r.key} is taken out, because the workspace's options no longer set it${r.existed ? ` (its earlier value ${JSON.stringify(r.original)} is put back)` : ''}`);
  for (const w of linux.withheld) notes.push(`${w.name} is not written to ${p}: ${w.reason}`);
  const v = policies.vscodeVersion;
  if (loc.minimumVersion && v && compareRuntimeVersions(v, loc.minimumVersion) < 0) notes.push(`VS Code ${v} reads ${p} only from ${loc.minimumVersion} on: until it is updated, nothing force-enables the plugin on this machine`);
  else if (loc.minimumVersion && !v) notes.push(`VS Code reads ${p} from ${loc.minimumVersion} on; the installed version could not be read`);
  if (!contentChanged && changed) notes.push(`${p} is rewritten with the same keys, owned by root and ${octal(MANAGED_FILE_MODE)}, because its owner or mode let someone else change it or kept VS Code from reading it`);
  return { file: { id: VSCODE_POLICY_FILE_ID, path: p, roles: ['settings'], before: cur.text, after, changed, diff: contentChanged ? unifiedDiff(cur.text, after, p) : '', commands: [], replaced: [], denyRules: { owned: [], added: [], dropped: [] }, settings: [], ...(ownedKeys.length ? { ownedKeys } : {}) }, notes };
}

/** `verify`'s checks for `/etc/vscode/policy.json` (Linux): present, root's and readable, and every key of ours at its value. */
function policyFileChecks(env: ManagedWriterEnv, policies: VscodePolicyValues): VerifyCheck[] {
  const linux = linuxPolicyJson(policies);
  const p = policyFilePath(policies);
  const o = rootOwnedChain(env, p);
  if (o.missing) return [{ id: 'policy-file', ok: Object.keys(linux.policies).length === 0, detail: `${p} does not exist: VS Code does not force-enable the Govern Agents plugin on this machine (run governagents install --managed again)`, path: p }];
  const checks: VerifyCheck[] = [];
  let mode = 0;
  try { mode = env.fs.lstat(sysPath(env, p)).mode; } catch { mode = 0; }
  const problem = o.problems[0];
  checks.push({ id: 'policy-owner', ok: !problem && (mode & 0o004) !== 0, detail: problem ? `${problem.path} is ${problem.problem}, so a user could change VS Code's policies (${problem.fix})` : (mode & 0o004) === 0 ? `${p} is mode ${octal(mode)}: VS Code cannot read it (sudo chmod ${octal(MANAGED_FILE_MODE)} ${p})` : `${p} and every directory above it are owned by root and not writable by group or others`, path: problem?.path ?? p });
  let doc: JsonObject;
  try { doc = parseJsonObject(readSystemFile(env, p).text ?? '', p); } catch (e) { checks.push({ id: 'policy-file', ok: false, detail: `${(e as Error).message}: VS Code applies no policy from it`, path: p }); return checks; }
  for (const [name, value] of Object.entries(linux.policies)) {
    const have = jsonGet(doc, name);
    checks.push({ id: `policy:${name}`, ok: jsonEqual(have, value), detail: jsonEqual(have, value) ? `${name} is ${JSON.stringify(value)}` : `${p} sets ${name} to ${have === undefined ? 'nothing' : JSON.stringify(have)}; the managed install needs ${JSON.stringify(value)}`, path: p });
  }
  return checks;
}

/** The plan's notes: the plugin, the policy values, the options' effects, and the limits. */
export function vscodePlanNotes(env: ManagedWriterEnv, b: VscodePluginBuild, policies: VscodePolicyValues): string[] {
  const v = env.options!.vscode!;
  const c = v.coverage;
  const notes: string[] = [];
  notes.push(`the Govern Agents VS Code plugin ${b.pluginId} is laid down as a file:/// marketplace at ${b.marketplaceDir} (${b.marketplaceUri}); its hooks run ${b.commands.map((x) => `${x.event}: ${x.command}`).join('; ')}`);
  if (!b.sessionStart.included) notes.push(b.sessionStart.reason);
  notes.push(c ? `the workspace's VS Code coverage options, as POST /fleet/enroll answered them${c.receivedAt ? ` at ${c.receivedAt}` : ''}: managedHooksOnly ${c.managedHooksOnly ? 'on' : 'off'}, controlledMcp ${c.controlledMcp ? 'on' : 'off'}, copilotCoverage ${c.copilotCoverage ? 'on' : 'off'} (a change reaches this machine on a run that enrolls an account)` : 'no enrollment answer has carried the workspace\'s VS Code coverage options yet, so the defaults apply (managedHooksOnly off, controlledMcp off, copilotCoverage off)');
  // copilotCoverage's effects are printed once, with the Copilot managed-settings file it writes (writers/managed/copilot.ts).
  for (const o of VSCODE_COVERAGE_SETTING_OPTIONS) if (o !== 'copilotCoverage' && c?.[o]) notes.push(`${VSCODE_COVERAGE_EFFECTS[o].label} is on: ${VSCODE_COVERAGE_EFFECTS[o].effects.join(' ')}`);
  notes.push(`the VS Code device policies that force-enable the plugin (VS Code ${policies.vscodeVersion ?? 'version unknown'}; names and values from capabilities.json, recorded for ${policies.recordedFor}): ${policies.values.map((x) => `${x.name} = ${JSON.stringify(x.value)}`).join(', ')}`);
  for (const w of policies.withheld) notes.push(`${w.name} (${w.from}) gets no value: ${w.reason}`);
  notes.push(...policies.notes);
  notes.push(env.platform.os === 'linux'
    ? `these device policies are written to ${policies.locations.linux?.path ?? '/etc/vscode/policy.json'} on this machine (below); VS Code loads the plugin once they are in force`
    : env.platform.os === 'darwin'
      ? `on macOS this install writes no VS Code device policy: installing a configuration profile is your MDM's job. Download the ${policies.locations.darwin?.path ?? 'com.microsoft.VSCode'} profile from the console (Agents, Machines, Files for device management) or print it with governagents install --managed --print-mdm vscode.macos-mobileconfig --tenant <workspace>, deploy it with your MDM, and deploy it again whenever the workspace's options change; until it is installed, VS Code does not load the plugin, and governagents doctor reports whether the policy is in force`
      : 'this install writes no VS Code device policy on this OS: until the policies are in force, VS Code does not load the plugin');
  notes.push('ChatAllowManagedHooksOnly is set only when the workspace turns managedHooksOnly on, because it stops every other hook the customer uses');
  notes.push('Tier: T5 for VS Code, as for a user install, until the plugin leg measures this plugin; nothing here claims more. Whether VS Code reads this marketplace as laid down (a directory, not a git repository) is part of that measurement');
  notes.push('an account that also has the Copilot user hook file (~/.copilot/hooks/governagents.json) runs both hooks in the Local harness, so one VS Code call is checked twice (the installer does not edit a user\'s files)');
  return notes;
}

export function managedVscodeWriter(env: ManagedWriterEnv): ManagedWriter {
  const coverage = (b: VscodePluginBuild | null): ManagedCoverage => (b
    ? { state: 'covered', detail: env.platform.os === 'linux'
      ? `${b.marketplaceDir} holds the Govern Agents plugin for every account on this machine, and /etc/vscode/policy.json force-enables it (VS Code reads that file from 1.106 on)`
      : `${b.marketplaceDir} holds the Govern Agents plugin for every account on this machine; VS Code loads it only once your MDM installs the com.microsoft.VSCode profile that force-enables it` }
    : { state: 'covered', detail: 'VS Code is not installed on this machine: nothing to cover' });

  const plan = async (): Promise<ManagedPlan> => {
    const b = vscodeBuildFor(env);
    if (!b) {
      const p = env.options?.vscode?.presence;
      return { runtime: RUNTIME, mode: 'managed', binary: env.binary, files: [], changed: false, notes: [`VS Code is not installed on this machine (the runtime table found no code binary, app or VS Code settings directory${p?.notes.length ? `; ${p.notes.join('; ')}` : ''}): no plugin is written`], coverage: coverage(null) };
    }
    if (marketplaceState(env, b.marketplaceDir) === 'other') throw new WriterError('not-regular', `${b.marketplaceDir} is not a directory (a link or a file); move it aside, then run governagents install --managed again`);
    const files: ManagedPlannedFile[] = b.files.map((f) => {
      const cur = readSystemFile(env, f.path);
      const changed = cur.text !== f.text || factsWrong(env, f.path);
      return { id: `copilot-vscode.plugin:${f.relative}`, path: f.path, roles: [f.role === 'hooks' ? 'hooks' : 'settings'], before: cur.text, after: f.text, changed, diff: cur.text === f.text ? '' : unifiedDiff(cur.text, f.text, f.path), commands: f.role === 'hooks' ? b.commands.map((x) => x.command) : [], replaced: [], denyRules: { owned: [], added: [], dropped: [] }, settings: [] };
    });
    const stray = strayEntries(env, b);
    const policies = vscodePoliciesFor(env)!;
    const notes = vscodePlanNotes(env, b, policies);
    if (stray.length) notes.push(`takes out ${stray.length} entr${stray.length === 1 ? 'y' : 'ies'} in ${b.marketplaceDir} that ${stray.length === 1 ? 'is' : 'are'} not the plugin's: ${stray.join(', ')}`);
    // On Linux the device policies go into /etc/vscode/policy.json, after the plugin they name.
    const policyFile = planVscodePolicyFile(env, policies);
    if (policyFile) { files.push(policyFile.file); notes.push(...policyFile.notes); }
    return { runtime: RUNTIME, mode: 'managed', binary: env.binary, files, changed: files.some((f) => f.changed) || stray.length > 0, notes, coverage: coverage(b) };
  };

  const apply = (p: ManagedPlan): Promise<ManagedApplyResult> => withManagedLock(env, RUNTIME, () => {
    if (p.runtime !== RUNTIME || p.mode !== 'managed') throw new WriterError('conflict', `this plan is for ${p.runtime} ${p.mode}, not ${RUNTIME} managed`);
    if (p.binary !== env.binary) throw new WriterError('conflict', `the plan names ${p.binary}, not ${env.binary}`);
    const result: ManagedApplyResult = { runtime: RUNTIME, mode: 'managed', written: [], unchanged: [], backups: [] };
    const b = vscodeBuildFor(env);
    if (!b || p.files.length === 0) return result;
    for (const f of p.files) {
      const cur = readSystemFile(env, f.path);
      if (cur.text !== f.before) throw new WriterError('conflict', `${f.path} changed since the plan was made; run the command again`);
    }
    // Every directory is checked before the first change, so a refused one leaves the marketplace as it was.
    for (const f of p.files) refuseUnsafeDirectories(env, f.path);
    if (marketplaceState(env, b.marketplaceDir) === 'other') throw new WriterError('not-regular', `${b.marketplaceDir} is not a directory; nothing was written`);
    for (const stray of strayEntries(env, b)) {
      const at = sysPath(env, stray);
      const f = env.fs.lstat(at);
      if (f.isDirectory && !f.isSymlink) rmSync(at, { recursive: true, force: true });
      else unlinkSync(at);
    }
    for (const f of p.files) {
      if (!f.changed) { result.unchanged.push(f.path); continue; }
      if (f.id === VSCODE_POLICY_FILE_ID) { applyPolicyFile(f, result); continue; }
      writeSystemFile(env, f.path, f.after);
      result.written.push(f.path);
    }
    return result;
  });

  /** `/etc/vscode/policy.json`, with its original backed up and our keys recorded before the write. */
  const applyPolicyFile = (f: ManagedPlannedFile, result: ManagedApplyResult): void => {
    const st = managedStore(env, RUNTIME);
    const index = st.load();
    const cur = readSystemFile(env, f.path);
    const at = env.now?.() ?? new Date();
    const prevOwned = index.entries[f.path]?.owned.ownedKeys ?? [];
    let holdsOurs = false;
    if (cur.text !== null) { const doc = parseJsonObject(cur.text, f.path); holdsOurs = prevOwned.some((r) => jsonEqual(jsonGet(doc, r.key), r.value)); }
    const entry = recordOriginal(st, index, cur, RUNTIME, at, holdsOurs, result.backups);
    // A file we created that holds nothing any more goes, with its record.
    if (entry.original.sha256 === 'absent' && Object.keys(parseJsonObject(f.after, f.path)).length === 0) {
      if (cur.bytes !== null) unlinkSync(sysPath(env, f.path));
      delete index.entries[f.path];
      st.save(index);
      (result.deleted ??= []).push(f.path);
      return;
    }
    // Recorded before the write, so a crash after it still knows which keys are ours.
    entry.owned = { commands: [], denyRules: [], floorVersion: null, ...(f.ownedKeys?.length ? { ownedKeys: f.ownedKeys } : {}) };
    index.entries[f.path] = entry;
    st.save(index);
    writeSystemFile(env, f.path, f.after);
    entry.applied = { sha256: sha256Of(Buffer.from(f.after, 'utf8')), at: at.toISOString() };
    st.save(index);
    result.written.push(f.path);
  };

  /** Takes our keys out of `/etc/vscode/policy.json`, putting back what each replaced; the file goes only if we created it and it is empty. */
  const removePolicyFiles = (result: ManagedRemoveResult): void => {
    const st = managedStore(env, RUNTIME);
    const index = st.load();
    for (const entry of Object.values(index.entries).filter((e) => e.runtime === RUNTIME)) {
      const file = entry.path;
      const done = () => { delete index.entries[file]; st.save(index); };
      let cur;
      try { cur = readSystemFile(env, file); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); continue; }
      if (cur.text === null) { result.untouched.push(file); done(); continue; }
      let doc: JsonObject;
      try { doc = parseJsonObject(cur.text, file); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); continue; }
      let removed = 0;
      for (const rec of entry.owned.ownedKeys ?? []) {
        if (!jsonEqual(jsonGet(doc, rec.key), rec.value)) continue;
        restoreOwnedKey(doc, rec);
        removed += 1;
      }
      if (removed === 0) { result.untouched.push(file); done(); continue; }
      if (entry.original.sha256 === 'absent' && Object.keys(doc).length === 0) { unlinkSync(sysPath(env, file)); result.deleted.push(file); done(); continue; }
      // The original bytes, when what is left is exactly what the file held before our first write.
      let original: Buffer | null = null;
      try {
        const bytes = entry.original.backup ? st.store.readCopy(entry.original.backup) : null;
        original = bytes && sha256Of(bytes) === entry.original.sha256 && jsonEqual(parseJsonObject(bytes.toString('utf8'), file), doc) ? Buffer.from(bytes) : null;
      } catch { original = null; }
      if (original) { writeSystemFile(env, file, original); result.restored.push(file); done(); continue; }
      writeSystemFile(env, file, serializeJson(doc, cur.text));
      result.edited.push(file);
      done();
    }
  };

  const remove = (): Promise<ManagedRemoveResult> => withManagedLock(env, RUNTIME, () => {
    const dir = vscodePluginFiles({ binaryPath: env.binary, version: env.options?.vscode?.pluginVersion ?? '0' }).marketplaceDir;
    const result: ManagedRemoveResult = { runtime: RUNTIME, mode: 'managed', restored: [], deleted: [], edited: [], untouched: [], skipped: [] };
    // Our keys out of /etc/vscode/policy.json first, so VS Code never names a plugin that is gone.
    removePolicyFiles(result);
    let f;
    try { f = env.fs.lstat(sysPath(env, dir)); } catch (e) {
      if (absent(e)) { result.untouched.push(dir); return result; }
      result.skipped.push({ path: dir, reason: (e as Error).message });
      return result;
    }
    // Only that directory: a link there goes as a link, never what it points at.
    if (f.isSymlink || !f.isDirectory) unlinkSync(sysPath(env, dir));
    else rmSync(sysPath(env, dir), { recursive: true, force: true });
    result.deleted.push(dir);
    return result;
  });

  const verify = async (): Promise<ManagedVerifyResult> => {
    const b = vscodeBuildFor(env);
    if (!b) return { runtime: RUNTIME, mode: 'managed', ok: true, checks: [{ id: 'vscode', ok: true, detail: 'VS Code is not installed on this machine: no plugin to check' }], coverage: coverage(null) };
    const checks: VerifyCheck[] = [...binaryChecks(env)];
    const dir = b.marketplaceDir;
    const state = marketplaceState(env, dir);
    if (state !== 'directory') {
      checks.push({ id: 'marketplace', ok: false, detail: state === 'absent' ? `${dir} does not exist: VS Code has no Govern Agents plugin to load` : `${dir} is not a directory (a link or a file)`, path: dir });
      return { runtime: RUNTIME, mode: 'managed', ok: false, checks, coverage: coverage(b) };
    }
    // The marketplace, the directories in it and every directory above it: root's, not writable by group or others, readable by every account.
    const dirProblems = (d: string): string | null => {
      const f = env.fs.lstat(sysPath(env, d));
      if (!f.isDirectory || f.isSymlink) return `${d} is not a directory`;
      if (f.uid !== ROOT) return `${d} is owned by uid ${f.uid}, not root (sudo chown root ${d})`;
      if ((f.mode & 0o022) !== 0) return `${d} is mode ${octal(f.mode)}, writable by group or others (sudo chmod go-w ${d})`;
      if ((f.mode & 0o005) !== 0o005) return `${d} is mode ${octal(f.mode)}: the developer's VS Code cannot read the plugin (sudo chmod ${octal(MANAGED_DIR_MODE)} ${d})`;
      return null;
    };
    const above = directoryChain(env, path.posix.join(dir, 'x'));
    const dirs = [dir, ...innerDirs(b).map((d) => path.posix.join(dir, d))];
    const problems = [...above.map((x) => `${x.path} is ${x.problem} (${x.fix})`), ...dirs.flatMap((d) => { try { const x = dirProblems(d); return x ? [x] : []; } catch { return [`${d} is missing`]; } })];
    checks.push({ id: 'owner', ok: problems.length === 0, detail: problems.length === 0 ? `${dir} and every directory in it and above it are owned by root and not writable by group or others` : `${problems[0]}: a user could change the plugin's hooks, or VS Code cannot read them`, path: dir });
    for (const f of b.files) {
      const o = rootOwnedChain(env, f.path);
      if (o.missing) { checks.push({ id: `file:${f.relative}`, ok: false, detail: `${f.path} does not exist`, path: f.path }); continue; }
      const own = o.problems.find((x) => x.path === f.path);
      let mode = 0;
      try { mode = env.fs.lstat(sysPath(env, f.path)).mode; } catch { mode = 0; }
      let text: string | null = null;
      try { text = readSystemFile(env, f.path).text; } catch (e) { checks.push({ id: `file:${f.relative}`, ok: false, detail: (e as Error).message, path: f.path }); continue; }
      const detail = own ? `${f.path} is ${own.problem}: a user could change what VS Code runs (${own.fix})`
        : (mode & 0o004) === 0 ? `${f.path} is mode ${octal(mode)}: the developer's VS Code cannot read it (sudo chmod ${octal(MANAGED_FILE_MODE)} ${f.path})`
        : text !== f.text ? `${f.path} differs from the plugin this installer writes${f.role === 'hooks' ? ': its hooks are not Govern Agents\' as installed' : ''}`
        : null;
      checks.push({ id: `file:${f.relative}`, ok: detail === null, detail: detail ?? `${f.path} is the plugin's ${f.role === 'hooks' ? 'hooks file' : f.role === 'manifest' ? 'manifest' : 'marketplace manifest'}, owned by root, ${octal(mode)}`, path: f.path });
    }
    const stray = strayEntries(env, b);
    if (stray.length) checks.push({ id: 'stray', ok: false, detail: `${stray[0]} is in the marketplace but is not the plugin's: VS Code may read it (run governagents install --managed again to take it out)${stray.length > 1 ? `, and ${stray.length - 1} more` : ''}`, path: stray[0] });
    // On Linux the device policies that force-enable the plugin, in /etc/vscode/policy.json.
    if (env.platform.os === 'linux') checks.push(...policyFileChecks(env, vscodePoliciesFor(env)!));
    return { runtime: RUNTIME, mode: 'managed', ok: checks.every((c) => c.ok), checks, coverage: coverage(b) };
  };

  return { runtime: RUNTIME, mode: 'managed', plan, apply, remove, verify };
}
