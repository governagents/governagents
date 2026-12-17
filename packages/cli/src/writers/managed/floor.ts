/**
 * The native rules a managed install writes for the critical tier, for the JSON writers (`./common.ts` `createManagedJsonWriter`):
 *
 *   - **Claude Code**: `permissions.deny` from `compileNativeFloor('claude-code')` in the drop-in itself, beside
 *     `allowManagedPermissionRulesOnly: true` (a settings key of the mode). The connector data names it
 *     (`hookInstall.managed.nativeFloor`, whose file is the hook file).
 *   - **Copilot CLI**: `permissions.deny` from `compileNativeFloor('copilot')` (2b.3) and
 *     `permissions.disableBypassPermissionsMode: "disable"` in the Copilot managed-settings file
 *     (`hookInstall.managed.managedSettings`), a file of its own that VS Code reads too. It is built always and written
 *     only when the install options carry the tenant's opt-in (`optIn.option`, `copilotCoverage`; puts it in the
 *     `POST /fleet/enroll` answer). Without the opt-in nothing is written there, and a floor an earlier run wrote is
 *     taken out (the file deleted when we created it and nothing else is left in it), so a tenant that opts out leaves
 *     no Copilot managed setting behind.
 *
 * The Copilot managed-settings file also carries, with the same opt-in, what the Copilot writer adds through
 * `floorExtras` (`./copilot.ts`): any Agent Host routing key `enterprisePolicies` records with a value (whole keys, as
 * the owned keys), and `allowedMcpServers` for a controlled-MCP tenant, merged entry by entry so an organization's
 * own allowlist in the file keeps its entries (`mergeListEntries`; ours recorded in `owned.listEntries`). An opt-out
 * and `remove` take out ours only.
 *
 * Codex's floor is TOML (`[rules] prefix_rules`, `deny_read`) and lives in `./codex.ts`.
 *
 * Only enforce-tier risks are compiled (`compileNativeFloor` reads the critical tier alone), so approvals still work.
 * A rule list is merged as the user writers merge theirs (`mergeDenyRules`): a rule already there that we did not write
 * stays the organization's; ours are recorded (`owned.denyRules`, `owned.floorVersion`) so `remove` takes out only ours.
 *
 * No network, no database (`pnpm lint:oss`).
 */
import { unlinkSync } from 'node:fs';
import type { HookInstallFile, HookInstallModeSpec, HookInstallValue } from '@governagents/connectors';
import { compileNativeFloor, isNativeFloorRuntime } from '@governagents/policy/floors';
import { denyRulesIn, jsonEqual, mergeDenyRules, parseJsonObject, removeDenyRules, serializeJson, unifiedDiff, WriterError, type JsonObject } from '../common';
import type { PlannedFile, VerifyCheck } from '../types';
import { applyOwnedKeys, jsonDelete, jsonGet, jsonSet, managedFilePath, readSystemFile, restoreOwnedKey, rootOwnedChain, sysPath, type ManagedIndex, type ManagedOwnedKey, type ManagedPlannedFile, type ManagedWriterEnv, type OwnedKeyRecord, type OwnedListRecord, type SettingRecord } from './common';

/** Where a mode's native floor goes, what it holds, and whether this run writes it. */
export interface ManagedFloorTarget {
  /** The file the rules go in: the hook file itself (Claude Code), or a file of their own (Copilot's managed-settings file). */
  file: HookInstallFile;
  /** Whether `file` is the mode's hook file. */
  inHookFile: boolean;
  /** The dotted key of the rule list. */
  key: string;
  rules: string[];
  catalogVersion: string;
  /** Fixed keys written beside the rules in a file of their own (the hook file's keys are the mode's `settings`). */
  settings: ReadonlyArray<{ key: string; value: HookInstallValue }>;
  /** False: built, not written, and anything of ours already there is taken out (the opt-in is off). */
  write: boolean;
  /** The opt-in that gates the write, when there is one. */
  optIn: { option: string; sharedWith: readonly string[]; why: string } | null;
  /** Floor specs the runtime could not express (none for Claude Code and Copilot). */
  skipped: string[];
  /** Whole keys a floor file of its own also carries (the Agent Host routing keys), or takes out (`remove: true`). */
  ownedKeys?: ManagedOwnedKey[];
  /** List keys whose entries are merged in beside the organization's (`allowedMcpServers`); empty entries take ours out. */
  lists?: ManagedListKey[];
}

/** One list key and the entries of ours it should hold this run. */
export interface ManagedListKey {
  key: string;
  entries: Array<JsonObject[string]>;
}

/** What a writer adds to a floor file of its own (`ManagedJsonWriterDefinition.floorExtras`). */
export type ManagedFloorExtras = Pick<ManagedFloorTarget, 'ownedKeys' | 'lists'>;

/**
 * Merges `want` into the list at `key`: entries of ours from before that are no longer wanted go, wanted ones
 * missing are appended, an equal entry the organization had stays theirs, and nothing else in the list is touched.
 * Creates the list only when there is an entry to add; a list we created that is left empty goes. Returns the record
 * the index keeps, or null when nothing of ours is in the list.
 */
export function mergeListEntries(doc: JsonObject, key: string, want: ReadonlyArray<JsonObject[string]>, prev: OwnedListRecord | undefined): OwnedListRecord | null {
  let list = jsonGet(doc, key);
  if (list !== undefined && !Array.isArray(list)) throw new WriterError('unparsable', `"${key}" is not a list`);
  const prevEntries = prev?.entries ?? [];
  let createdKey = prev?.createdKey ?? false;
  let createdParent = prev?.createdParent ?? false;
  if (list === undefined) {
    if (want.length === 0) return null;
    createdParent = jsonSet(doc, key, []);
    createdKey = true;
    list = jsonGet(doc, key);
  }
  const arr = list as Array<JsonObject[string]>;
  const wanted = (e: unknown) => want.some((w) => jsonEqual(w, e));
  const wasOurs = (e: unknown) => prevEntries.some((w) => jsonEqual(w, e));
  const kept = arr.filter((e) => !(wasOurs(e) && !wanted(e)));
  arr.splice(0, arr.length, ...kept);
  const owned: Array<JsonObject[string]> = [];
  for (const w of want) {
    if (arr.some((e) => jsonEqual(e, w))) { if (wasOurs(w)) owned.push(structuredClone(w)); continue; }
    arr.push(structuredClone(w));
    owned.push(structuredClone(w));
  }
  if (owned.length === 0) {
    if (createdKey && arr.length === 0) jsonDelete(doc, key, createdParent);
    return null;
  }
  return { key, entries: owned, createdKey, createdParent };
}

/** Takes our recorded entries out of a list; a list we created that is left empty goes. The count taken out. */
export function removeListEntries(doc: JsonObject, rec: OwnedListRecord): number {
  const list = jsonGet(doc, rec.key);
  if (!Array.isArray(list)) return 0;
  const before = list.length;
  const left = list.filter((e) => !rec.entries.some((w) => jsonEqual(w, e)));
  list.splice(0, list.length, ...left);
  const removed = before - left.length;
  if (removed > 0 && rec.createdKey && left.length === 0) jsonDelete(doc, rec.key, rec.createdParent);
  return removed;
}

/** What a plan says about the floor (`ManagedPlan.floor`). */
export interface ManagedFloorSummary {
  /** The real path of the file the rules go in. */
  file: string;
  catalogVersion: string;
  rules: number;
  written: boolean;
  optIn: { option: string; on: boolean } | null;
}

/** A planned floor file that apply deletes (a floor we created, taken out because the opt-in is off). */
export type FloorPlannedFile = ManagedPlannedFile & { deleteFile?: boolean };

/** The mode's floor target, or null when the mode has none (Cursor). */
export function managedFloorTarget(env: Pick<ManagedWriterEnv, 'options'>, spec: HookInstallModeSpec): ManagedFloorTarget | null {
  const compile = (compiler: string) => {
    if (!isNativeFloorRuntime(compiler)) throw new WriterError('unsupported', `no native floor compiler for ${compiler}`);
    // Machine-wide files carry no one account's home: the compilers named here write `~/` themselves (homeRules portable).
    return compileNativeFloor(compiler);
  };
  if (spec.nativeFloor) {
    const nf = spec.nativeFloor;
    if (nf.homeRules === 'absolute') throw new WriterError('unsupported', `${spec.file.id}: a machine-wide floor cannot carry one account's home directory`);
    const floor = compile(nf.compiler);
    return { file: nf.file, inHookFile: nf.file.id === spec.file.id, key: nf.key, rules: floor.rules.map((r) => r.rule), catalogVersion: floor.catalogVersion, settings: [], write: true, optIn: null, skipped: floor.skipped.map((x) => x.spec) };
  }
  if (spec.managedSettings) {
    const ms = spec.managedSettings;
    const floor = compile(ms.compiler);
    const on = (env.options as Record<string, unknown> | undefined)?.[ms.optIn.option] === true;
    return { file: ms.file, inHookFile: ms.file.id === spec.file.id, key: ms.denyKey, rules: floor.rules.map((r) => r.rule), catalogVersion: floor.catalogVersion, settings: ms.settings, write: on, optIn: ms.optIn, skipped: floor.skipped.map((x) => x.spec) };
  }
  return null;
}

/** The floor summary a plan carries. */
export function floorSummary(env: Pick<ManagedWriterEnv, 'platform'>, t: ManagedFloorTarget): ManagedFloorSummary {
  return { file: managedFilePath(env, t.file), catalogVersion: t.catalogVersion, rules: t.rules.length, written: t.write, optIn: t.optIn ? { option: t.optIn.option, on: t.write } : null };
}

/** The hook file's document with the floor merged in (Claude Code): the rules apply records owning, added and dropped. */
export function mergeFloorIntoHookDoc(doc: JsonObject, t: ManagedFloorTarget, previouslyOwned: readonly string[]): { doc: JsonObject; denyRules: PlannedFile['denyRules'] } {
  const d = mergeDenyRules(doc, t.key, t.rules, previouslyOwned);
  return { doc: d.doc, denyRules: { owned: d.owned, added: d.added, dropped: d.dropped } };
}

/** A list key with nothing left in it goes, and so does an object that leaves empty (`permissions: {}`). */
function pruneEmptyList(doc: JsonObject, key: string): void {
  const v = jsonGet(doc, key);
  if (Array.isArray(v) && v.length === 0) jsonDelete(doc, key, true);
}

/** Takes our recorded floor rules out of a document (for `remove`); the count taken out. */
export function removeFloorRules(doc: JsonObject, key: string, owned: readonly string[]): { doc: JsonObject; removed: number } {
  if (owned.length === 0) return { doc, removed: 0 };
  const r = removeDenyRules(doc, key, owned);
  if (r.removed.length) pruneEmptyList(r.doc, key);
  return { doc: r.doc, removed: r.removed.length };
}

const settingsOf = (doc: JsonObject, t: ManagedFloorTarget, prev: readonly SettingRecord[]): SettingRecord[] => {
  const out: SettingRecord[] = [];
  for (const s of t.settings) {
    const have = jsonGet(doc, s.key);
    if (have === s.value) {
      const rec = prev.find((r) => r.key === s.key && r.value === s.value);
      if (rec) out.push(rec);
      continue;
    }
    const createdTable = jsonSet(doc, s.key, s.value);
    out.push({ key: s.key, value: s.value, line: '', original: have === undefined ? null : JSON.stringify(have), originalValue: have === undefined ? null : have, createdTable });
  }
  return out;
};

/** The settings, rules, whole keys and list entries of ours taken out of a floor file's document; the count taken out. */
function stripOurs(doc: JsonObject, t: ManagedFloorTarget, owned: { denyRules: readonly string[]; settings?: readonly SettingRecord[]; ownedKeys?: readonly OwnedKeyRecord[]; listEntries?: readonly OwnedListRecord[] }): { doc: JsonObject; removed: number } {
  const r = removeFloorRules(doc, t.key, owned.denyRules);
  let removed = r.removed;
  const next = r.doc;
  // The list entries and whole keys first, then the fixed settings whose parent (`permissions`) they may share.
  for (const rec of owned.listEntries ?? []) removed += removeListEntries(next, rec);
  for (const rec of owned.ownedKeys ?? []) {
    if (!jsonEqual(jsonGet(next, rec.key), rec.value)) continue;
    restoreOwnedKey(next, rec);
    removed += 1;
  }
  for (const rec of owned.settings ?? []) {
    if (!jsonEqual(jsonGet(next, rec.key), rec.value)) continue;
    if (rec.original === null) jsonDelete(next, rec.key, rec.createdTable);
    else jsonSet(next, rec.key, rec.originalValue as JsonObject[string]);
    removed += 1;
  }
  return { doc: next, removed };
}

/**
 * The plan for a floor file of its own (Copilot's managed-settings file): our rules and keys merged in when the opt-in
 * is on; with it off, ours taken out of a file an earlier run wrote (deleted when we created it and it is left empty),
 * and nothing at all when we never wrote there. Null when there is nothing to do.
 */
export function planFloorFile(env: Pick<ManagedWriterEnv, 'root' | 'platform'>, t: ManagedFloorTarget, index: ManagedIndex): FloorPlannedFile | null {
  const p = managedFilePath(env, t.file);
  const entry = index.entries[p];
  // With the opt-in off and nothing of ours recorded there, the file is not ours to read at all.
  if (!t.write && !entry) return null;
  const cur = readSystemFile(env, p);
  const finish = (doc: JsonObject, roles: PlannedFile['roles'], denyRules: PlannedFile['denyRules'], settings: SettingRecord[], deleteFile = false, extras: { ownedKeys?: OwnedKeyRecord[]; listEntries?: OwnedListRecord[] } = {}): FloorPlannedFile => {
    const changed = deleteFile ? cur.text !== null : cur.text === null || !jsonEqual(parseJsonObject(cur.text, p), doc);
    const after = deleteFile ? '' : changed ? serializeJson(doc, cur.text) : cur.text!;
    return { id: t.file.id, path: p, roles, before: cur.text, after, changed, diff: changed && !deleteFile ? unifiedDiff(cur.text, after, p) : '', commands: [], replaced: [], denyRules, settings, ...(extras.ownedKeys?.length ? { ownedKeys: extras.ownedKeys } : {}), ...(extras.listEntries?.length ? { listEntries: extras.listEntries } : {}), ...(deleteFile ? { deleteFile: true } : {}) };
  };
  if (t.write) {
    const base: JsonObject = cur.text === null ? {} : parseJsonObject(cur.text, p);
    // The fixed keys first, so a parent object they create is theirs (remove then prunes it with them).
    const settings = settingsOf(base, t, entry?.owned.settings ?? []);
    const d = mergeFloorIntoHookDoc(base, t, entry?.owned.denyRules ?? []);
    // The writer's whole keys (Agent Host routing) and list entries (allowedMcpServers), beside the organization's.
    const ownedKeys = applyOwnedKeys(d.doc, t.ownedKeys ?? [], entry?.owned.ownedKeys ?? []);
    const listEntries: OwnedListRecord[] = [];
    for (const l of t.lists ?? []) {
      const rec = mergeListEntries(d.doc, l.key, l.entries, entry?.owned.listEntries?.find((x) => x.key === l.key));
      if (rec) listEntries.push(rec);
    }
    // A list this run does not name keeps an earlier run's entries, while the file still holds them.
    for (const rec of entry?.owned.listEntries ?? []) if (!(t.lists ?? []).some((l) => l.key === rec.key)) listEntries.push(rec);
    return finish(d.doc, ['floor', 'settings'], d.denyRules, settings, false, { ownedKeys, listEntries });
  }
  if (!entry || cur.text === null) return null;
  let doc: JsonObject;
  // An organization's file we can no longer read leaves nothing of ours to take out by key; verify reports it.
  try { doc = parseJsonObject(cur.text, p); } catch { return null; }
  const s = stripOurs(doc, t, entry.owned);
  if (s.removed === 0) return null;
  const empty = Object.keys(s.doc).length === 0;
  return finish(s.doc, ['floor', 'settings'], { owned: [], added: [], dropped: [...entry.owned.denyRules] }, [], entry.original.sha256 === 'absent' && empty);
}

/** Apply's half for a floor file planned for deletion: the file goes, and so does its index entry. */
export function deletePlannedFloorFile(env: Pick<ManagedWriterEnv, 'root'>, index: ManagedIndex, f: FloorPlannedFile): void {
  unlinkSync(sysPath(env, f.path));
  delete index.entries[f.path];
}

/**
 * `verify`'s checks for the floor: every compiled rule in force where it is written (the hook file's document, or the
 * floor file's, root-owned like every managed file), and none of ours left where the opt-in is off.
 */
export function floorChecks(env: Pick<ManagedWriterEnv, 'root' | 'fs' | 'platform'>, t: ManagedFloorTarget, hookDoc: JsonObject | null): VerifyCheck[] {
  const p = managedFilePath(env, t.file);
  let doc: JsonObject | null = t.inHookFile ? hookDoc : null;
  const checks: VerifyCheck[] = [];
  if (!t.inHookFile) {
    let readError: string | null = null;
    try { const c = readSystemFile(env, p); doc = c.text === null ? null : parseJsonObject(c.text, p); } catch (e) { readError = (e as Error).message; }
    // With the opt-in off the file is not ours: one we cannot read is reported, not failed.
    if (readError !== null) return [{ id: 'floor', ok: !t.write, detail: t.write ? readError : `${readError}; nothing is written there while the ${t.optIn?.option ?? 'opt-in'} option is off`, path: p }];
    if (!t.write) {
      const left = doc ? denyRulesIn(doc, t.key).filter((r) => t.rules.includes(r)) : [];
      checks.push({ id: 'floor', ok: left.length === 0, detail: left.length === 0 ? `no Govern Agents floor in ${p}: the ${t.optIn?.option ?? 'opt-in'} option is off` : `${p} still holds ${left.length} Govern Agents floor rule${left.length === 1 ? '' : 's'} although the ${t.optIn?.option ?? 'opt-in'} option is off; run the installer again`, path: p });
      return checks;
    }
    if (!doc) return [{ id: 'floor', ok: false, detail: `${p} does not exist, so the native floor is not in place`, path: p }];
    const owner = rootOwnedChain(env, p);
    checks.push({ id: 'floor-owner', ok: owner.problems.length === 0, detail: owner.problems.length === 0 ? `${p} and every directory above it are owned by root and not writable by group or others` : `${owner.problems[0]!.path} is ${owner.problems[0]!.problem}, so a user could change the native floor, or the runtime may refuse the file (${owner.problems[0]!.fix})`, path: owner.problems[0]?.path ?? p });
    for (const s of t.settings) {
      const have = jsonGet(doc, s.key);
      checks.push({ id: `floor-setting:${s.key}`, ok: jsonEqual(have, s.value), detail: jsonEqual(have, s.value) ? `${s.key} is ${JSON.stringify(s.value)}` : `${p} sets ${s.key} to ${have === undefined ? 'nothing' : JSON.stringify(have)}; the managed install needs ${JSON.stringify(s.value)}`, path: p });
    }
    // The writer's whole keys and list entries, as this run would write them.
    for (const k of t.ownedKeys ?? []) {
      if ('remove' in k) continue;
      const have = jsonGet(doc, k.key);
      checks.push({ id: `floor-key:${k.key}`, ok: jsonEqual(have, k.value), detail: jsonEqual(have, k.value) ? `${k.key} is ${JSON.stringify(k.value)}` : `${p} sets ${k.key} to ${have === undefined ? 'nothing' : JSON.stringify(have)}; the managed install writes ${JSON.stringify(k.value)}`, path: p });
    }
    for (const l of t.lists ?? []) {
      if (l.entries.length === 0) continue;
      const have = jsonGet(doc, l.key);
      const missing = l.entries.filter((w) => !(Array.isArray(have) && have.some((e) => jsonEqual(e, w))));
      checks.push({ id: `floor-list:${l.key}`, ok: missing.length === 0, detail: missing.length === 0 ? `${l.key} in ${p} holds the ${l.entries.length} Govern Agents entr${l.entries.length === 1 ? 'y' : 'ies'}` : `${l.key} in ${p} lacks ${missing.length} of the ${l.entries.length} Govern Agents entries (first: ${JSON.stringify(missing[0])}); run the installer again`, path: p });
    }
  }
  if (!doc) return checks;
  let have: Set<string>;
  try { have = new Set(denyRulesIn(doc, t.key)); } catch (e) { return [...checks, { id: 'floor', ok: false, detail: (e as Error).message, path: p }]; }
  const missing = t.rules.filter((r) => !have.has(r));
  checks.push({ id: 'floor', ok: missing.length === 0, detail: missing.length === 0 ? `${t.key} in ${p} holds the ${t.rules.length} critical-tier rules (${t.catalogVersion})` : `${t.key} in ${p} lacks ${missing.length} of the ${t.rules.length} critical-tier rules (first: ${missing[0]}); run the installer again`, path: p });
  return checks;
}
