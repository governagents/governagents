/**
 * The files a writer handles beside its JSON hook file, as the generic writer's `extras` (`WriterExtras` in `./common.ts`), so they share its
 * lock, its backups and its index:
 *
 *   - **settings keys in a TOML file** (`hookInstall.<mode>.settings`): Codex's `[features]
 *     hooks = true` in `~/.codex/config.toml`. Read with `Bun.TOML.parse`, edited line by line
 *     (`./toml-edit.ts`): a key that already holds the value is left alone and is not ours; one that
 *     is missing is added under its `[table]`; one with another value is replaced, and the line that
 *     was there is kept in the index so `remove` puts it back;
 *   - **the `governagents mcp` bridge's entry as a TOML table** (`mcpBridgeInstall.<mode>` whose file is
 *     TOML): `[mcp_servers.governagents]` with `command`, `args` and `tool_timeout_sec`, in the same
 *     file. Which entry is ours, and under which name it goes, is the rule (`mergeMcpServer`,
 *     `isOwnedMcpBridgeEntry`): the user's own servers are never touched;
 *   - **a whole-file native floor** (`nativeFloorFile`): Codex's `~/.codex/rules/governagents.rules`, the
 *     2b.3 floor rendered by `renderCodexRulesFile`. The file is ours by name; `remove` deletes it, or
 *     restores the file that was there before.
 *
 * Every TOML edit is checked by parsing the result: the document must be the one before with only our
 * keys and table changed (empty tables aside), or nothing is written (`unsupported`, with the lines to
 * add by hand). Every other line of the file stays byte for byte.
 *
 * A UTF-8 byte-order mark at the start of `config.toml` is kept (`Bun.TOML.parse`
 * reads past it, the line scanner does not, so the edits run on the text after it); CRLF lines stay CRLF
 * (`./toml-edit.ts`); paths are compared as the writer's file system compares them (`WriterEnv.fs`: on
 * Windows any case, either separator); and the bridge's `[mcp_servers.governagents]` table is not written
 * there (the `governagents mcp` bridge does not run on Windows yet, the backlog), though `remove` still
 * takes one of ours out.
 *
 * No network, no database (`pnpm lint:oss`).
 */
import { isOwnedMcpBridgeEntry, renderMcpBridgeEntry, type HookInstallNativeFloorFile, type HookInstallSetting, type McpBridgeInstallModeSpec, type McpBridgeInstallSpec } from '@governagents/connectors';
import { compileNativeFloor, isNativeFloorRuntime, renderCodexRulesFile, type NativeFloor } from '@governagents/policy/floors';
import { WriterError, jsonEqual, mergeMcpServer, ownedMcpServerNames, unifiedDiff, type BackupIndexEntry, type ExtraContext, type ExtraStrip, type JsonObject, type OwnedMcpTest, type WriterExtras } from './common';
import { parseToml, pruneEmptyTables, renderTomlKey, renderTomlTable, renderTomlValue, scanToml, tomlGet, tomlPut, tomlRemoveTable, tomlReplaceTable, tomlRestoreKey, tomlSetKey, type TomlDoc, type TomlValue } from './toml-edit';
import type { PlannedFile, VerifyCheck, WriterPlan } from './types';

type SettingRecord = NonNullable<BackupIndexEntry['owned']['settings']>[number];

export interface ConfigExtrasOptions {
  /** The connector's `mcpBridgeInstall`: a mode whose file is TOML is written here. */
  mcp?: McpBridgeInstallSpec;
  /** More notes for the plan (the runtime's own). */
  notes?: (x: ExtraContext) => string[];
  /** What the user must do by hand after apply. */
  userSteps?: (x: ExtraContext) => string[];
  /** More checks for `verify` (Codex's hook trust). */
  verify?: (x: ExtraContext) => Promise<VerifyCheck[]>;
}

interface TomlTarget {
  path: string;
  id: string;
  settings: HookInstallSetting[];
  /** The bridge entry's data, when this file carries it and the bridge is on. */
  mcp: McpBridgeInstallModeSpec | null;
  /** The bridge entry's data whether or not the bridge is on (`remove` takes an entry of ours out regardless). */
  mcpAny: McpBridgeInstallModeSpec | null;
}

const keyPath = (key: string) => key.split('.');
const describeSetting = (s: Pick<HookInstallSetting, 'key' | 'value'>) => `${s.key} = ${renderTomlValue(s.value)}`;

/** A text's UTF-8 byte-order mark, kept apart from the body the line scanner reads. */
const BOM = '﻿';
const splitBom = (text: string): { bom: string; body: string } => (text.startsWith(BOM) ? { bom: BOM, body: text.slice(1) } : { bom: '', body: text });
/** A file's first line, past a byte-order mark and without a carriage return (the floor file's header test). */
const firstLine = (text: string) => splitBom(text).body.split('\n')[0]!.replace(/\r$/, '');
/** Whether two paths name one file, as the writer's file system compares them (Windows: any case, either separator). */
const samePath = (x: ExtraContext, a: string, b: string) => (x.env.fs ? x.env.fs.same(a, b) : a === b);
const pathKey = (x: ExtraContext, p: string) => (x.env.fs ? x.env.fs.key(p) : p);

/** A file this writer cannot change line by line without touching something else. */
function refuse(path: string, why: string, wanted: string[]): never {
  throw new WriterError('unsupported', `${path}: the writer could not change only its own lines (${why}); nothing was written. Add ${wanted.join(' and ')} by hand, or move the existing definition into its own [table] section, then run again`);
}

function parseFile(text: string, path: string): TomlDoc {
  try { return parseToml(text); } catch (e) {
    throw new WriterError('unparsable', `${path} is not valid TOML (${(e as Error).message}); fix it or move it aside, then run again`);
  }
}

/** The parsed `after` must be `expected` (empty tables aside), and the scanner must still follow it. */
function checkEdit(path: string, after: string, expected: TomlDoc, wanted: string[]): void {
  let doc: TomlDoc;
  try { doc = parseToml(after); } catch (e) { refuse(path, `the result would not parse: ${(e as Error).message}`, wanted); }
  if (!jsonEqual(pruneEmptyTables(doc), pruneEmptyTables(expected))) refuse(path, 'the result would change other settings, so a key or table is defined in a form it does not edit (an inline table or dotted keys)', wanted);
  if (!scanToml(after)) refuse(path, 'it cannot follow the result line by line', wanted);
}

const ownedMcp = (m: McpBridgeInstallModeSpec, binary: string | undefined, known: readonly string[]): OwnedMcpTest => {
  const set = new Set(known);
  return (e) => isOwnedMcpBridgeEntry(e, m, m.binary.kind === 'absolute' ? binary : undefined, set);
};

/** A rendered bridge entry as TOML values (the entry is strings, string lists and numbers). */
const asToml = (entry: Record<string, unknown>) => entry as { [k: string]: TomlValue };

function renderFloorFile(nf: HookInstallNativeFloorFile, floor: NativeFloor): string {
  switch (nf.render) {
    case 'codex-rules-file':
      return renderCodexRulesFile(floor);
    default:
      throw new WriterError('unsupported', `no renderer for a ${String((nf as { render: unknown }).render)} floor file`);
  }
}

function compileFloorFile(nf: HookInstallNativeFloorFile): { floor: NativeFloor; text: string; header: string } {
  if (!isNativeFloorRuntime(nf.compiler)) throw new WriterError('unsupported', `no native floor compiler for ${nf.compiler}`);
  const floor = compileNativeFloor(nf.compiler);
  const text = renderFloorFile(nf, floor);
  return { floor, text, header: text.split('\n')[0]! };
}

/** The settings keys, Codex style (`hookInstall.<mode>.settings`) and the bridge's TOML table, and a whole-file floor. */
export function configExtras(opts: ConfigExtrasOptions = {}): WriterExtras {
  const mcpFor = (x: ExtraContext): McpBridgeInstallModeSpec | null => {
    const m = opts.mcp?.[x.mode];
    return m && m.file.format === 'toml' ? m : null;
  };

  const targets = (x: ExtraContext): TomlTarget[] => {
    const out = new Map<string, TomlTarget>();
    const at = (file: { id: string; format: string }, path: string): TomlTarget => {
      if (file.format !== 'toml') throw new WriterError('unsupported', `${x.runtime} ${x.mode}: ${path} is ${file.format}; these extras write TOML settings only`);
      // One target per file as the OS compares paths.
      let t = out.get(pathKey(x, path));
      if (!t) { t = { path, id: file.id, settings: [], mcp: null, mcpAny: null }; out.set(pathKey(x, path), t); }
      return t;
    };
    for (const s of x.spec.settings) at(s.file, x.resolve(s.file)).settings.push(s);
    const m = mcpFor(x);
    if (m) {
      const t = at(m.file, x.resolve(m.file));
      t.mcpAny = m;
      // The bridge does not run on Windows yet, so its table is not written there (remove still takes ours out).
      if (x.env.mcpBridge !== false && x.env.fs?.os !== 'win32') t.mcp = m;
    }
    return [...out.values()];
  };

  const planToml = (x: ExtraContext, t: TomlTarget, notes: string[]): PlannedFile | null => {
    const cur = x.read(t.path);
    const prev = x.index.entries[t.path]?.mode === x.mode ? x.index.entries[t.path]!.owned : undefined;
    const doc = cur.text === null ? {} : parseFile(cur.text, t.path);
    // The edits run on the text after a byte-order mark, which goes back in front of the result.
    const { bom, body } = splitBom(cur.text ?? '');
    let text = body;
    let expected = structuredClone(doc);
    const settings: SettingRecord[] = [];
    const replaced: string[] = [];
    const wanted: string[] = [];
    let carried = 0;
    for (const s of t.settings) {
      const path = keyPath(s.key);
      const have = tomlGet(doc, path);
      wanted.push(`${describeSetting(s)}${path.length > 1 ? ` under [${renderTomlKey(path.slice(0, -1))}]` : ''}`);
      if (have === s.value) {
        // Already so: ours only when the index records us setting it.
        const rec = prev?.settings?.find((r) => r.key === s.key && r.value === s.value);
        if (rec) { settings.push(rec); carried += 1; }
        continue;
      }
      let r: ReturnType<typeof tomlSetKey>;
      try { r = tomlSetKey(text, path, s.value); } catch (e) { refuse(t.path, (e as Error).message, wanted); }
      text = r.text;
      tomlPut(expected, path, s.value);
      settings.push({ key: s.key, value: s.value, line: r.edit.line, original: r.edit.original, originalValue: have === undefined ? null : have, createdTable: r.edit.createdTable });
      // The user's own value, not an entry of ours: said once, and put back by remove.
      if (have !== undefined) notes.push(`${t.path} sets ${s.key} = ${JSON.stringify(have)}, which keeps the hooks from running; it becomes ${renderTomlValue(s.value)}, and governagents uninstall puts the line back`);
    }
    let commands: string[] = [];
    let mcp: PlannedFile['mcp'];
    let holdsMcp = false;
    if (t.mcp) {
      const m = t.mcp;
      const rendered = renderMcpBridgeEntry(m, m.binary.kind === 'absolute' ? x.binary : undefined);
      const owned = ownedMcp(m, x.binary, prev?.mcpServers ?? []);
      const mine = ownedMcpServerNames(expected as JsonObject, m.serversKey, owned);
      holdsMcp = mine.length > 0;
      const merged = mergeMcpServer(expected as JsonObject, m.serversKey, m.serverNames, rendered.entry as JsonObject, owned);
      const block = renderTomlTable([m.serversKey, merged.name], asToml(rendered.entry));
      wanted.push(`the table ${block[0]} (${block.slice(1).join('; ')})`);
      try {
        for (const n of mine) if (n !== merged.name) text = tomlRemoveTable(text, [m.serversKey, n]).text;
        const before = tomlGet(expected, [m.serversKey, merged.name]);
        if (before === undefined || !jsonEqual(before, rendered.entry)) text = tomlReplaceTable(text, [m.serversKey, merged.name], block);
      } catch (e) { refuse(t.path, (e as Error).message, wanted); }
      expected = merged.doc;
      commands = [rendered.commandLine];
      replaced.push(...merged.replaced);
      mcp = { name: merged.name, createdMap: false };
    }
    if (cur.text === null && text === '') return null;
    const changed = cur.text === null || text !== body;
    if (changed) checkEdit(t.path, text, expected, wanted);
    const after = `${bom}${text}`;
    const roles: PlannedFile['roles'] = [...(t.settings.length ? (['settings'] as const) : []), ...(t.mcp ? (['mcp'] as const) : [])];
    return {
      id: t.id,
      path: t.path,
      roles,
      before: cur.text,
      after,
      changed,
      diff: changed ? unifiedDiff(cur.text, after, t.path) : '',
      commands,
      replaced: [...new Set(replaced)],
      denyRules: { owned: [], added: [], dropped: [] },
      ...(mcp ? { mcp } : {}),
      extra: {
        holdsOurs: holdsMcp || carried > 0,
        owned: { commands: [], denyRules: [], floorVersion: null, format: 'toml', settings, mcpServers: t.mcp ? commands : prev?.mcpServers ?? [] },
      },
    };
  };

  const planFloor = (x: ExtraContext, nf: HookInstallNativeFloorFile): PlannedFile => {
    const path = x.resolve(nf.file);
    const { floor, text, header } = compileFloorFile(nf);
    const cur = x.read(path);
    const prev = x.index.entries[path]?.owned.denyRules ?? [];
    const rules = floor.rules.map((r) => r.rule);
    const changed = cur.text !== text;
    return {
      id: nf.file.id,
      path,
      roles: ['floor'],
      before: cur.text,
      after: text,
      changed,
      diff: changed ? unifiedDiff(cur.text, text, path) : '',
      commands: [],
      replaced: [],
      denyRules: { owned: rules, added: rules.filter((r) => !prev.includes(r)), dropped: prev.filter((r) => !rules.includes(r)) },
      extra: { holdsOurs: cur.text !== null && firstLine(cur.text) === header, owned: { commands: [], denyRules: rules, floorVersion: floor.catalogVersion, format: 'text' } },
    };
  };

  const stripToml = (x: ExtraContext, file: string, text: string, entry: BackupIndexEntry | undefined): ExtraStrip => {
    let doc: TomlDoc;
    try { doc = parseToml(text); } catch (e) { return { kind: 'skip', reason: `${file} is not valid TOML (${(e as Error).message}); its Govern Agents lines were left in place` }; }
    const m = mcpFor(x);
    // The edits run on the text after a byte-order mark, which goes back in front of the result.
    const { bom, body } = splitBom(text);
    let out = body;
    const expected = structuredClone(doc);
    let removed = 0;
    if (m) {
      const names = ownedMcpServerNames(doc as JsonObject, m.serversKey, ownedMcp(m, x.binary, entry?.owned.mcpServers ?? []));
      for (const n of names) {
        const r = tomlRemoveTable(out, [m.serversKey, n]);
        if (!r.removed) return { kind: 'skip', reason: `${file}: the Govern Agents MCP entry ${n} is not a [${renderTomlKey([m.serversKey, n])}] table, so it was left in place` };
        out = r.text;
        tomlPut(expected, [m.serversKey, n], undefined);
        removed += 1;
      }
    }
    for (const rec of entry?.owned.settings ?? []) {
      const path = keyPath(rec.key);
      if (tomlGet(expected, path) !== rec.value) continue;
      const r = tomlRestoreKey(out, path, rec);
      if (!r.changed) continue;
      out = r.text;
      tomlPut(expected, path, rec.original === null ? undefined : rec.originalValue);
      removed += 1;
    }
    if (removed === 0) return { kind: 'untouched' };
    let after: TomlDoc;
    try { after = parseToml(out); } catch (e) { return { kind: 'skip', reason: `${file}: taking out the Govern Agents lines would leave TOML that does not parse (${(e as Error).message}); they were left in place` }; }
    if (!jsonEqual(pruneEmptyTables(after), pruneEmptyTables(expected))) return { kind: 'skip', reason: `${file}: taking out the Govern Agents lines would change other settings, so they were left in place` };
    // A file that did not exist before and now holds nothing but blank lines goes.
    if (entry?.original.sha256 === 'absent' && out.trim() === '') return { kind: 'delete' };
    return { kind: 'write', text: `${bom}${out}` };
  };

  const stripFloor = (nf: HookInstallNativeFloorFile, text: string, entry: BackupIndexEntry | undefined): ExtraStrip => {
    const { header } = compileFloorFile(nf);
    // Not our file any more (its header is gone): the user's own rules, left alone. An editor's BOM or CRLF does not hide it.
    if (firstLine(text) !== header) return { kind: 'untouched' };
    return entry?.original.clean && entry.original.backup ? { kind: 'restore' } : { kind: 'delete' };
  };

  const verifyToml = (x: ExtraContext, t: TomlTarget): VerifyCheck[] => {
    const checks: VerifyCheck[] = [];
    let text: string | null;
    try { text = x.read(t.path).text; } catch (e) {
      return [...t.settings.map((s) => ({ id: `setting:${s.key}`, ok: false, detail: (e as Error).message, path: t.path })), ...(t.mcp ? [{ id: 'mcp', ok: false, detail: (e as Error).message, path: t.path }] : [])];
    }
    let doc: TomlDoc | null = null;
    let problem: string | null = text === null ? `${t.path} does not exist` : null;
    if (text !== null) { try { doc = parseToml(text); } catch (e) { problem = `${t.path} is not valid TOML (${(e as Error).message})`; } }
    for (const s of t.settings) {
      const id = `setting:${s.key}`;
      if (!doc) { checks.push({ id, ok: false, detail: `${problem}, so ${s.key} is not set to ${renderTomlValue(s.value)}`, path: t.path }); continue; }
      const have = tomlGet(doc, keyPath(s.key));
      if (have === s.value) checks.push({ id, ok: true, detail: `${describeSetting(s)} in ${t.path}`, path: t.path });
      else if (have === undefined) checks.push({ id, ok: false, detail: `${s.key} is not set in ${t.path} (governagents init sets ${describeSetting(s)})`, path: t.path });
      else checks.push({ id, ok: false, fault: 'disabled', detail: `${t.path} sets ${s.key} = ${JSON.stringify(have)}, and the hooks run only with ${describeSetting(s)}`, path: t.path });
    }
    if (t.mcp) {
      const m = t.mcp;
      if (!doc) checks.push({ id: 'mcp', ok: false, detail: `${problem}, so it has no governagents mcp entry`, path: t.path });
      else {
        const rendered = renderMcpBridgeEntry(m, m.binary.kind === 'absolute' ? x.binary : undefined);
        const names = ownedMcpServerNames(doc as JsonObject, m.serversKey, ownedMcp(m, x.binary, x.index.entries[t.path]?.owned.mcpServers ?? []));
        const exact = names.find((n) => jsonEqual(tomlGet(doc!, [m.serversKey, n]), rendered.entry));
        checks.push({ id: 'mcp', ok: exact !== undefined, detail: exact !== undefined ? `[${renderTomlKey([m.serversKey, exact])}] runs ${rendered.commandLine}` : names.length ? `the Govern Agents MCP entry ${names[0]} differs from what the installer writes` : `${t.path} has no governagents mcp entry`, path: t.path });
        if (names.length > 1) checks.push({ id: 'duplicate:mcp', ok: false, detail: `${t.path} has ${names.length} governagents mcp entries (${names.join(', ')}); the runtime would start the bridge ${names.length} times`, path: t.path });
      }
    }
    return checks;
  };

  const verifyFloor = (x: ExtraContext, nf: HookInstallNativeFloorFile): VerifyCheck => {
    const path = x.resolve(nf.file);
    const { floor, text: want } = compileFloorFile(nf);
    let text: string | null;
    try { text = x.read(path).text; } catch (e) { return { id: 'floor', ok: false, detail: (e as Error).message, path }; }
    if (text === null) return { id: 'floor', ok: false, detail: `${path} does not exist, so none of the ${floor.rules.length} floor rules is in place`, path };
    if (text === want) return { id: 'floor', ok: true, detail: `all ${floor.rules.length} floor rules are in ${path}`, path };
    return { id: 'floor', ok: false, detail: `${path} differs from the floor governagents init writes (${floor.rules.length} rules, ${floor.catalogVersion}): it was edited, or written by another version`, path };
  };

  return {
    writesSettings: true,
    files: (x) => [...targets(x).map((t) => t.path), ...(x.spec.nativeFloorFile ? [x.resolve(x.spec.nativeFloorFile.file)] : [])],
    async plan(x) {
      const files: PlannedFile[] = [];
      const notes: string[] = [];
      for (const t of targets(x)) { const f = planToml(x, t, notes); if (f) files.push(f); }
      let floor: WriterPlan['floor'] = null;
      const nf = x.spec.nativeFloorFile;
      if (nf) {
        const f = planFloor(x, nf);
        files.push(f);
        const c = compileFloorFile(nf);
        floor = { compiler: nf.compiler, catalogVersion: c.floor.catalogVersion, rules: c.floor.rules.length, skipped: c.floor.skipped };
      }
      for (const t of targets(x)) {
        if (t.mcp) notes.push(`the governagents mcp bridge is the table [${renderTomlKey([t.mcp.serversKey, files.find((f) => f.path === t.path)?.mcp?.name ?? t.mcp.serverNames[0]!])}] in ${t.path}, with a ${t.mcp.toolTimeoutSeconds}s tool timeout${t.mcp.toolTimeout ? ` (${t.mcp.toolTimeout.key} and --tool-timeout)` : ''}`);
        if (t.settings.length) notes.push(`${t.path}: only the ${t.settings.map((s) => s.key).join(', ')} line${t.settings.length === 1 ? '' : 's'}${t.mcp ? ' and the bridge\'s table' : ''} change; every other line stays as it is`);
      }
      if (nf) notes.push(`the native floor is Govern Agents' own file ${x.resolve(nf.file)}; governagents uninstall deletes it`);
      notes.push(...(opts.notes?.(x) ?? []));
      return { files, notes, userSteps: opts.userSteps?.(x) ?? [], floor };
    },
    strip(x, file, text, entry) {
      const nf = x.spec.nativeFloorFile;
      if (entry?.owned.format === 'text' || (nf && samePath(x, file, x.resolve(nf.file)))) {
        if (!nf) return { kind: 'skip', reason: `${file} is a floor file this version does not know` };
        return stripFloor(nf, text, entry);
      }
      return stripToml(x, file, text, entry);
    },
    async verify(x) {
      const checks: VerifyCheck[] = [];
      for (const t of targets(x)) checks.push(...verifyToml(x, t));
      if (x.spec.nativeFloorFile) checks.push(verifyFloor(x, x.spec.nativeFloorFile));
      checks.push(...(await (opts.verify?.(x) ?? Promise.resolve([]))));
      return checks;
    },
  };
}
