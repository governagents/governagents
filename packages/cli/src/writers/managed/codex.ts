/**
 * The managed Codex writer.
 *
 * Writes `/etc/codex/requirements.toml` (macOS and Linux; learn.chatgpt.com/docs/enterprise/managed-configuration,
 * read 2026-10-19), from `connector('codex').hookInstall.managed`:
 *
 *   allow_managed_hooks_only = true            (user, project, session and plugin hooks are skipped)
 *   [features]
 *   hooks = true                               (pinned beside [hooks], so a user who turned hooks off gets them back)
 *   [hooks]
 *   managed_dir = "/usr/local/lib/governagents"   (only when the file names no managed_dir of its own)
 *   # governagents:managed-hooks begin …
 *   [[hooks.PreToolUse]]
 *   matcher = ""
 *   [[hooks.PreToolUse.hooks]]
 *   type = "command"
 *   command = "/usr/bin/env -i /usr/local/lib/governagents/governagents hook codex --timeout 600"
 *   timeout = 600
 *   … PermissionRequest and PostToolUse the same way
 *   # governagents:managed-hooks end
 *
 * That is the shape learn.chatgpt.com/docs/hooks gives for managed hooks (read 2026-10-19): `[[hooks.<Event>]]` with a
 * `matcher`, and `[[hooks.<Event>.hooks]]` handlers with `type = "command"`, `command` and `timeout` in seconds;
 * `managed_dir` under `[hooks]`; managed hooks are trusted by policy (no `/hooks` step). Codex says managed hook
 * commands "should use absolute script paths under the configured managed directory": the binary is under it, and the
 * `/usr/bin/env -i` the commands start with (the rule) is outside it; whether Codex holds the first word to
 * that rule is not documented, so the 0.8 matrix's managed row decides it.
 *
 * The file may be the organization's own: the settings keys are edited line by line (`../toml-edit.ts`; a key that
 * already holds the value is left alone and is not ours, one with another value is replaced and the line kept for
 * `remove`), and the hook tables are one block between two marker comments, appended at the end, which only this
 * writer changes. Every write is checked by parsing the result: the document must be the one before with only our keys
 * and tables added, or nothing is written. Codex lets a call proceed when a managed hook cannot start, crashes or times
 * out
 *
 *   - `[rules] prefix_rules`: each rule a `[[rules.prefix_rules]]` table (`pattern`, `decision = "forbidden"`,
 *     `justification`) inside the marked block, after the hook tables. The array-of-tables form adds to an organization's
 *     own `[[rules.prefix_rules]]`; an inline `prefix_rules = [...]` cannot be added to line by line, so it is refused
 *     and nothing is written;
 *   - `[permissions.filesystem] deny_read`: our path (`~/.swayantra/keys/**`) added to the list, line by line like a
 *     settings key (`tomlSetKey`), the line before kept so `remove` puts it back. With `deny_read` present Codex rejects
 *     full-access permissions and keeps local execution in a sandbox; `ManagedInstallOptions.codexDenyRead: false` leaves
 *     it out.
 *
 * Only enforce-tier risks compile, so a gated call can still be approved.
 */
import * as path from 'node:path';
import { connector, type HookInstallModeSpec } from '@governagents/connectors';
import { codexRequirementsFragment, compileNativeFloor, type CodexRequirementsFragment } from '@governagents/policy/floors';
import { WriterError, jsonEqual, sha256Of, unifiedDiff, type JsonObject } from '../common';
import { definingStatement, parseToml, pruneEmptyTables, renderTomlKey, renderTomlValue, scanToml, tomlGet, tomlPut, tomlRestoreKey, tomlSetKey, type TomlDoc, type TomlValue } from '../toml-edit';
import type { VerifyCheck } from '../types';
import {
  binaryChecks,
  bridgeIsUserStep,
  hookChecks,
  isWindowsBinary,
  managedDesiredEntries,
  managedFilePath,
  managedOwnedTest,
  managedSpec,
  managedStore,
  POSIX_ONLY_NOTE,
  readSystemFile,
  recordOriginal,
  refuseUnsafeDirectories,
  removeSystemFile,
  rootOwnedChain,
  sysPath,
  withManagedLock,
  writeSystemFile,
  type ManagedApplyResult,
  type ManagedIndexEntry,
  type ManagedPlan,
  type ManagedPlannedFile,
  type ManagedRemoveResult,
  type ManagedVerifyResult,
  type ManagedWriter,
  type ManagedWriterEnv,
  type SettingRecord,
} from './common';

export const CODEX_BLOCK_BEGIN = '# governagents:managed-hooks begin (governagents install --managed writes this block; edit outside it)';
export const CODEX_BLOCK_END = '# governagents:managed-hooks end';
/** The block's first and last lines under each name it has been written with (`swayantra`, the product's earlier name, too): either is ours. */
const CODEX_BLOCK_MARKERS: ReadonlyArray<{ begin: string; end: string }> = Object.freeze([
  { begin: '# governagents:managed-hooks begin', end: CODEX_BLOCK_END },
  { begin: '# swayantra:managed-hooks begin', end: '# swayantra:managed-hooks end' },
]);
/** The key under `[hooks]` that names where managed hook scripts live. */
export const CODEX_MANAGED_DIR_KEY = 'hooks.managed_dir';
/** Codex's macOS MDM domain for requirements (`requirements_toml_base64`), which ranks above the file. */
export const CODEX_MDM_PLIST = '/Library/Managed Preferences/com.openai.codex.plist';

const lineOf = (l: string) => l.replace(/\r$/, '');

/** The text without our block (and the blank line before it); `found` false when there is none. Throws on a block with no end. */
export function stripCodexBlock(text: string, file: string): { text: string; found: boolean } {
  const lines = text.split('\n');
  let b = -1;
  let end = CODEX_BLOCK_END;
  for (const m of CODEX_BLOCK_MARKERS) {
    const i = lines.findIndex((l) => lineOf(l).startsWith(m.begin));
    if (i >= 0 && (b < 0 || i < b)) { b = i; end = m.end; }
  }
  if (b < 0) return { text, found: false };
  const e = lines.findIndex((l, i) => i > b && lineOf(l) === end);
  if (e < 0) throw new WriterError('unparsable', `${file} has the start of the Govern Agents block but not its end (${end}); restore the line or remove the block, then run again`);
  lines.splice(b, e - b + 1);
  if (b > 0 && lineOf(lines[b - 1]!) === '') lines.splice(b - 1, 1);
  return { text: lines.join('\n'), found: true };
}

/** `text` with `block` appended after one blank line. */
export function appendCodexBlock(text: string, block: readonly string[]): string {
  let t = text;
  if (t !== '' && !t.endsWith('\n')) t += '\n';
  if (t !== '') t += '\n';
  return `${t}${block.join('\n')}\n`;
}

/** Our hook tables, between the markers. */
export function codexHookBlock(spec: HookInstallModeSpec, binary: string): { lines: string[]; groups: Array<{ event: string; group: JsonObject }>; commands: string[] } {
  const lines = [CODEX_BLOCK_BEGIN];
  const groups: Array<{ event: string; group: JsonObject }> = [];
  // On Windows the entries are the quoted command line (Codex runs a hook through %COMSPEC%, cmd.exe).
  const desired = managedDesiredEntries(spec, binary);
  for (const d of desired) {
    const event = renderTomlKey(['hooks', d.event]);
    lines.push(`[[${event}]]`);
    if (d.matcher !== undefined) lines.push(`matcher = ${renderTomlValue(d.matcher)}`);
    lines.push('', `[[${renderTomlKey(['hooks', d.event, 'hooks'])}]]`);
    for (const [k, v] of Object.entries(d.entry)) lines.push(`${renderTomlKey([k])} = ${renderTomlValue(v as TomlValue)}`);
    lines.push('');
    groups.push({ event: d.event, group: d.matcher !== undefined ? { matcher: d.matcher, hooks: [d.entry] } : { hooks: [d.entry] } });
  }
  lines.push(CODEX_BLOCK_END);
  return { lines, groups, commands: desired.map((d) => d.command) };
}

/* The native floor in requirements.toml */

/** Where Codex reads the floor in `requirements.toml` (learn.chatgpt.com/docs/enterprise/managed-configuration, read 2026-10-19). */
export const CODEX_PREFIX_RULES_KEY = ['rules', 'prefix_rules'] as const;
export const CODEX_DENY_READ_KEY = ['permissions', 'filesystem', 'deny_read'] as const;

/** The `deny_read` edit, kept so `remove` can put the line back (a list value, beside `owned.settings`, whose values are scalars). */
export interface CodexDenyReadRecord {
  value: string[];
  line: string;
  original: string | null;
  originalValue: unknown;
  createdTable: boolean;
}

/** The managed floor this run writes: the compiled rules, the fragment, and their rule texts (`owned.denyRules`). */
export function codexManagedFloor(env: Pick<ManagedWriterEnv, 'options' | 'io'>): { catalogVersion: string; fragment: CodexRequirementsFragment; ruleTexts: string[] } {
  const floor = compileNativeFloor('codex');
  // Not on Windows: its one path (~/.swayantra/keys/**) is POSIX, the Windows managed keys are under
  // <ProgramData>\GovernAgents\keys\ with their own DACLs, and Codex documents no Windows path form for deny_read.
  const denyRead = env.options?.codexDenyRead !== false && !env.io;
  const fragment = codexRequirementsFragment(floor, { denyRead });
  // deny_read entries are rule texts too (`deny_read("…")`); with deny_read off they are not written, so not ours.
  const ruleTexts = floor.rules.map((r) => r.rule).filter((r) => denyRead || !r.startsWith('deny_read('));
  return { catalogVersion: floor.catalogVersion, fragment, ruleTexts };
}

/** The floor's `[[rules.prefix_rules]]` tables, for the marked block. */
export function codexFloorBlockLines(fragment: CodexRequirementsFragment, catalogVersion: string): string[] {
  const lines = [`# Govern Agents offline floor (${catalogVersion}): Codex refuses these commands, critical tier only, even when the hook cannot run.`];
  for (const r of fragment.rules.prefix_rules) {
    lines.push(`[[${renderTomlKey(CODEX_PREFIX_RULES_KEY)}]]`);
    for (const [k, v] of Object.entries(r)) lines.push(`${renderTomlKey([k])} = ${renderTomlValue(v as TomlValue)}`);
    lines.push('');
  }
  return lines;
}

type CodexOwned = ManagedIndexEntry['owned'] & { codexDenyRead?: CodexDenyReadRecord };
type CodexPlannedFile = ManagedPlannedFile & { codexDenyRead?: CodexDenyReadRecord | null };

const isTable = (v: unknown): v is TomlDoc => typeof v === 'object' && v !== null && !Array.isArray(v);

function parseOrRefuse(text: string, file: string): TomlDoc {
  try { return parseToml(text); } catch (e) {
    throw new WriterError('unparsable', `${file} is not valid TOML (${(e as Error).message}); fix it or move it aside, then run again`);
  }
}

function refuse(file: string, why: string): never {
  throw new WriterError('unsupported', `${file}: the writer could not add only its own lines (${why}); nothing was written. Move the existing hooks, features or allow_managed_hooks_only definitions into [table] form, then run again`);
}

/** The settings the managed mode needs, plus `hooks.managed_dir` when the file names none. */
function wantedSettings(spec: HookInstallModeSpec, binary: string, doc: TomlDoc): Array<{ key: string; value: TomlValue }> {
  const out: Array<{ key: string; value: TomlValue }> = spec.settings.map((s) => ({ key: s.key, value: s.value }));
  if (tomlGet(doc, CODEX_MANAGED_DIR_KEY.split('.')) === undefined) out.push({ key: CODEX_MANAGED_DIR_KEY, value: (isWindowsBinary(binary) ? path.win32 : path.posix).dirname(binary) });
  return out;
}

export function managedCodexWriter(env: ManagedWriterEnv): ManagedWriter {
  const runtime = 'codex' as const;
  const now = () => env.now?.() ?? new Date();
  const spec = () => {
    const s = managedSpec(runtime, connector('codex')?.hookInstall);
    if (s.file.format !== 'toml') throw new WriterError('unsupported', `codex managed: ${s.file.format} is not written here`);
    return s;
  };
  const st = () => managedStore(env, runtime);

  const plan = async (): Promise<ManagedPlan> => {
    const s = spec();
    const file = managedFilePath(env, s.file);
    const cur = readSystemFile(env, file);
    const index = st().load();
    const prev = index.entries[file]?.owned.settings ?? [];
    const stripped = cur.text === null ? { text: '', found: false } : stripCodexBlock(cur.text, file);
    const doc0 = parseOrRefuse(stripped.text, file);
    const notes: string[] = [];
    let text = stripped.text;
    const expected = structuredClone(doc0) as TomlDoc;
    const settings: SettingRecord[] = [];
    for (const w of wantedSettings(s, env.binary, doc0)) {
      const keyPath = w.key.split('.');
      const have = tomlGet(doc0, keyPath);
      if (have === w.value) {
        const rec = prev.find((r) => r.key === w.key && r.value === w.value);
        if (rec) settings.push(rec);
        continue;
      }
      let r: ReturnType<typeof tomlSetKey>;
      try { r = tomlSetKey(text, keyPath, w.value); } catch (e) { refuse(file, (e as Error).message); }
      text = r.text;
      tomlPut(expected, keyPath, w.value);
      settings.push({ key: w.key, value: w.value as string | number | boolean, line: r.edit.line, original: r.edit.original, originalValue: have === undefined ? null : have, createdTable: r.edit.createdTable });
      if (have !== undefined) notes.push(`${file} sets ${w.key} = ${JSON.stringify(have)}; it becomes ${renderTomlValue(w.value)}, and remove puts the line back`);
    }
    const dir = tomlGet(doc0, CODEX_MANAGED_DIR_KEY.split('.'));
    const under = (d: string) => (isWindowsBinary(env.binary) ? env.binary.toLowerCase().startsWith(`${d.replace(/[\\/]+$/, '').toLowerCase()}\\`) || env.binary.toLowerCase() === d.toLowerCase() : env.binary === d || env.binary.startsWith(`${d.replace(/\/+$/, '')}/`));
    if (typeof dir === 'string' && !under(dir)) notes.push(`${file} names managed_dir = ${JSON.stringify(dir)}, and the Govern Agents binary ${env.binary} is not under it; ChatGPT (Codex) says managed hook commands "should" use paths there, and whether it holds them to that is not verified (the 0.8 managed row)`);
    // Commands of ours outside the block (written by hand): each call would be decided twice.
    const owned = managedOwnedTest(s, env.binary, index.entries[file]?.owned.commands ?? []);
    const hooks = isTable(doc0.hooks) ? doc0.hooks : {};
    for (const [event, list] of Object.entries(hooks)) {
      if (!Array.isArray(list)) continue;
      if (list.some((g) => isTable(g) && Array.isArray(g.hooks) && g.hooks.some((h) => isTable(h) && owned(h.command)))) notes.push(`${file} already runs the Govern Agents hook on ${event} outside the Govern Agents block; remove that entry, or each ${event} is decided twice`);
    }
    const block = codexHookBlock(s, env.binary);
    for (const g of block.groups) {
      const list = tomlGet(expected, ['hooks', g.event]);
      if (list !== undefined && !Array.isArray(list)) refuse(file, `hooks.${g.event} is not an array of tables`);
      tomlPut(expected, ['hooks', g.event], [...((list as unknown[] | undefined) ?? []), g.group]);
    }
    // The native floor. The prefix rules go in the block, after the hook tables; deny_read is a key, edited in place.
    const nf = codexManagedFloor(env);
    const scan0 = scanToml(stripped.text);
    if (scan0 && definingStatement(scan0, CODEX_PREFIX_RULES_KEY)) refuse(file, 'rules.prefix_rules is an inline list, which cannot take more rules line by line; write the organization\'s prefix rules as [[rules.prefix_rules]] tables');
    const rulesNow = tomlGet(expected, [...CODEX_PREFIX_RULES_KEY]);
    if (rulesNow !== undefined && !Array.isArray(rulesNow)) refuse(file, 'rules.prefix_rules is not a list of rules');
    tomlPut(expected, [...CODEX_PREFIX_RULES_KEY], [...((rulesNow as unknown[] | undefined) ?? []), ...nf.fragment.rules.prefix_rules]);
    block.lines.splice(block.lines.length - 1, 0, ...codexFloorBlockLines(nf.fragment, nf.catalogVersion));
    const prevDeny = (index.entries[file]?.owned as CodexOwned | undefined)?.codexDenyRead ?? null;
    let denyRead: CodexDenyReadRecord | null = null;
    const ours = nf.fragment.permissions?.filesystem.deny_read ?? [];
    if (ours.length) {
      const have = tomlGet(doc0, [...CODEX_DENY_READ_KEY]);
      if (have !== undefined && !(Array.isArray(have) && have.every((x) => typeof x === 'string'))) refuse(file, 'permissions.filesystem.deny_read is not a list of paths');
      const haveList = (have as string[] | undefined) ?? [];
      const union = [...haveList, ...ours.filter((x) => !haveList.includes(x))];
      if (have !== undefined && union.length === haveList.length) {
        // Already there: ours only when the index records us adding it.
        if (prevDeny && jsonEqual(prevDeny.value, haveList)) denyRead = prevDeny;
      } else {
        let r: ReturnType<typeof tomlSetKey>;
        try { r = tomlSetKey(text, [...CODEX_DENY_READ_KEY], union); } catch (e) { refuse(file, (e as Error).message); }
        text = r.text;
        tomlPut(expected, [...CODEX_DENY_READ_KEY], union);
        denyRead = { value: union, line: r.edit.line, original: r.edit.original, originalValue: have ?? null, createdTable: r.edit.createdTable };
        if (have !== undefined) notes.push(`${file} already has a deny_read list; the Govern Agents path ${ours.join(', ')} is added to it, and remove puts the line back`);
      }
    }
    text = appendCodexBlock(text, block.lines);
    let after: TomlDoc;
    try { after = parseToml(text); } catch (e) { refuse(file, `the result would not parse: ${(e as Error).message}`); }
    if (!jsonEqual(pruneEmptyTables(after), pruneEmptyTables(expected))) refuse(file, 'the result would change other settings');
    if (!scanToml(text)) refuse(file, 'it cannot follow the result line by line');
    if (env.platform.os === 'darwin') {
      try { env.fs.lstat(sysPath(env, CODEX_MDM_PLIST)); notes.push(`${CODEX_MDM_PLIST} delivers ChatGPT (Codex) requirements through MDM, which rank above ${file}: its scalar and list values win (allow_managed_hooks_only, features.hooks, rules.prefix_rules and permissions.filesystem.deny_read among them), so check it does not set them otherwise, or add the Govern Agents hooks and floor to it (governagents install --managed --print-mdm prints them as requirements_toml_base64)`); } catch { /* none */ }
    }
    if (env.io) notes.push('deny_read is not written on Windows: its path (~/.swayantra/keys/**) is a POSIX path, the managed keys there are under <ProgramData>\\GovernAgents\\keys\\ with DACLs only SYSTEM, Administrators and each account can read, and ChatGPT (Codex) documents no Windows path form for it; the prefix rules are written');
    notes.push(...(s.notes ?? []).filter((n) => !env.io || !POSIX_ONLY_NOTE.test(n)), bridgeIsUserStep('ChatGPT (Codex)'));
    const changed = text !== cur.text;
    const prevRules = index.entries[file]?.owned.denyRules ?? [];
    const denyRules = { owned: nf.ruleTexts, added: nf.ruleTexts.filter((r) => !prevRules.includes(r)), dropped: prevRules.filter((r) => !nf.ruleTexts.includes(r)) };
    const f: CodexPlannedFile = { id: s.file.id, path: file, roles: ['hooks', 'settings', 'floor'], before: cur.text, after: text, changed, diff: changed ? unifiedDiff(cur.text, text, file) : '', commands: block.commands, replaced: [], denyRules, settings, codexDenyRead: denyRead };
    return { runtime, mode: 'managed', binary: env.binary, files: [f], changed, notes, coverage: { state: 'covered', detail: `${file} applies to every account on this machine; ChatGPT (Codex) trusts managed hooks by policy, with no /hooks step` }, floor: { file, catalogVersion: nf.catalogVersion, rules: nf.ruleTexts.length, written: true, optIn: null } };
  };

  const apply = (p: ManagedPlan): Promise<ManagedApplyResult> => withManagedLock(env, runtime, () => {
    if (p.runtime !== runtime || p.binary !== env.binary) throw new WriterError('conflict', `this plan is for ${p.runtime} with ${p.binary}`);
    const store = st();
    const index = store.load();
    const result: ManagedApplyResult = { runtime, mode: 'managed', written: [], unchanged: [], backups: [] };
    for (const f of p.files) {
      const cur = readSystemFile(env, f.path);
      if (cur.text !== f.before) throw new WriterError('conflict', `${f.path} changed since the plan was made; run the command again`);
      if (!f.changed) { result.unchanged.push(f.path); continue; }
      refuseUnsafeDirectories(env, f.path);
      const at = now();
      const holdsOurs = cur.text !== null && (stripCodexBlock(cur.text, f.path).found || f.settings.some((r) => prevHas(index.entries[f.path]?.owned.settings, r)));
      const entry = recordOriginal(store, index, cur, runtime, at, holdsOurs, result.backups);
      const deny = (f as CodexPlannedFile).codexDenyRead;
      entry.owned = { commands: f.commands, denyRules: f.denyRules.owned, floorVersion: f.denyRules.owned.length ? p.floor?.catalogVersion ?? null : null, format: 'toml', settings: f.settings, ...(deny ? { codexDenyRead: deny } : {}) } as CodexOwned;
      index.entries[f.path] = entry;
      store.save(index);
      writeSystemFile(env, f.path, f.after);
      entry.applied = { sha256: sha256Of(Buffer.from(f.after, 'utf8')), at: at.toISOString() };
      store.save(index);
      result.written.push(f.path);
    }
    return result;
  });

  const remove = (): Promise<ManagedRemoveResult> => withManagedLock(env, runtime, () => {
    const s = spec();
    const file = managedFilePath(env, s.file);
    const store = st();
    const index = store.load();
    const entry = index.entries[file];
    const result: ManagedRemoveResult = { runtime, mode: 'managed', restored: [], deleted: [], edited: [], untouched: [], skipped: [] };
    const done = () => { delete index.entries[file]; store.save(index); };
    let cur;
    try { cur = readSystemFile(env, file); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); return result; }
    if (cur.bytes === null) { result.untouched.push(file); if (entry) done(); return result; }
    const sha = sha256Of(cur.bytes);
    if (entry && entry.original.clean && sha === entry.applied.sha256) {
      if (entry.original.sha256 === 'absent') { removeSystemFile(env, file); result.deleted.push(file); done(); return result; }
      const bytes = entry.original.backup ? store.store.readCopy(entry.original.backup) : null;
      if (bytes && sha256Of(bytes) === entry.original.sha256) { writeSystemFile(env, file, bytes); result.restored.push(file); done(); return result; }
    }
    let out: string;
    let found: boolean;
    try { ({ text: out, found } = stripCodexBlock(cur.text!, file)); } catch (e) { result.skipped.push({ path: file, reason: (e as Error).message }); return result; }
    let removed = found ? 1 : 0;
    // The deny_read line back as it was, while it is still the one we wrote.
    const deny = (entry?.owned as CodexOwned | undefined)?.codexDenyRead;
    if (deny) {
      try {
        if (jsonEqual(tomlGet(parseToml(out), [...CODEX_DENY_READ_KEY]), deny.value)) {
          const r = tomlRestoreKey(out, [...CODEX_DENY_READ_KEY], deny);
          if (r.changed) { out = r.text; removed += 1; }
        }
      } catch { /* the parse check below reports it */ }
    }
    for (const rec of entry?.owned.settings ?? []) {
      let doc: TomlDoc;
      try { doc = parseToml(out); } catch { break; }
      if (tomlGet(doc, rec.key.split('.')) !== rec.value) continue;
      const r = tomlRestoreKey(out, rec.key.split('.'), rec);
      if (r.changed) { out = r.text; removed += 1; }
    }
    if (removed === 0) { result.untouched.push(file); if (entry) done(); return result; }
    try { parseToml(out); } catch (e) { result.skipped.push({ path: file, reason: `taking out the Govern Agents lines would leave TOML that does not parse (${(e as Error).message}); they were left in place` }); return result; }
    if (entry?.original.sha256 === 'absent' && out.trim() === '') { removeSystemFile(env, file); result.deleted.push(file); done(); return result; }
    writeSystemFile(env, file, out);
    if (entry && sha256Of(Buffer.from(out, 'utf8')) === entry.original.sha256) result.restored.push(file);
    else result.edited.push(file);
    done();
    return result;
  });

  const verify = async (): Promise<ManagedVerifyResult> => {
    const s = spec();
    const file = managedFilePath(env, s.file);
    const checks: VerifyCheck[] = [...binaryChecks(env)];
    const owner = rootOwnedChain(env, file);
    if (owner.missing) checks.push({ id: `file:${file}`, ok: false, detail: `${file} does not exist`, path: file });
    else {
      checks.push({ id: 'owner', ok: owner.problems.length === 0, detail: owner.problems.length === 0 ? (env.io ? `${file} and every folder above it pass the administrator-only check` : `${file} and every directory above it are owned by root and not writable by group or others`) : `${owner.problems[0]!.path} is ${owner.problems[0]!.problem}, so a user could change the managed hooks (${owner.problems[0]!.fix})`, path: owner.problems[0]?.path ?? file });
      try {
        const doc = parseOrRefuse(readSystemFile(env, file).text!, file);
        checks.push(...hookChecks(s, env.binary, doc as JsonObject, st().load().entries[file]?.owned.commands ?? [], file));
        checks.push(codexFloorCheck(env, doc, file));
      } catch (e) { checks.push({ id: `file:${file}`, ok: false, detail: (e as Error).message, path: file }); }
    }
    return { runtime, mode: 'managed', ok: checks.every((c) => c.ok), checks, coverage: { state: 'covered', detail: `${file} applies to every account on this machine` } };
  };

  return { runtime, mode: 'managed', plan, apply, remove, verify };
}

const prevHas = (list: readonly SettingRecord[] | undefined, r: SettingRecord) => Boolean(list?.some((x) => x.key === r.key && x.value === r.value));

/** `verify`'s floor check: every compiled prefix rule, and our deny_read path unless it is off, in the parsed file. */
export function codexFloorCheck(env: Pick<ManagedWriterEnv, 'options' | 'io'>, doc: TomlDoc, file: string): VerifyCheck {
  const nf = codexManagedFloor(env);
  const rules = tomlGet(doc, [...CODEX_PREFIX_RULES_KEY]);
  const list = Array.isArray(rules) ? rules : [];
  const missing = nf.fragment.rules.prefix_rules.filter((r) => !list.some((x) => jsonEqual(x, r)));
  const deny = tomlGet(doc, [...CODEX_DENY_READ_KEY]);
  const denyMissing = (nf.fragment.permissions?.filesystem.deny_read ?? []).filter((x) => !(Array.isArray(deny) && deny.includes(x)));
  const ok = missing.length === 0 && denyMissing.length === 0;
  return {
    id: 'floor',
    ok,
    detail: ok
      ? `${file} holds the ${nf.fragment.rules.prefix_rules.length} critical-tier prefix rules${nf.fragment.permissions ? ' and deny_read' : ''} (${nf.catalogVersion})`
      : `${file} lacks ${missing.length ? `${missing.length} of the critical-tier prefix rules` : ''}${missing.length && denyMissing.length ? ' and ' : ''}${denyMissing.length ? `the deny_read path ${denyMissing.join(', ')}` : ''}; run the installer again`,
    path: file,
  };
}
