import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { connector } from '@governagents/connectors';
import { defaultBrokerSideDoors, parseBrokerSideDoors, type BrokerSideDoors } from '@governagents/broker';
import { compileNativeFloor, isNativeFloorRuntime } from '@governagents/policy/floors';
import { resolveInstallFile } from '../platform/index';
import { atomicWriteFile, jsonEqual, parseJsonObject, refuseRootIntoUserHome, withFileLock, WriterError } from './common';
import { parseToml, pruneEmptyTables, tomlGet, tomlPut, tomlRestoreKey, tomlSetKey, type TomlDoc, type TomlKeyEdit, type TomlValue } from './toml-edit';
import type { WriterEnv } from './types';
import { stateFile } from '../platform/state-dir';

interface Change { key: string[]; written: unknown; previous?: unknown; added?: unknown[]; edit?: TomlKeyEdit; owned?: false }
interface Owned { file: string; format: 'json' | 'toml'; changes: Change[] }
interface State { v: 1; settings: BrokerSideDoors; files: Owned[]; warnings: string[] }
const equal = (a: unknown, b: unknown) => jsonEqual(a, b);
const hash = (s: string) => createHash('sha256').update(s).digest('hex');
const envNames = ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_SECURITY_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN', 'RAILWAY_TOKEN', 'RAILWAY_API_TOKEN', 'DATABASE_URL', 'PGPASSWORD'];

function read(file: string): string | null {
  try {
    const s = lstatSync(file);
    if (!s.isFile() || s.isSymbolicLink() || s.size > 4 * 1024 * 1024) throw new WriterError('unsupported', `${file}: expected a bounded regular file`);
    return readFileSync(file, 'utf8');
  } catch (e) { if (e && typeof e === 'object' && 'code' in e && e.code === 'ENOENT') return null; throw e; }
}
function stateOf(file: string): State | null {
  const text = read(file);
  if (text === null) return null;
  return parseInstalledSideDoors(text);
}

export function parseInstalledSideDoors(text: string): State {
  const v: unknown = JSON.parse(text);
  if (!v || typeof v !== 'object' || !('v' in v) || v.v !== 1 || !('files' in v) || !Array.isArray(v.files)
    || !('settings' in v) || !('warnings' in v) || !Array.isArray(v.warnings) || !v.warnings.every((s) => typeof s === 'string')) throw new WriterError('unparsable', 'invalid side-door ownership manifest');
  const settings = parseBrokerSideDoors({ sideDoors: v.settings, nonceMaxSeconds: 600 }).sideDoors;
  const files: Owned[] = v.files.map((f: unknown) => {
    if (!f || typeof f !== 'object' || !('file' in f) || typeof f.file !== 'string' || !('format' in f) || (f.format !== 'json' && f.format !== 'toml') || !('changes' in f) || !Array.isArray(f.changes)) throw new WriterError('unparsable', 'invalid side-door ownership file');
    const changes: Change[] = f.changes.map((c: unknown) => {
      if (!c || typeof c !== 'object' || !('key' in c) || !Array.isArray(c.key) || !c.key.length || !c.key.every((s) => typeof s === 'string' && !['__proto__', 'prototype', 'constructor'].includes(s)) || !('written' in c) || ('added' in c && !Array.isArray(c.added))) throw new WriterError('unparsable', 'invalid side-door ownership change');
      let edit: TomlKeyEdit | undefined;
      if ('edit' in c) {
        const e = c.edit;
        if (!e || typeof e !== 'object' || !('line' in e) || typeof e.line !== 'string' || !('original' in e) || !(e.original === null || typeof e.original === 'string') || !('createdTable' in e) || typeof e.createdTable !== 'boolean') throw new WriterError('unparsable', 'invalid side-door TOML ownership');
        edit = { line: e.line, original: e.original, createdTable: e.createdTable };
      }
      return { key: c.key, written: c.written, ...('previous' in c ? { previous: c.previous } : {}), ...('added' in c && Array.isArray(c.added) ? { added: c.added } : {}), ...(edit ? { edit } : {}), ...('owned' in c && c.owned === false ? { owned: false as const } : {}) };
    });
    return { file: f.file, format: f.format, changes };
  });
  return { v: 1, settings, files, warnings: v.warnings };
}

export function readInstalledSideDoors(home: string): State | null { return stateOf(stateFile(home, 'side-doors.json')); }

export async function writeSideDoorConfigs(env: WriterEnv, runtimes: readonly string[], settings: BrokerSideDoors): Promise<void> {
  if (env.mode !== 'user') return;
  refuseRootIntoUserHome(env);
  await withFileLock(stateFile(env.paths.home, 'locks'), 'broker-side-doors', () => {
    const manifest = stateFile(env.paths.home, 'side-doors.json'), old = stateOf(manifest);
    const desired = new Map<string, { format: 'json' | 'toml'; arrays: Array<{ key: string[]; values: unknown[] }>; values: Array<{ key: string[]; value: unknown }> }>();
    const warnings: string[] = [];
    const target = (file: string, format: 'json' | 'toml') => {
      let t = desired.get(file);
      if (!t) { t = { format, arrays: [], values: [] }; desired.set(file, t); }
      return t;
    };
    if (settings.enabled) for (const runtime of new Set(runtimes)) {
      const spec = connector(runtime)?.hookInstall?.user;
      if (!spec) { warnings.push(`${runtime}: no native user-settings writer; the server policy still applies`); continue; }
      const nf = spec.nativeFloor;
      if (nf && isNativeFloorRuntime(nf.compiler)) {
        const rules = compileNativeFloor(nf.compiler, { ...(nf.homeRules === 'absolute' ? { homeDir: env.paths.home } : {}), credentialDenyPaths: settings.denyPaths }).rules.filter((r) => r.riskId === 'secrets.standing-credential').map((r) => r.rule);
        if (rules.length) target(resolveInstallFile(env.platform, nf.file, env.paths), 'json').arrays.push({ key: nf.key.split('.'), values: rules });
        else warnings.push(`${runtime}: its native syntax has no user-level credential-file read deny; server hooks remain required`);
      }
      if (runtime === 'codex') {
        const file = join(env.paths.env.CODEX_HOME || join(env.paths.home, '.codex'), 'config.toml');
        const doc = parseToml(read(file) ?? '');
        if (tomlGet(doc, ['shell_environment_policy', 'filters']) !== undefined) throw new WriterError('conflict', `${file}: ChatGPT (Codex) forbids combining filters with legacy exclude; configure one form explicitly before applying the tenant opt-in`);
        target(file, 'toml').arrays.push({ key: ['shell_environment_policy', 'exclude'], values: settings.codexEnvExcludes });
      }
      if (runtime === 'claude-code') {
        const file = resolveInstallFile(env.platform, spec.file, env.paths), doc = parseJsonObject(read(file) ?? '{}', file);
        if (tomlGet(doc, ['sandbox', 'enabled']) !== true) { warnings.push('Claude Code sandbox is not enabled: sandbox credentials and subprocess scrubbing were not written'); continue; }
        const t = target(file, 'json');
        const paths = settings.denyPaths.map((p) => p.startsWith('**/') ? `~/${p}` : p);
        if (settings.denyPaths.some((p) => p.startsWith('**/'))) warnings.push('User sandbox wildcard paths cover the home directory; repositories outside home need project sandbox deny rules');
        t.arrays.push({ key: ['sandbox', 'credentials', 'files'], values: paths.map((p) => ({ path: p, mode: /[*?]/.test(p) ? 'deny' : settings.claudeSandboxCredentials })) });
        t.arrays.push({ key: ['sandbox', 'credentials', 'envVars'], values: envNames.map((name) => ({ name, mode: 'deny' })) });
        if (settings.claudeEnvScrub) t.values.push({ key: ['env', 'CLAUDE_CODE_SUBPROCESS_ENV_SCRUB'], value: '1' });
        if (tomlGet(doc, ['sandbox', 'filesystem', 'disabled']) === true) warnings.push('Claude Code filesystem isolation is disabled: file deny rules cannot close the sandbox side door');
        warnings.push('Sandbox rules do not protect unsandboxed commands, hooks or MCP servers; same-user helpers are not an isolation boundary');
      }
    }
    const files: Owned[] = [], writes: Array<{ file: string; before: string | null; after: string }> = [];
    for (const file of new Set([...desired.keys(), ...(old?.files.map((f) => f.file) ?? [])])) {
      const wanted = desired.get(file), prior = old?.files.find((f) => f.file === file), format = wanted?.format ?? prior!.format;
      const before = read(file), original = before ?? (format === 'json' ? '{}\n' : '');
      let text = original;
      const doc: TomlDoc = format === 'json' ? parseJsonObject(text, file) : parseToml(text);
      const set = (key: string[], value: unknown): TomlKeyEdit | undefined => {
        let edit: TomlKeyEdit | undefined;
        if (format === 'toml') {
          const r = tomlSetKey(text, key, value === undefined ? [] : value as TomlValue);
          text = value === undefined ? tomlRestoreKey(r.text, key, { ...r.edit, original: null, createdTable: true }).text : r.text;
          edit = r.edit;
        }
        tomlPut(doc, key, value);
        return edit;
      };
      for (const c of prior?.changes ?? []) {
        if (c.owned === false) continue;
        const current = tomlGet(doc, c.key);
        if (c.added) {
          if (current === undefined) continue;
          if (current !== undefined && !Array.isArray(current)) throw new WriterError('conflict', `${file}: ${c.key.join('.')} is no longer an array`);
          if (format === 'toml' && c.edit && equal(current, c.written)) {
            text = tomlRestoreKey(text, c.key, c.edit).text;
            tomlPut(doc, c.key, c.previous);
            continue;
          }
          const values = (current as unknown[] | undefined ?? []).filter((v) => !c.added!.some((a) => equal(a, v)));
          set(c.key, values.length || c.previous !== undefined ? values : undefined);
        } else {
          if (!equal(current, c.written)) throw new WriterError('conflict', `${file}: ${c.key.join('.')} changed after installation; reconcile it before update or uninstall`);
          set(c.key, c.previous);
        }
      }
      const changes: Change[] = [];
      for (const { key, values } of wanted?.arrays ?? []) {
        const current = tomlGet(doc, key);
        if (current !== undefined && !Array.isArray(current)) throw new WriterError('conflict', `${file}: ${key.join('.')} must be an array`);
        const list = current as unknown[] | undefined ?? [], added = values.filter((v) => !list.some((x) => equal(v, x)));
        if (key[0] === 'sandbox') for (const value of added) {
          if (!value || typeof value !== 'object') continue;
          const identity = 'path' in value ? value.path : 'name' in value ? value.name : undefined;
          if (identity !== undefined && list.some((entry) => !!entry && typeof entry === 'object' && (('path' in entry && entry.path === identity) || ('name' in entry && entry.name === identity)))) throw new WriterError('conflict', `${file}: reconcile the existing credential protection for ${String(identity)} before applying the tenant setting`);
        }
        if (!added.length) { changes.push({ key, written: list, added: [], ...(current !== undefined ? { previous: current } : {}) }); continue; }
        const written = [...list, ...added];
        const edit = set(key, written); changes.push({ key, written, added, ...(current !== undefined ? { previous: current } : {}), ...(edit ? { edit } : {}) });
      }
      for (const { key, value } of wanted?.values ?? []) {
        const previous = tomlGet(doc, key);
        if (equal(previous, value)) { changes.push({ key, written: value, owned: false }); continue; }
        set(key, value); changes.push({ key, written: value, ...(previous !== undefined ? { previous } : {}) });
      }
      const after = format === 'json' ? JSON.stringify(pruneEmptyTables(doc), null, 2) + '\n' : text;
      if (format === 'toml' && !equal(pruneEmptyTables(parseToml(after)), pruneEmptyTables(doc))) throw new WriterError('unsupported', `${file}: refusing an edit that changes unrelated TOML settings`);
      if (!equal(pruneEmptyTables(format === 'json' ? parseJsonObject(original, file) : parseToml(original)), pruneEmptyTables(doc))) writes.push({ file, before, after });
      if (changes.length) files.push({ file, format, changes });
    }
    for (const { file, before, after } of writes) {
      if (before !== null) atomicWriteFile(join(stateFile(env.paths.home, 'backups', 'side-doors'), `${Date.now()}-${hash(file + before)}.config`), before, { mode: 0o600 });
      atomicWriteFile(file, after, { mode: 0o600 });
    }
    atomicWriteFile(manifest, JSON.stringify({ v: 1, settings, files, warnings } satisfies State, null, 2) + '\n', { mode: 0o600 });
  }, env.lock);
}

export async function removeSideDoorConfigs(env: WriterEnv): Promise<void> {
  if (readInstalledSideDoors(env.paths.home)) {
    await writeSideDoorConfigs(env, [], defaultBrokerSideDoors());
    unlinkSync(stateFile(env.paths.home, 'side-doors.json'));
  }
}
