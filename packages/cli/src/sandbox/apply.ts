/**
 * Writing the suggested sandbox settings (`@governagents/connectors`, `agent-sandbox.ts`) into a person's own tools, and
 * taking them out again. macOS and Linux.
 *
 *   - Only what is missing is added. A value the person set stays, except the one that turns the sandbox on.
 *   - `<state folder>/sandbox.json` records what was added. `removeSandbox` puts a file nobody changed since back byte for
 *     byte, and takes only our part out of one that was.
 *   - The file as it was is kept under `<state folder>/backups/sandbox/`.
 *   - A file that does not read, or that says something our settings cannot go beside, is left alone with the reason.
 */
import {
  claudeCodeSandbox, codexSandbox, codexSandboxToml, copilotSandbox, cursorSandbox, sandboxGitEnv,
  CODEX_SANDBOX_PROFILE, SANDBOX_CACHE_DIRS, SANDBOX_GIT_STAND_INS, SAVED_KEY_PATHS, SAVED_LOGIN_PATHS,
  type AgentSandboxOptions, type AgentSandboxRuntime, type SandboxJson,
} from '@governagents/connectors';
import { mkdirSync } from 'node:fs';
import { backupsDir, configFileCandidates, locksDir, stateDir } from '../platform/index';
import { BackupStore, defaultExec, jsonEqual, parseJsonObject, posixWriterFs, refuseRootIntoUserHome, serializeJson, sha256Of, WriterError, type JsonObject } from '../writers/common';
import type { WriterFs } from '../writers/fs';
import { parseToml, tomlGet, tomlReplaceTable, tomlRemoveTable, tomlRestoreKey, tomlSetKey, type TomlKeyEdit } from '../writers/toml-edit';
import type { WriterEnv } from '../writers/types';

export const SANDBOX_RECORD = 'sandbox.json';
export const SANDBOX_GIT_IGNORE = 'sandbox.gitignore';

export interface SandboxChoices { hosts: string[]; keepLogins: boolean; certificateChecks: boolean }
export const NO_CHOICES: SandboxChoices = Object.freeze({ hosts: [], keepLogins: false, certificateChecks: false }) as SandboxChoices;

interface Added { key: string[]; values: unknown[]; hadList: boolean }
interface Scalar { key: string[]; value: unknown; had: boolean; previous?: unknown }
export interface SandboxFileRecord {
  file: string;
  /** The copy of the file as it was, or null when there was no file. */
  backup: string | null;
  after: string;
  added: Added[];
  set: Scalar[];
  toml?: Array<{ key: string[]; edit: TomlKeyEdit }>;
}
export interface SandboxRecord { v: 1; choices: SandboxChoices; tools: Partial<Record<AgentSandboxRuntime, SandboxFileRecord>> }

const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);
const fsOf = (env: WriterEnv): WriterFs => env.fs ?? posixWriterFs;
const unlink = (fs: WriterFs, p: string): void => { if (fs.lstat(p)) fs.unlink(p); };
const recordPath = (env: WriterEnv) => fsOf(env).path.join(stateDir(env.platform, env.paths), SANDBOX_RECORD);
const storeOf = (env: WriterEnv) => new BackupStore(fsOf(env).path.join(backupsDir(env.platform, env.paths), 'sandbox'), fsOf(env));

/** What we wrote on this computer; empty when nothing, or when the record does not read. */
export function readSandboxRecord(env: WriterEnv): SandboxRecord {
  const empty: SandboxRecord = { v: 1, choices: { ...NO_CHOICES }, tools: {} };
  try {
    const v = JSON.parse(fsOf(env).readFile(recordPath(env))?.toString('utf8') ?? 'null') as SandboxRecord | null;
    return v?.v === 1 && isObject(v.tools as unknown) && isObject(v.choices as unknown) ? v : empty;
  } catch { return empty; }
}
function saveRecord(env: WriterEnv, r: SandboxRecord): void {
  const fs = fsOf(env);
  fs.ensurePrivateDir(stateDir(env.platform, env.paths));
  fs.atomicWrite(recordPath(env), `${JSON.stringify(r, null, 2)}\n`, { mode: 0o600 });
}

/** The settings file of each tool. */
export function sandboxFile(env: Pick<WriterEnv, 'platform' | 'paths' | 'fs'>, runtime: AgentSandboxRuntime): string {
  const P = (env.fs ?? posixWriterFs).path;
  if (runtime === 'cursor') return P.join(env.paths.home, '.cursor', 'sandbox.json');
  const id = { 'claude-code': 'claude-code.settings.user', codex: 'codex.config.user', 'copilot-cli': 'copilot-cli.settings.user' }[runtime];
  return configFileCandidates(env.platform.configFiles[id]!, env.paths)[0]!;
}

/** The file a write goes to (a link to a dotfiles folder stays a link), and its text. */
function open(fs: WriterFs, file: string): { target: string; text: string | null; bytes: Buffer | null } {
  let target = file;
  const st = fs.lstat(file);
  if (st?.kind === 'link') { try { target = fs.realpath(file); } catch { throw new WriterError('not-regular', `${file} is a link to nothing`); } }
  if (st && fs.stat(target)?.kind !== 'file') throw new WriterError('not-regular', `${file} is not a file`);
  const bytes = fs.readFile(target);
  return { target, bytes, text: bytes === null ? null : bytes.toString('utf8') };
}

/* ------------------------------------------------------------------ what to write */

export interface SandboxPlan {
  runtime: AgentSandboxRuntime;
  file: string;
  before: string | null;
  after: string;
  changed: boolean;
  /** Values the person set that differ from ours, and stay. */
  kept: string[];
  record: Omit<SandboxFileRecord, 'backup' | 'after' | 'file'>;
  /** Claude Code on Linux: git is told to skip the sandbox's empty files. */
  gitIgnore?: boolean;
}

const get = (doc: JsonObject, key: readonly string[]): unknown => key.reduce<unknown>((v, k) => (isObject(v) ? v[k] : undefined), doc);
function put(doc: JsonObject, key: readonly string[], value: unknown): void {
  let at = doc;
  for (const k of key.slice(0, -1)) { if (!isObject(at[k])) at[k] = {}; at = at[k] as JsonObject; }
  at[key.at(-1)!] = value as JsonObject[string];
}
/** Takes a key out, and every object it leaves empty. */
function drop(doc: JsonObject, key: readonly string[]): void {
  const parent = get(doc, key.slice(0, -1));
  if (!isObject(parent)) return;
  delete parent[key.at(-1)!];
  if (key.length > 1 && Object.keys(parent).length === 0) drop(doc, key.slice(0, -1));
}

/** Our settings into the person's: lists grow, a missing value is added, and one of theirs stays unless it is in `must`. */
function merge(doc: JsonObject, ours: SandboxJson, must: readonly string[], at: string[] = [], out: { added: Added[]; set: Scalar[]; kept: string[] } = { added: [], set: [], kept: [] }) {
  for (const [k, v] of Object.entries(ours)) {
    const key = [...at, k];
    const now = get(doc, key);
    if (isObject(v) && !Array.isArray(v)) {
      if (now !== undefined && !isObject(now)) throw new WriterError('conflict', `${key.join('.')} is not a group of settings`);
      merge(doc, v as SandboxJson, must, key, out);
    } else if (Array.isArray(v)) {
      if (now !== undefined && !Array.isArray(now)) throw new WriterError('conflict', `${key.join('.')} is not a list`);
      const list = (now as unknown[] | undefined) ?? [];
      const values = v.filter((x) => !list.some((y) => jsonEqual(x, y)));
      if (values.length === 0) continue;
      put(doc, key, [...list, ...values]);
      out.added.push({ key, values, hadList: now !== undefined });
    } else if (now === undefined || (must.includes(key.join('.')) && now !== v)) {
      put(doc, key, v);
      out.set.push({ key, value: v, had: now !== undefined, ...(now !== undefined ? { previous: now } : {}) });
    } else if (now !== v) out.kept.push(`${key.join('.')} stays ${JSON.stringify(now)}`);
  }
  return out;
}

const home = (env: WriterEnv, p: string) => (p.startsWith('~/') ? fsOf(env).path.join(env.paths.home, p.slice(2)) : p);

/** macOS's own folder for temporary files, as a command in a sandbox sees it. */
export function macTempDir(env: WriterEnv): string | undefined {
  if (env.platform.os !== 'darwin') return undefined;
  const r = (env.exec ?? fsOf(env).exec ?? defaultExec)('/usr/bin/getconf', ['DARWIN_USER_TEMP_DIR'], { timeoutMs: 5_000, env: {} });
  const dir = r.status === 0 ? r.stdout.trim().replace(/\/$/, '') : '';
  return dir.startsWith('/var/') ? `/private${dir}` : dir.startsWith('/') ? dir : undefined;
}

const TOOL_CACHES: ReadonlyArray<[string, string]> = [['npm', '~/.npm'], ['pnpm', '~/.local/share/pnpm'], ['bun', '~/.bun/install'], ['go', '~/go'], ['cargo', '~/.cargo']];

/** On Linux a sandbox cannot open a folder that does not exist yet, so the first install would fail: make the caches of the tools that are here. */
export function prepareCaches(env: WriterEnv): string[] {
  if (env.platform.os !== 'linux') return [];
  const fs = fsOf(env);
  const want = ['~/.cache', ...TOOL_CACHES.filter(([bin]) => fs.findExecutable(bin, env.paths.env, [])).map(([, dir]) => dir)].map((p) => home(env, p)).filter((p) => !fs.exists(p));
  for (const dir of want) mkdirSync(dir, { recursive: true, mode: 0o755 });
  return want;
}

function planJson(env: WriterEnv, runtime: AgentSandboxRuntime, text: string | null, file: string, o: AgentSandboxOptions): Omit<SandboxPlan, 'runtime' | 'file' | 'before' | 'changed'> {
  const fs = fsOf(env);
  const doc = text === null || text.trim() === '' ? {} : parseJsonObject(text, file);
  const writable = [...SANDBOX_CACHE_DIRS.map((p) => home(env, p)).filter((p) => fs.exists(p)), ...(o.tempDir ? [o.tempDir] : [])];
  const hidden = [...SAVED_KEY_PATHS, ...SAVED_LOGIN_PATHS].map((p) => home(env, p)).filter((p) => fs.exists(p));
  let gitIgnore = false;
  let r: ReturnType<typeof merge>;
  if (runtime === 'cursor') {
    r = merge(doc, cursorSandbox({ ...o, writable }), []);
    if (doc.type === 'insecure_none') { r.set.push({ key: ['type'], value: 'workspace_readwrite', had: true, previous: doc.type }); doc.type = 'workspace_readwrite'; }
  } else if (runtime === 'copilot-cli') r = merge(doc, { sandbox: copilotSandbox({ ...o, writable, hidden }) }, ['sandbox.enabled']);
  else {
    // A session with git settings of its own keeps them.
    gitIgnore = env.platform.os === 'linux' && get(doc, ['env', 'GIT_CONFIG_COUNT']) === undefined;
    const ignore = fs.path.join(stateDir(env.platform, env.paths), SANDBOX_GIT_IGNORE);
    r = merge(doc, { sandbox: claudeCodeSandbox(o), ...(gitIgnore ? { env: sandboxGitEnv(ignore) } : {}) }, ['sandbox.enabled']);
  }
  return { after: serializeJson(doc, text), kept: r.kept, record: { added: r.added, set: r.set }, ...(gitIgnore ? { gitIgnore } : {}) };
}

function planCodex(env: WriterEnv, text: string | null, file: string, o: AgentSandboxOptions): Omit<SandboxPlan, 'runtime' | 'file' | 'before' | 'changed'> {
  const fs = fsOf(env);
  let doc: ReturnType<typeof parseToml>;
  try { doc = parseToml(text ?? ''); } catch { throw new WriterError('unparsable', `${file} does not read as TOML`); }
  for (const key of ['sandbox_mode', 'sandbox_workspace_write']) if (tomlGet(doc, [key]) !== undefined) throw new WriterError('conflict', `${file} sets ${key}, and ChatGPT (Codex) then ignores permission profiles. Take ${key} out of the file and run this again`);
  const ours = codexSandbox(o);
  // On Linux only what exists: a hidden path that does not exist has not been tried there.
  if (env.platform.os === 'linux') for (const p of Object.keys(ours.filesystem)) if (!fs.exists(home(env, p))) delete ours.filesystem[p];
  let out = text ?? '';
  const toml: NonNullable<SandboxFileRecord['toml']> = [];
  const set = (key: string[], value: string | boolean) => {
    if (tomlGet(doc, key) === value) return;
    const r = tomlSetKey(out, key, value);
    out = r.text;
    toml.push({ key, edit: r.edit });
  };
  set(['default_permissions'], CODEX_SANDBOX_PROFILE);
  const proxy = tomlGet(doc, ['features', 'network_proxy']);
  set(isObject(proxy) ? ['features', 'network_proxy', 'enabled'] : ['features', 'network_proxy'], true);
  out = tomlReplaceTable(out, ['permissions', CODEX_SANDBOX_PROFILE], codexSandboxToml(ours));
  const check = parseToml(out);
  if (tomlGet(check, ['default_permissions']) !== CODEX_SANDBOX_PROFILE || !isObject(tomlGet(check, ['permissions', CODEX_SANDBOX_PROFILE, 'network', 'domains']))) throw new WriterError('unsupported', `${file} is written in a way our settings cannot go beside`);
  return { after: out, kept: [], record: { added: [], set: [], toml } };
}

/** What turning the sandbox on would write for one tool. Writes nothing; throws a `WriterError` with the reason when it cannot. */
export function planSandbox(env: WriterEnv, runtime: AgentSandboxRuntime, choices: SandboxChoices, tempDir: string | undefined): SandboxPlan {
  const fs = fsOf(env);
  const file = sandboxFile(env, runtime);
  const now = open(fs, file);
  // From the file without our part, so a second run gives what one run gives.
  const before = withoutOurs(env, runtime, now.text);
  const o: AgentSandboxOptions = { hosts: choices.hosts, keepLogins: choices.keepLogins, certificateChecks: choices.certificateChecks && env.platform.os === 'darwin', ...(tempDir ? { tempDir } : {}) };
  const p = runtime === 'codex' ? planCodex(env, before, file, o) : planJson(env, runtime, before, file, o);
  return { runtime, file, before, changed: p.after !== now.text, ...p };
}

/** The text with our part taken out: the copy when nobody changed the file since, else an edit. Null: no file was there before. */
function withoutOurs(env: WriterEnv, runtime: AgentSandboxRuntime, text: string | null): string | null {
  const rec = readSandboxRecord(env).tools[runtime];
  if (!rec || text === null) return text;
  if (sha256Of(Buffer.from(text)) === rec.after) {
    if (rec.backup === null) return null;
    try { return storeOf(env).readCopy(rec.backup).toString('utf8'); } catch { /* the copy is gone: edit instead */ }
  }
  if (runtime === 'codex') {
    let out = text;
    for (const { key, edit } of [...(rec.toml ?? [])].reverse()) out = tomlRestoreKey(out, key, edit).text;
    out = tomlRemoveTable(out, ['permissions', CODEX_SANDBOX_PROFILE]).text;
    return rec.backup === null && out.trim() === '' ? null : out;
  }
  const doc = parseJsonObject(text, rec.file);
  for (const a of rec.added) {
    const now = get(doc, a.key);
    if (!Array.isArray(now)) continue;
    const left = now.filter((x) => !a.values.some((y) => jsonEqual(x, y)));
    if (left.length === 0 && !a.hadList) drop(doc, a.key); else put(doc, a.key, left);
  }
  for (const s of rec.set) {
    if (!jsonEqual(get(doc, s.key), s.value)) continue;
    if (s.had) put(doc, s.key, s.previous); else drop(doc, s.key);
  }
  return rec.backup === null && Object.keys(doc).length === 0 ? null : serializeJson(doc, text);
}

/* ------------------------------------------------------------------ on and off */

const locked = <T>(env: WriterEnv, fn: () => T): Promise<T> => { refuseRootIntoUserHome(env); return Promise.resolve(fsOf(env).lock(locksDir(env.platform, env.paths), 'sandbox', fn, env.lock)); };

/** The person's own list of files git skips, so ours adds to it instead of replacing it. */
function ownGitIgnore(env: WriterEnv): string {
  const fs = fsOf(env);
  const exec = env.exec ?? fs.exec ?? defaultExec;
  const r = exec('git', ['config', '--global', '--type=path', 'core.excludesFile'], { timeoutMs: 5_000, env: { HOME: env.paths.home, PATH: env.paths.env.PATH, ...(env.paths.env.XDG_CONFIG_HOME ? { XDG_CONFIG_HOME: env.paths.env.XDG_CONFIG_HOME } : {}) } });
  const named = r.status === 0 ? r.stdout.trim() : '';
  const file = named || fs.path.join(env.paths.env.XDG_CONFIG_HOME || fs.path.join(env.paths.home, '.config'), 'git', 'ignore');
  try { return fs.readFile(file)?.toString('utf8') ?? ''; } catch { return ''; }
}

/** Writes one tool's plan and records it. */
export function applySandbox(env: WriterEnv, plan: SandboxPlan, choices: SandboxChoices): Promise<void> {
  return locked(env, () => {
    const fs = fsOf(env);
    const record = readSandboxRecord(env);
    const now = open(fs, plan.file);
    const old = record.tools[plan.runtime];
    let backup: string | null = null;
    if (plan.before !== null) backup = old?.backup && storeHas(env, old.backup, plan.before) ? old.backup : storeOf(env).saveCopy(plan.file, Buffer.from(plan.before), env.now?.() ?? new Date());
    if (plan.gitIgnore) fs.atomicWrite(fs.path.join(stateDir(env.platform, env.paths), SANDBOX_GIT_IGNORE), [ownGitIgnore(env).trimEnd(), '# Empty files the sandbox puts in a project (governagents sandbox)', ...SANDBOX_GIT_STAND_INS, ''].filter((l, i) => i > 0 || l !== '').join('\n'), { mode: 0o644 });
    if (plan.after !== now.text) fs.atomicWrite(now.target, plan.after, now.text === null ? { mode: 0o600 } : {});
    record.tools[plan.runtime] = { file: plan.file, backup, after: sha256Of(Buffer.from(plan.after)), ...plan.record };
    record.choices = choices;
    saveRecord(env, record);
  });
}
const storeHas = (env: WriterEnv, name: string, text: string): boolean => { try { return storeOf(env).readCopy(name).toString('utf8') === text; } catch { return false; } };

export type SandboxRemoval = { runtime: AgentSandboxRuntime; file: string; outcome: 'restored' | 'deleted' | 'edited' | 'unchanged' } | { runtime: AgentSandboxRuntime; file: string; outcome: 'failed'; reason: string };

/** Takes our settings out of every tool we wrote them for, or the ones named. One that fails is said and stays recorded. */
export function removeSandbox(env: WriterEnv, only?: readonly AgentSandboxRuntime[]): Promise<SandboxRemoval[]> {
  const todo = (Object.entries(readSandboxRecord(env).tools) as Array<[AgentSandboxRuntime, SandboxFileRecord]>).filter(([r]) => !only || only.includes(r));
  if (todo.length === 0) return Promise.resolve([]);
  return locked(env, () => {
    const fs = fsOf(env);
    const record = readSandboxRecord(env);
    const out: SandboxRemoval[] = [];
    for (const [runtime, rec] of todo) {
      try {
        const now = open(fs, rec.file);
        const same = now.bytes !== null && sha256Of(now.bytes) === rec.after;
        const next = withoutOurs(env, runtime, now.text);
        if (now.text === null || next === now.text) out.push({ runtime, file: rec.file, outcome: 'unchanged' });
        else if (next === null) { unlink(fs, now.target); out.push({ runtime, file: rec.file, outcome: 'deleted' }); }
        else { fs.atomicWrite(now.target, next, {}); out.push({ runtime, file: rec.file, outcome: same ? 'restored' : 'edited' }); }
        delete record.tools[runtime];
        if (runtime === 'claude-code') unlink(fs, fs.path.join(stateDir(env.platform, env.paths), SANDBOX_GIT_IGNORE));
      } catch (e) { out.push({ runtime, file: rec.file, outcome: 'failed', reason: e instanceof Error ? e.message : String(e) }); }
    }
    if (Object.keys(record.tools).length === 0) unlink(fs, recordPath(env)); else saveRecord(env, record);
    return out;
  });
}
