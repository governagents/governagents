/**
 * The user install's hook configuration, `~/.swayantra/config.json`, as `governagents init` writes it. The format is 1.4's (`../hook/config.ts`); this module only
 * renders, reads and writes it.
 *
 *   - `url` is the workspace's `apiBase` (its region's origin when pinned) and `pinnedHost` its host,
 *     so the hook talks to that server only.
 *   - One agent per runtime: every runtime init registered is in `runtimeAgents`, and the
 *     first one is also the file's own agent (`agentId`, `keyPath`, `keyId`), which signs a runtime the
 *     file names no agent for. `configForRuntime` in the hook picks the runtime's own agent, so a kill
 *     switch or budget on one runtime's agent never reaches another runtime's calls.
 *   - `bundlePublicKeys`: the offline bundle's signing key, as `GET /t/{slug}/agent/bundle` named it
 *     over TLS from the pinned host right after registration. A server that signs no bundle
 *     leaves the list as it was for the same server and workspace (else empty).
 *   - `caFile`, `proxy` and `offline`, which an admin or the user set for this network, are kept when
 *     the file stays pinned to the same host; entries of `runtimeAgents` for runtimes this run did not
 *     register are kept when the host and workspace are the same.
 *
 * Every write is checked first with the hook's own parser (`parseHookConfig`), so init never writes a
 * file the hook would refuse, and it is atomic: a 0600 temporary file in the 0700 `~/.swayantra`,
 * fsynced, then renamed over the old one. Open source (`packages/cli`): no tenant or database code.
 *
 * The file is `<profile>\.swayantra\config.json`, written with the primitives (`files`:
 * the folder and the file get the protected user-and-SYSTEM DACL from their creation, then `MoveFileExW`), and read
 * past a UTF-8 byte-order mark, as the Windows hook reads it.
 */
import { chmodSync, closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { parseHookConfig, userConfigFile, type OsAccount } from '../hook/config';
import type { PrivateFiles } from '../platform/host';
import { isWindowsPath } from '../platform/windows-paths';
import { activationInstallIds } from './activation';

export interface ConfigAgentEntry {
  agentId: string;
  /** Absolute, or `~/` of the account. */
  keyPath: string;
  /** The key's id (`agent_keys.id`); only the file's own agent carries it. */
  keyId?: string;
}

export interface UserConfigInput {
  /** The workspace's `apiBase`: an origin. */
  url: string;
  tenant: string;
  /** The agents init registered, in the order it registered them: runtime → agent. The first is the file's own. */
  agents: ReadonlyArray<{ runtime: string; agent: ConfigAgentEntry }>;
  /** `<kid>:<key>` entries; null when this run could not learn the signing key (the existing list is then kept). */
  bundlePublicKeys: string[] | null;
}

export type UserConfigFile = { state: 'absent'; path: string } | { state: 'ok'; path: string; doc: Record<string, unknown> } | { state: 'error'; path: string; reason: string };

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** `~/.swayantra/config.json` under a home. */
export function userConfigPath(home: string): string {
  // A Windows profile's file, as the Windows hook reads it (`loadHookConfigWindows`).
  return userConfigFile(home);
}

/** The file as JSON (not validated: init reads it to keep fields and to find this machine's agents). */
export function readUserConfigFile(file: string, read: (f: string) => string = (f) => readFileSync(f, 'utf8')): UserConfigFile {
  let text: string;
  try {
    text = read(file);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === 'ENOENT' || code === 'ENOTDIR' ? { state: 'absent', path: file } : { state: 'error', path: file, reason: `cannot read ${file} (${code ?? 'error'})` };
  }
  try {
    const doc = JSON.parse(text.replace(/^\uFEFF/, '')) as unknown;
    return isObject(doc) ? { state: 'ok', path: file, doc } : { state: 'error', path: file, reason: `${file} is not a JSON object` };
  } catch {
    return { state: 'error', path: file, reason: `${file} is not valid JSON` };
  }
}

/** The host a file is pinned to (lower case), or null. */
export function pinnedHostOf(doc: Record<string, unknown> | null): string | null {
  return doc && typeof doc.pinnedHost === 'string' && doc.pinnedHost.trim() ? doc.pinnedHost.trim().toLowerCase() : null;
}

/** The agents an existing file names: its own, and one per runtime. */
export function configuredAgents(doc: Record<string, unknown> | null): { own: ConfigAgentEntry | null; runtimes: Record<string, ConfigAgentEntry> } {
  const entry = (v: unknown): ConfigAgentEntry | null => (isObject(v) && typeof v.agentId === 'string' && typeof v.keyPath === 'string' ? { agentId: v.agentId, keyPath: v.keyPath, ...(typeof v.keyId === 'string' ? { keyId: v.keyId } : {}) } : null);
  const runtimes: Record<string, ConfigAgentEntry> = {};
  if (doc && isObject(doc.runtimeAgents)) {
    for (const [runtime, v] of Object.entries(doc.runtimeAgents)) {
      const e = entry(v);
      if (e) runtimes[runtime] = { agentId: e.agentId, keyPath: e.keyPath };
    }
  }
  return { own: doc ? entry(doc) : null, runtimes };
}

/** An absolute path under `home` as `~/…` (the form the hook expands against the account's home); else as given. */
export function tildePath(abs: string, home: string): string {
  // A Windows home compares as Windows does (`path.win32.relative` ignores case); the hook reads `~/` there too.
  const p = isWindowsPath(home) ? path.win32 : path;
  const rel = p.relative(home, abs);
  return rel && !rel.startsWith('..') && !p.isAbsolute(rel) ? `~/${rel.split(p.sep).join('/')}` : abs;
}

/** The file init writes, from this run's agents and what the existing file holds (see the header for what is kept). */
export function renderUserConfig(input: UserConfigInput, existing: Record<string, unknown> | null): Record<string, unknown> {
  if (input.agents.length === 0) throw new Error('no agent to configure');
  const url = new URL(input.url);
  const pinnedHost = url.host.toLowerCase();
  const samePin = pinnedHostOf(existing) === pinnedHost;
  const sameWorkspace = samePin && existing?.tenant === input.tenant && existing?.url === url.origin;
  const own = input.agents[0]!.agent;
  const runtimeAgents: Record<string, { agentId: string; keyPath: string }> = {};
  if (sameWorkspace) for (const [runtime, e] of Object.entries(configuredAgents(existing).runtimes)) runtimeAgents[runtime] = { agentId: e.agentId, keyPath: e.keyPath };
  for (const { runtime, agent } of input.agents) runtimeAgents[runtime] = { agentId: agent.agentId, keyPath: agent.keyPath };
  const keptKeys = sameWorkspace && Array.isArray(existing?.bundlePublicKeys) ? (existing!.bundlePublicKeys as unknown[]).filter((k): k is string => typeof k === 'string' && k !== '') : [];
  const doc: Record<string, unknown> = {
    version: 1,
    url: url.origin,
    tenant: input.tenant,
    agentId: own.agentId,
    keyPath: own.keyPath,
    ...(own.keyId ? { keyId: own.keyId } : {}),
    pinnedHost,
    bundlePublicKeys: input.bundlePublicKeys ?? keptKeys,
    runtimeAgents,
    activationInstalls: activationInstallIds(Object.keys(runtimeAgents), sameWorkspace ? existing?.activationInstalls : null),
  };
  if (samePin && existing) for (const k of ['caFile', 'proxy', 'offline'] as const) if (existing[k] !== undefined && existing[k] !== null) doc[k] = existing[k];
  return doc;
}

/** The file `init --local` writes: no workspace, no agent, no key. An existing local file's own settings are kept. */
export function renderLocalConfig(existing: Record<string, unknown> | null): Record<string, unknown> {
  return { version: 1, mode: 'local', whenItCannotAsk: existing?.mode === 'local' && existing.whenItCannotAsk === 'deny' ? 'deny' : 'allow' };
}

/** The same file with the own agent's `keyId` replaced (`init --rotate-key`). */
export function withOwnKeyId(doc: Record<string, unknown>, agentId: string, keyId: string): Record<string, unknown> {
  return doc.agentId === agentId ? { ...doc, keyId } : doc;
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

/**
 * Write the file atomically (0600, in a 0700 `~/.swayantra`), after the hook's own parser accepted
 * it. Throws, writing nothing, when the hook would refuse it. A plain-http loopback url (a local
 * control plane) is accepted here as a test build of the hook accepts it; a release hook refuses it,
 * which init says.
 */
export function writeUserConfigFile(file: string, doc: Record<string, unknown>, account: OsAccount, files?: PrivateFiles): void {
  const text = `${JSON.stringify(doc, null, 2)}\n`;
  let url: URL | null = null;
  try { url = new URL(String(doc.url)); } catch { url = null; }
  const parsed = parseHookConfig(text, { source: 'user', account, path: file, allowHttp: url !== null && url.protocol === 'http:' && LOOPBACK.has(url.hostname) });
  if (!parsed.ok && !parsed.local) throw new Error(`refusing to write a configuration the hook would refuse: ${parsed.reason}`);
  if (files) {
    // The Windows form of the 0700 folder and the 0600 file, then an atomic replace.
    const problem = files.ensureDir(files.path.dirname(file));
    if (problem) throw new Error(problem);
    if (!files.atomicReplace(file, text)) throw new Error(`${file} could not be written`);
    return;
  }
  const dir = path.dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) throw new Error(`${dir} is not a directory`);
  chmodSync(dir, 0o700);
  const tmp = path.join(dir, `.config.json.${process.pid}.${Date.now().toString(36)}.tmp`);
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    rmSync(tmp, { force: true });
    throw e;
  }
  closeSync(fd);
  chmodSync(tmp, 0o600);
  try {
    renameSync(tmp, file);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}
