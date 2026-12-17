/**
 * The managed install's hook configuration, `/etc/governagents/config.json` (the managed format), as `governagents install --managed` writes it:
 *
 *   {
 *     "version": 1, "url": "<apiBase>", "pinnedHost": "<its host>", "tenant": "<slug>",
 *     "machineId": "<agent_machines.id, as POST /fleet/enroll answered>",      // init reads it for the claim (5.7.1)
 *     "bundlePublicKeys": ["<kid>:<key>"],                                      // the offline bundle's signing key
 *     "agents": {
 *       "<os user>": { "agentId": "<first runtime's agent>", "keyPath": "/etc/governagents/keys/<uid>/<runtime>.pem", "keyId": "<id>",
 *                      "runtimeAgents": { "<runtime>": { "agentId": …, "keyPath": … }, … } }
 *     },
 *     "caFile"?, "proxy"?, "offline"?,                                           // the admin's, kept while the pin is the same
 *     "enrollOrigin"?: "<--url>"                                                // only when it differs from url (a regional apiBase)
 *   }
 *
 * One agent per OS account, machine and runtime: the hook signs a runtime's calls with that runtime's
 * agent (`configForRuntime`), and the account's first runtime is also its own agent, which `init` signs the owner
 * claim with. The file is root-owned, mode 0644 (every account's hook reads it; 1.4 refuses one that is writable by
 * group or others), and holds no secret: each key is its own file. Every write is checked first with the hook's own
 * parser for each account (`parseHookConfig`), so the installer never writes a file the hook would refuse.
 *
 * Open source (`packages/cli`): no tenant or database code.
 */
import * as path from 'node:path';
import { parseHookConfig, MANAGED_CONFIG_PATH, type OsAccount } from '../hook/config';

export { MANAGED_CONFIG_PATH };

/** One runtime's agent in an account's entry. */
export interface ManagedRuntimeAgent {
  agentId: string;
  keyPath: string;
  keyId?: string;
}

/** An account's entry: its runtimes' agents, in enrollment order (the first is the account's own agent). */
export interface ManagedAccountAgents {
  osUser: string;
  runtimes: ReadonlyArray<{ runtime: string; agent: ManagedRuntimeAgent }>;
}

export interface ManagedConfigInput {
  /** The workspace's `apiBase` (an origin). */
  url: string;
  tenant: string;
  machineId: string;
  bundlePublicKeys: string[];
  accounts: readonly ManagedAccountAgents[];
  caFile?: string | null;
  proxy?: string | null;
  offline?: { mode?: string; stale?: string } | null;
  /** The `--url` origin the installer enrolled through; written only when it is not `url` (the hook ignores it, as it ignores `machineId`). */
  enrollOrigin?: string | null;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The file's document. */
export function renderManagedConfig(input: ManagedConfigInput): Record<string, unknown> {
  const url = new URL(input.url);
  const agents: Record<string, unknown> = {};
  for (const a of input.accounts) {
    if (a.runtimes.length === 0) continue;
    const own = a.runtimes[0]!.agent;
    const runtimeAgents: Record<string, { agentId: string; keyPath: string }> = {};
    for (const r of a.runtimes) runtimeAgents[r.runtime] = { agentId: r.agent.agentId, keyPath: r.agent.keyPath };
    agents[a.osUser] = { agentId: own.agentId, keyPath: own.keyPath, ...(own.keyId ? { keyId: own.keyId } : {}), runtimeAgents };
  }
  return {
    version: 1,
    url: url.origin,
    tenant: input.tenant,
    pinnedHost: url.host.toLowerCase(),
    machineId: input.machineId,
    bundlePublicKeys: input.bundlePublicKeys,
    agents,
    ...(input.caFile ? { caFile: input.caFile } : {}),
    ...(input.proxy ? { proxy: input.proxy } : {}),
    ...(input.enrollOrigin && new URL(input.enrollOrigin).origin !== url.origin ? { enrollOrigin: new URL(input.enrollOrigin).origin } : {}),
    ...(input.offline && (input.offline.mode || input.offline.stale) ? { offline: { ...(input.offline.mode ? { mode: input.offline.mode } : {}), ...(input.offline.stale ? { stale: input.offline.stale } : {}) } } : {}),
  };
}

/** The file as text, after the hook's parser accepted it for every account it names; throws, naming the reason, otherwise. */
export function managedConfigText(doc: Record<string, unknown>, accounts: readonly OsAccount[]): string {
  const text = `${JSON.stringify(doc, null, 2)}\n`;
  let url: URL | null = null;
  try { url = new URL(String(doc.url)); } catch { url = null; }
  const allowHttp = url !== null && url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  const named = isObject(doc.agents) ? Object.keys(doc.agents) : [];
  if (named.length === 0) throw new Error('refusing to write a managed configuration with no agent');
  for (const name of named) {
    const account = accounts.find((a) => a.name === name) ?? { name, uid: -1, home: '/nonexistent' };
    const parsed = parseHookConfig(text, { source: 'managed', account, path: MANAGED_CONFIG_PATH, allowHttp });
    if (!parsed.ok) throw new Error(`refusing to write a managed configuration the hook would refuse for ${name}: ${parsed.reason}`);
  }
  return text;
}

/** What an existing managed file names for an account (its runtimes' agents), when it is the same workspace. */
export function existingAccountAgents(doc: Record<string, unknown> | null, osUser: string): Record<string, ManagedRuntimeAgent> {
  const out: Record<string, ManagedRuntimeAgent> = {};
  if (!doc || !isObject(doc.agents)) return out;
  const e = Object.prototype.hasOwnProperty.call(doc.agents, osUser) ? doc.agents[osUser] : undefined;
  if (!isObject(e)) return out;
  if (isObject(e.runtimeAgents)) {
    for (const [runtime, v] of Object.entries(e.runtimeAgents)) {
      // A Windows managed file names `C:\ProgramData\GovernAgents\keys\…` (absolute by Windows rules on any host).
      if (isObject(v) && typeof v.agentId === 'string' && typeof v.keyPath === 'string' && (path.isAbsolute(v.keyPath) || /^[A-Za-z]:\\/.test(v.keyPath))) out[runtime] = { agentId: v.agentId, keyPath: v.keyPath, ...(v.agentId === e.agentId && typeof e.keyId === 'string' ? { keyId: e.keyId } : {}) };
    }
  }
  return out;
}

/**
 * Whether an existing managed file is for the same workspace as `--url` and `--tenant`: the same tenant, and the pinned
 * host is `--url`'s, or the file says it was enrolled through `--url` (`enrollOrigin`: the workspace's API address is
 * a regional one).
 */
export function sameWorkspace(doc: Record<string, unknown> | null, tenant: string, origin: string): boolean {
  if (!doc || doc.tenant !== tenant || typeof doc.pinnedHost !== 'string') return false;
  const u = new URL(origin);
  return doc.pinnedHost.toLowerCase() === u.host.toLowerCase() || doc.enrollOrigin === u.origin;
}
