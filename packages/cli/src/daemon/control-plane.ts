import { readFileSync } from 'node:fs';
import { rootCertificates } from 'node:tls';
import { HEADER_KEY_ID, signedHeaders } from '@governagents/agent-identity';
import { configForRuntime, currentAccount, loadHookConfig, readAgentKey, type ConfigResult, type HookConfig, type KeyResult, type OsAccount } from '../hook/config';
import { hookFetch, type HookFetch } from '../hook/http-client';
import { fileSequenceStore, type HookSequence } from '../hook/sequence';
import type { PrivateFiles } from '../platform/host';
import { DaemonError, NO_LEASE } from './protocol';
import { daemonAccountFor, daemonKeyForAgent, type ManagedDaemonConfig } from './system-config';

export interface DaemonApi {
  /** `peerUid` (7.5.1): the system daemon's peer account; the user daemon passes none. */
  request(runtime: string, method: 'GET' | 'POST', suffix: string, body?: Record<string, unknown>, peerUid?: number): Promise<Record<string, unknown>>;
}

/** The key a broker call is signed with: the agent's own (user daemon) or the daemon user's (7.5.1). */
interface Signer { agentId: string; keyPath: string; keyId?: string | null }

/**
 * The daemon's own records: every lease request the daemon sends (`POST /leases/fetch`, the call that turns a
 * lease into a credential) carries the next number of the agent's daemon stream, `swayantra_seq` and
 * `swayantra_seq_epoch`, inside the signed body, as the hook's records do in the hook stream. The server records the
 * number in the `daemon` stream, so a lease request that never arrived (lost in transit, blocked, the daemon stopped
 * before it sent) shows as a gap. Status reads (`GET`) are not records and take no number.
 *
 * The store is one file per agent, `daemon-sequence.<agent id>.json` (`../hook/sequence.ts`'s format and lock), in the
 * hook's state directory for the user daemon and in the system daemon's run directory for the separate daemon user.
 * Fail-safe as the hook's: a store that cannot be written gives no number, and the request goes without one.
 */
export type DaemonNumberer = (agentId: string, config: HookConfig) => HookSequence | null;

export const daemonSequenceFileName = (agentId: string): string => `daemon-sequence.${agentId}.json`;
const AGENT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Numbers from files in `dir` (the system daemon's run directory), else in the configuration's state directory. */
export function daemonNumberer(opts: { dir?: string; uid?: number; files?: (dir: string) => PrivateFiles } = {}): DaemonNumberer {
  return (agentId, config) => {
    const dir = opts.dir ?? config.stateDir;
    if (!dir || !AGENT_ID_RE.test(agentId)) return null;
    try {
      return fileSequenceStore(dir, agentId, { uid: opts.uid, ...(opts.files ? { files: opts.files(dir) } : {}), fileName: daemonSequenceFileName(agentId) }).take();
    } catch {
      return null;
    }
  };
}

interface BrokerDeps {
  fetch?: HookFetch;
  readKey?: (keyPath: string) => KeyResult;
  /** Numbers for lease requests; absent, requests go without (as from an older daemon). */
  number?: DaemonNumberer;
}

/**
 * A server from before this feature parses the lease request strictly and answers 400 to the two number fields. The lease
 * must keep working there: a numbered request answered 400 `bad-request` is sent once more without the numbers, and when
 * that one is not also a 400, numbering stops for that server in this process (a log line says so). Nothing on the
 * server is consumed by a request it could not parse.
 */
type NumberingState = Map<string, 'off'>;

/** One signed call to `/t/{tenant}/broker{suffix}` for an agent of `config`'s workspace. */
async function brokerCall(config: HookConfig, signer: Signer, method: 'GET' | 'POST', suffix: string, value: Record<string, unknown> | undefined, deps: BrokerDeps, numbering: NumberingState = new Map()): Promise<Record<string, unknown>> {
  const key = (deps.readKey ?? readAgentKey)(signer.keyPath);
  if (!key.ok) throw new DaemonError('key-unavailable', key.reason);
  let ca: string[] = [];
  if (config.caFile) {
    ca = readFileSync(config.caFile, 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
    if (!ca.length) throw new DaemonError('invalid-ca');
  }
  const path = `/t/${config.tenant}/broker${suffix}`;
  const send = async (sent: Record<string, unknown> | undefined) => {
    const body = sent ? JSON.stringify(sent) : '';
    const reply = await (deps.fetch ?? hookFetch(config.proxy))(config.origin + path, {
      method, ...(method === 'POST' ? { body } : {}),
      headers: { ...signedHeaders({ agentId: signer.agentId, privateKeyPem: key.pem, method, path, body }), ...(signer.keyId ? { [HEADER_KEY_ID]: signer.keyId } : {}), 'content-type': 'application/json' },
      redirect: 'manual', signal: AbortSignal.timeout(30_000),
      ...(config.origin.startsWith('https:') ? { tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...ca] } } : {}),
    });
    const result: unknown = JSON.parse(await reply.text());
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw new DaemonError('invalid-control-plane-reply');
    return { status: reply.status, out: result as Record<string, unknown> };
  };
  try {
    let numbered: HookSequence | null = null;
    if (method === 'POST' && value && deps.number && numbering.get(config.origin) !== 'off') {
      try { numbered = deps.number(signer.agentId, config); } catch { numbered = null; }
    }
    let { status, out } = await send(numbered ? { ...value, swayantra_seq: numbered.seq, swayantra_seq_epoch: numbered.epoch } : value);
    if (numbered && status === 400 && out.error === 'bad-request') {
      const plain = await send(value);
      if (plain.status !== 400) {
        numbering.set(config.origin, 'off');
        process.stderr.write('governagentsd: the control plane does not take numbered lease requests yet; sending them without numbers\n');
      }
      ({ status, out } = plain);
    }
    if (status !== 200) throw new DaemonError(typeof out.error === 'string' ? out.error : 'control-plane-refused', out.error === 'no-lease' ? NO_LEASE : 'control plane refused the lease request; no credential returned');
    return out;
  } catch (e) {
    if (e instanceof DaemonError) throw e;
    throw new DaemonError('control-plane-unavailable', 'control-plane exchange failed; no credential returned');
  }
}

/**
 * The user daemon (7.2.2): the account's own configuration and its agent's key. On Windows the caller passes
 * `loadConfig` (`loadHookConfigWindows` over the platform); the POSIX account lookup is never used there.
 */
export function daemonApi(deps: { loadConfig?: () => ConfigResult } & BrokerDeps = {}): DaemonApi {
  const numbering: NumberingState = new Map();
  return {
    async request(runtime, method, suffix, value) {
      const loaded = deps.loadConfig ? deps.loadConfig() : (() => {
        const account = currentAccount();
        return account.ok ? loadHookConfig(account.account) : account;
      })();
      if (!loaded.ok) throw new DaemonError('not-configured', loaded.reason);
      const config = configForRuntime(loaded.config, runtime);
      return brokerCall(config, { agentId: config.agentId, keyPath: config.keyPath, keyId: config.keyId ?? null }, method, suffix, value, deps, numbering);
    },
  };
}

/**
 * The system daemon, run as the separate daemon user (`governagentsd --system`). For each call it takes
 * the peer's account from the daemon file (its kernel uid; an account the file does not list is refused), loads the
 * managed hook configuration as that account would (the same agent the hook signs that runtime's calls as), and signs
 * with that agent's daemon key, which only the daemon user can read. No daemon key for the agent: refused, never the
 * developer's hook key. Only a managed configuration of the daemon file's workspace is used.
 */
export function systemDaemonApi(deps: { daemon: ManagedDaemonConfig; loadConfig?: (account: OsAccount) => ConfigResult } & BrokerDeps): DaemonApi {
  const numbering: NumberingState = new Map();
  return {
    async request(runtime, method, suffix, value, peerUid) {
      if (peerUid === undefined) throw new DaemonError('peer-unknown', 'the peer account is unknown; no credential returned');
      const served = daemonAccountFor(deps.daemon, peerUid);
      if (!served) throw new DaemonError('account-not-served', 'this account is not served by the managed lease daemon; no credential returned');
      // The managed file names its keys by absolute path, so the account's home is never read (no user file fallback either).
      const account: OsAccount = { name: served.name, uid: peerUid, home: '/nonexistent' };
      const loaded = (deps.loadConfig ?? ((a: OsAccount) => loadHookConfig(a)))(account);
      if (!loaded.ok) throw new DaemonError('not-configured', loaded.reason);
      if (loaded.config.source !== 'managed') throw new DaemonError('not-configured', 'the managed lease daemon serves the managed configuration only; no credential returned');
      if (loaded.config.tenant !== deps.daemon.tenant || loaded.config.pinnedHost !== deps.daemon.pinnedHost) throw new DaemonError('workspace-mismatch', 'the managed configuration names another workspace than the daemon file; no credential returned');
      const config = configForRuntime(loaded.config, runtime);
      const key = daemonKeyForAgent(served.account, config.agentId);
      if (!key) throw new DaemonError('daemon-key-unavailable', 'no daemon key for this agent; ask your device management admin to run the managed installer again; no credential returned');
      return brokerCall(config, { agentId: config.agentId, keyPath: key.keyPath, keyId: key.keyId ?? null }, method, suffix, value, deps, numbering);
    },
  };
}
