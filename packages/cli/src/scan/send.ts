/**
 * Sending the scan summary when signed in. Two halves, so the report can say before it prints whether anything will
 * leave the machine:
 *
 *   - `resolveScanTarget` (local only, no request): the CLI login `governagents init` stored (the OS
 *     keychain, or the 0600 credentials file), and this account's hook config (`~/.swayantra/config.json`
 *     or the managed file), which names this machine's agents and the pinned host. No login: `signed-out`,
 *     and the scan makes no network call at all (the rule). A login without a usable hook config, or
 *     for another workspace than the config's, is `not-sendable` with why: there is no machine record
 *     to send to, and nothing is sent.
 *   - `sendScanSummary` (two requests, plus the token refresh when the access token is about to
 *     expire, all through the CLI-token client, so only to the login's
 *     `apiBase` and only when its host is the config's pinned host): `GET /cli/me` to find this
 *     machine's record (the machine of the first of the config's agents that is the user's), then
 *     `POST /cli/machines/{id}/scan` with the summary, and nothing else. The machine id file never
 *     leaves the machine; the server knows the machine by the agents init registered. The
 *     `/cli/me` answer's `limits.cli` (the helpers' body and reply sizes) is kept in
 *     `<state dir>/limits.json` for `governagents http`, `llm`, `rules sync` and `copy`.
 *
 * The summary is `./summary.ts`'s: no value, fingerprint or path. Open source (`packages/cli`): HTTP
 * only, no tenant or database code.
 */
import { CliApiClient, CliApiError, CliLoginRequiredError, type RefreshLock } from '../api/client';
import { readCliMe } from '../api/cli-me';
import { saveCliLimits, type CliReplyLimits } from '../cli-limits';
import type { CredentialStore, StoredCliLogin } from '../credentials/store';
import type { ConfigResult, HookConfig } from '../hook/config';
import type { ScanSummary } from './summary';

export type ScanTarget =
  /** No CLI login on this machine: nothing is sent and no request is made. */
  | { state: 'signed-out' }
  /** `--no-send`. */
  | { state: 'disabled' }
  /** Signed in, but there is no machine record to send to (why says so); nothing is sent. */
  | { state: 'not-sendable'; workspace: string; reason: string }
  | { state: 'ready'; workspace: string; store: CredentialStore; login: StoredCliLogin; config: HookConfig };

export type ScanSendResult =
  | { state: 'sent'; workspace: string; machineId: string; hostname: string | null; scanId: string }
  | { state: 'not-sent'; workspace: string; reason: string };

export interface ResolveScanTargetOptions {
  /** Where a login may be, in order (the keychain, then the credentials file). */
  stores: () => Promise<CredentialStore[]>;
  /** This account's hook config, as doctor's context loaded it. */
  config: ConfigResult;
}

/** The first stored login, or null; a store that cannot be read is skipped. */
async function storedLogin(stores: () => Promise<CredentialStore[]>): Promise<{ store: CredentialStore; login: StoredCliLogin } | null> {
  let list: CredentialStore[];
  try {
    list = await stores();
  } catch {
    return null;
  }
  for (const store of list) {
    const login = await store.read().catch(() => null);
    if (login) return { store, login };
  }
  return null;
}

/** Whether this run will send, from local files only (see the header). */
export async function resolveScanTarget(opts: ResolveScanTargetOptions): Promise<ScanTarget> {
  const held = await storedLogin(opts.stores);
  if (!held) return { state: 'signed-out' };
  const workspace = held.login.tenant.slug;
  if (!opts.config.ok) return { state: 'not-sendable', workspace, reason: 'this machine has no Govern Agents hook configuration, so no machine record to send to (governagents init sets it up)' };
  const config = opts.config.config;
  if (config.tenant !== workspace) return { state: 'not-sendable', workspace, reason: `this machine's agents are in the workspace ${config.tenant}, and the CLI login is for ${workspace} (governagents init signs in again)` };
  return { state: 'ready', workspace, store: held.store, login: held.login, config };
}

/** The agent ids the config names for this account: its own, then one per runtime. */
export function configAgentIds(config: Pick<HookConfig, 'agentId' | 'runtimeAgents'>): string[] {
  const ids = [config.agentId, ...Object.values(config.runtimeAgents ?? {}).map((a) => a.agentId)];
  return [...new Set(ids.filter((id) => typeof id === 'string' && id.length > 0))];
}

export interface SendScanSummaryOptions {
  fetchImpl?: typeof fetch;
  lock?: RefreshLock;
  /**
   * Keep the CLI helpers' body and reply sizes from the same `GET /cli/me` answer (`governagents http`, `llm`,
   * `rules sync` and `copy` read them). Default: `<state dir>/limits.json`; never throws.
   */
  saveLimits?: (stateDir: string | undefined, limits: CliReplyLimits) => boolean;
}

/** `GET /cli/me`, then `POST /cli/machines/{id}/scan` (see the header). Never throws. */
export async function sendScanSummary(target: Extract<ScanTarget, { state: 'ready' }>, summary: ScanSummary, opts: SendScanSummaryOptions = {}): Promise<ScanSendResult> {
  const { workspace } = target;
  const client = new CliApiClient({ store: target.store, pinnedHost: target.config.pinnedHost, ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}), ...(opts.lock ? { lock: opts.lock } : {}) });
  try {
    const me = await readCliMe(client);
    (opts.saveLimits ?? saveCliLimits)(target.config.stateDir, me.cliLimits);
    const ids = configAgentIds(target.config);
    const agent = ids.map((id) => me.agents.find((a) => a.id === id && a.machine !== null)).find((a) => a !== undefined);
    if (!agent?.machine) return { state: 'not-sent', workspace, reason: `none of the agents this machine's hook config names is one of ${me.user.email}'s agents with a machine in ${workspace} (governagents init registers them)` };
    const at = `/cli/machines/${encodeURIComponent(agent.machine.id)}/scan`;
    const post = (body: ScanSummary) => client.request<{ scan?: { id?: unknown } }>('POST', at, body);
    const answer = await post(summary).catch((e: unknown) => {
      // A service from before `sandbox` refuses a field it does not know: the rest of the scan still goes.
      if (e instanceof CliApiError && e.status === 400 && summary.runtimes.some((r) => r.sandbox)) return post({ ...summary, runtimes: summary.runtimes.map(({ sandbox: _, ...r }) => r) });
      throw e;
    });
    const scanId = typeof answer.scan?.id === 'string' ? answer.scan.id : '';
    return { state: 'sent', workspace, machineId: agent.machine.id, hostname: agent.machine.hostname, scanId };
  } catch (e) {
    if (e instanceof CliLoginRequiredError) return { state: 'not-sent', workspace, reason: e.message };
    if (e instanceof CliApiError) return { state: 'not-sent', workspace, reason: e.message };
    return { state: 'not-sent', workspace, reason: `the request failed (${e instanceof Error ? e.message : String(e)})` };
  }
}
