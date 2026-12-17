/**
 * `governagents doctor`'s login path: `GET /cli/me` with this machine's
 * CLI login, for the checks whose network class is `login` (`hooks-live`, `agents-per-runtime`,
 * `region`) and for the `codex-hooks-trusted` heartbeat fallback (`ctx.lastHookEvent`).
 *
 *   - The login is the one `governagents init` stored: the OS keychain, or the 0600 credentials file
 *     (`--allow-file-credentials`). A doctor context built for another home than this account's (a
 *     test's) reads only that home's credentials file, never the keychain, which belongs to the OS
 *     account, not to a directory.
 *   - The request goes only to the login's `apiBase`, and only when its host is the hook config's
 *     pinned host (`CliApiClient`), so doctor never sends the login anywhere the hook would not talk to.
 *     A login near expiry is refreshed, which rewrites the stored login; nothing else is written.
 *   - The answer is a `CliMeProbe`: `ok`, `signed-out` (no login, or one the server no longer accepts:
 *     every login check then says "sign in to check" and is never `ok`), `refused` (an HTTP refusal,
 *     `region-mismatch` among them) or `error` (the request failed).
 *
 * Open source (`packages/cli`): HTTP only, through the CLI-token client.
 */
import { configForRuntime, type ConfigResult } from '../hook/config';
import { CliApiClient, CliApiError, CliLoginRequiredError, type RefreshLock } from '../api/client';
import { lastHookEventAt, readCliMe, type CliMe, type CliMeAgent } from '../api/cli-me';
import type { CredentialStore } from '../credentials/store';

export type CliMeProbe =
  | { state: 'ok'; me: CliMe }
  | { state: 'signed-out'; reason: string }
  | { state: 'refused'; status: number; error: string | null; detail: string; body: Record<string, unknown> | null }
  | { state: 'error'; reason: string };

/** What every login check says, as `warn`, without a usable CLI login. */
export const SIGN_IN_TO_CHECK = 'sign in to check';
export const SIGN_IN_FIX = 'run governagents init to sign in (the device login), then run governagents doctor again';
export const NO_LOGIN_REASON = 'reading the hook\'s events needs the CLI login, and this machine has none (governagents init signs in)';

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

export interface CliMeProbeOptions {
  /** Where a login may be, in order (the keychain, then the credentials file). */
  stores: () => Promise<CredentialStore[]>;
  /** The hook config's pinned host: the login is sent only there. Null when the hook has no config. */
  pinnedHost: string | null;
  fetchImpl?: typeof fetch;
  lock?: RefreshLock;
}

/** `GET /cli/me` with the first stored login (see the header). Never throws. */
export async function probeCliMe(opts: CliMeProbeOptions): Promise<CliMeProbe> {
  let held: CredentialStore | null = null;
  try {
    for (const store of await opts.stores()) {
      if (await store.read().catch(() => null)) { held = store; break; }
    }
  } catch (e) {
    return { state: 'error', reason: `the CLI login could not be read (${(e as Error).message})` };
  }
  if (!held) return { state: 'signed-out', reason: NO_LOGIN_REASON };
  const client = new CliApiClient({ store: held, pinnedHost: opts.pinnedHost, ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}), ...(opts.lock ? { lock: opts.lock } : {}) });
  try {
    return { state: 'ok', me: await readCliMe(client) };
  } catch (e) {
    if (e instanceof CliLoginRequiredError) return { state: 'signed-out', reason: `${e.message}` };
    if (e instanceof CliApiError && e.status > 0) {
      const body = isObject(e.body) ? e.body : null;
      return { state: 'refused', status: e.status, error: typeof body?.error === 'string' ? body.error : null, detail: e.message, body };
    }
    return { state: 'error', reason: e instanceof Error ? e.message : String(e) };
  }
}

/** The agent this machine's hook of `runtime` signs as (`configForRuntime`), as `GET /cli/me` lists it; or why there is none. */
export function agentForRuntime(probe: Extract<CliMeProbe, { state: 'ok' }>, config: ConfigResult, runtime: string): { agent: CliMeAgent; agentId: string } | { agent: null; agentId: string | null; why: string } {
  if (!config.ok) return { agent: null, agentId: null, why: 'the hook has no usable configuration (see hook-config)' };
  const agentId = configForRuntime(config.config, runtime).agentId;
  const agent = probe.me.agents.find((a) => a.id === agentId);
  if (!agent) return { agent: null, agentId, why: `the agent this machine's hook signs ${runtime} calls as (${agentId}) is not one of ${probe.me.user.email}'s agents in ${probe.me.tenant.slug}` };
  return { agent, agentId };
}

/**
 * The hook-event evidence (`ctx.lastHookEvent`), from `GET /cli/me`: the later of the runtime's
 * agent's last heartbeat and last signed request.
 */
export function hookEventFromProbe(probe: CliMeProbe, config: ConfigResult, runtime: string): { state: 'seen'; at: string } | { state: 'never' } | { state: 'unavailable'; reason: string } {
  if (probe.state === 'signed-out') return { state: 'unavailable', reason: probe.reason };
  if (probe.state === 'refused') return { state: 'unavailable', reason: `GET /cli/me was refused (${probe.detail})` };
  if (probe.state === 'error') return { state: 'unavailable', reason: `GET /cli/me failed (${probe.reason})` };
  const found = agentForRuntime(probe, config, runtime);
  if (!found.agent) return { state: 'unavailable', reason: found.why };
  const at = lastHookEventAt(found.agent);
  return at ? { state: 'seen', at } : { state: 'never' };
}
