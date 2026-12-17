/**
 * Registering this machine's agents and rotating their keys. HTTP only, through the CLI-token client
 * (`../api/client.ts`); the keys stay on the machine (`./keys.ts`).
 *
 *   - `registerAgent(deps, runtime)`: `POST /cli/agents` with the runtime, this machine's
 *     `machineKeyHash` (never the machine id) and a public key, and installs the private key as
 *     `~/.swayantra/keys/<agentId>.pem` (0600) with its fingerprint key. When the caller knows
 *     the agent (`knownAgentId`, from `~/.swayantra/config.json`) and its key file is there, that
 *     key is sent again, so a re-run of `init` is a no-op (200, nothing written). An agent that holds
 *     another key answers 409 `key-rotation-required`: that is `rotation-required` here, and nothing
 *     is installed.
 *   - `rotateAgentKey(deps, agentId)`: run after a fresh device login (the server refuses a rotation
 *     whose login is older than 10 minutes). `POST /cli/agents/{id}/keys` adds the new key beside the
 *     old one; the new key is installed (the old file kept as `.pem.previous`); the user is asked to
 *     confirm; `POST /cli/agents/{id}/keys/{keyId}/confirm` revokes the old key on the server (which
 *     emails the owner) and the old file is removed. Declined: the old key file is put back, and the
 *     old key, which the server never revoked, keeps working (the new key stays registered, held by no
 *     one, until a later confirmed rotation revokes it). A confirm that fails keeps the new key, which
 *     the server accepts either way.
 *
 * Entry point: `governagents init --rotate-key`. No new top-level command.
 */
import * as os from 'node:os';
import { CliApiError, type CliApiClient } from '../api/client';
import { discardPendingAgentKey, ensureMachineId, generatePendingAgentKey, installAgentKey, loadAgentKey, removePreviousAgentKey, restorePreviousAgentKey, type KeyFileOptions } from './keys';

/** The runtimes `POST /cli/agents` takes (`CLI_AGENT_RUNTIMES` on the server). */
export const CLI_AGENT_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode'] as const;
export type CliAgentRuntime = (typeof CLI_AGENT_RUNTIMES)[number];

export interface AgentRegistrationDeps extends KeyFileOptions {
  client: Pick<CliApiClient, 'request'>;
  /** `~/.swayantra` (`userStateDir()`). */
  stateDir: string;
  /** What the device reports (default: this machine's hostname, platform and arch). */
  device?: { hostname?: string | null; os?: string | null; arch?: string | null };
}

interface RegisterAnswer {
  agent: { id: string; slug: string; runtime: string; status: string };
  key: { id: string; fingerprint: string };
  machine: { id: string; hostname: string | null };
  created: boolean;
  keyAdded: boolean;
  seat: { id: string; kind: string; overCap: boolean; created: boolean } | null;
  tenant: { slug: string };
  apiBase: string;
}

export type RegisterAgentResult =
  | { status: 'registered'; agentId: string; slug: string; keyId: string; fingerprint: string; keyPath: string; machineId: string; created: boolean; seat: RegisterAnswer['seat']; apiBase: string; tenantSlug: string }
  /** The agent for this runtime on this machine already holds another key: offer `governagents init --rotate-key`. */
  | { status: 'rotation-required'; agentId: string };

function device(deps: AgentRegistrationDeps): { hostname: string | null; os: string | null; arch: string | null } {
  return { hostname: deps.device?.hostname ?? os.hostname(), os: deps.device?.os ?? process.platform, arch: deps.device?.arch ?? process.arch };
}

/** The `reason` of a refusal (`problem+json` extras), when there is one. */
function reasonOf(err: unknown): string | null {
  if (!(err instanceof CliApiError) || !err.body || typeof err.body !== 'object') return null;
  const r = (err.body as Record<string, unknown>).reason;
  return typeof r === 'string' ? r : null;
}

/**
 * Register this machine's agent for `runtime` (see the header). Throws `CliApiError` for any other
 * refusal: 402 (`plan-limit-reached`: the seat cap or the agents limit; `feature-not-in-plan`: the
 * runtime), 409 (`agent-suspended`, `key-exists`, `machine-managed`), 503 (retry).
 */
export async function registerAgent(deps: AgentRegistrationDeps, runtime: CliAgentRuntime, opts: { knownAgentId?: string | null } = {}): Promise<RegisterAgentResult> {
  const machine = ensureMachineId(deps.stateDir, deps);
  if (!machine.ok) throw new Error(`cannot use this machine's id: ${machine.reason}`);
  const known = opts.knownAgentId ? loadAgentKey(deps.stateDir, opts.knownAgentId, deps) : null;
  const pending = known?.ok ? null : generatePendingAgentKey(deps.stateDir, deps);
  if (pending && !pending.ok) throw new Error(`cannot create the agent key: ${pending.reason}`);
  const publicKey = known?.ok ? known.publicKey : pending!.ok ? pending!.key.publicKey : '';
  let answer: RegisterAnswer;
  try {
    answer = await deps.client.request<RegisterAnswer>('POST', '/cli/agents', { runtime, publicKey, machine: { machineKeyHash: machine.machineKeyHash, ...device(deps) } });
  } catch (err) {
    if (pending?.ok) discardPendingAgentKey(pending.key, deps);
    if (err instanceof CliApiError && err.status === 409 && reasonOf(err) === 'key-rotation-required') {
      const agentId = (err.body as Record<string, unknown>).agentId;
      return { status: 'rotation-required', agentId: typeof agentId === 'string' ? agentId : '' };
    }
    // The known key belongs to an agent the server no longer offers for this machine (retired, say): start with a new key.
    if (known?.ok && err instanceof CliApiError && err.status === 409 && reasonOf(err) === 'key-exists') return registerAgent(deps, runtime, {});
    throw err;
  }
  let keyPath: string;
  if (known?.ok && known.file && answer.agent.id === opts.knownAgentId) {
    keyPath = known.file;
  } else {
    if (!pending?.ok) throw new Error('the server returned another agent than the one whose key was sent');
    const installed = installAgentKey(pending.key, answer.agent.id, deps);
    if (!installed.ok) {
      discardPendingAgentKey(pending.key, deps);
      throw new Error(`the agent is registered, but its key could not be saved: ${installed.reason}. Run \`governagents init --rotate-key\` to give it a new key.`);
    }
    keyPath = installed.keyPath;
  }
  return {
    status: 'registered',
    agentId: answer.agent.id,
    slug: answer.agent.slug,
    keyId: answer.key.id,
    fingerprint: answer.key.fingerprint,
    keyPath,
    machineId: answer.machine.id,
    created: answer.created,
    seat: answer.seat,
    apiBase: answer.apiBase,
    tenantSlug: answer.tenant.slug,
  };
}

export interface RotateAgentKeyDeps extends AgentRegistrationDeps {
  /** Asked once the new key is registered and installed; true confirms (revokes the old key). */
  confirm: (info: { agentId: string; newKeyId: string; fingerprint: string }) => Promise<boolean>;
}

export type RotateAgentKeyResult =
  | { status: 'confirmed'; agentId: string; keyId: string; fingerprint: string; keyPath: string; revokedKeyIds: string[] }
  /** The old key file is back and the old key still works; the new key is registered but held by no one. */
  | { status: 'declined'; agentId: string }
  /** `POST /cli/agents/{id}/keys` answered 403 fresh-login-required: sign in again (a device login), then retry. */
  | { status: 'fresh-login-required'; agentId: string };

/** Rotate `agentId`'s key (see the header). Throws `CliApiError` for any other refusal, and on a failed confirm (the new key stays in place). */
export async function rotateAgentKey(deps: RotateAgentKeyDeps, agentId: string): Promise<RotateAgentKeyResult> {
  const pending = generatePendingAgentKey(deps.stateDir, deps);
  if (!pending.ok) throw new Error(`cannot create the new agent key: ${pending.reason}`);
  let started: { key: { id: string; fingerprint: string } };
  try {
    started = await deps.client.request('POST', `/cli/agents/${encodeURIComponent(agentId)}/keys`, { publicKey: pending.key.publicKey });
  } catch (err) {
    discardPendingAgentKey(pending.key, deps);
    if (err instanceof CliApiError && err.status === 403 && reasonOf(err) === 'fresh-login-required') return { status: 'fresh-login-required', agentId };
    throw err;
  }
  const installed = installAgentKey(pending.key, agentId, { ...deps, keepPrevious: true });
  if (!installed.ok) {
    discardPendingAgentKey(pending.key, deps);
    throw new Error(`the new key is registered, but it could not be saved: ${installed.reason}. The old key still works.`);
  }
  if (!(await deps.confirm({ agentId, newKeyId: started.key.id, fingerprint: started.key.fingerprint }))) {
    restorePreviousAgentKey(deps.stateDir, agentId, deps);
    return { status: 'declined', agentId };
  }
  let confirmed: { revokedKeyIds: string[] };
  // A failed confirm keeps the new key in place: the server accepts it whether or not the confirm reached it (the old
  // key may already be revoked), and the old file stays as .pem.previous until a later rotation is confirmed.
  confirmed = await deps.client.request('POST', `/cli/agents/${encodeURIComponent(agentId)}/keys/${encodeURIComponent(started.key.id)}/confirm`, {});
  removePreviousAgentKey(deps.stateDir, agentId, deps);
  return { status: 'confirmed', agentId, keyId: started.key.id, fingerprint: started.key.fingerprint, keyPath: installed.keyPath, revokedKeyIds: confirmed.revokedKeyIds ?? [] };
}
