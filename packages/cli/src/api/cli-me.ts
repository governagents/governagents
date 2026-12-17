/**
 * `GET /t/{slug}/api/v1/cli/me` as the CLI reads it: the
 * calling CLI login, its user and workspace, the workspace's `apiBase`, whether the user has a second
 * factor enrolled, and the user's agents with their machine, last heartbeat and last seen time.
 *
 * `governagents init` reads it after the device login (step 2: "Signed in as <email> in
 * <workspace>"), for the factor (step 6) and for the heartbeat (step 8). `governagents doctor`'s login
 * checks (`hooks-live`, `agents-per-runtime`, `region`) and the `codex-hooks-trusted` fallback
 * read it through the doctor context (`../doctor/context.ts`).
 *
 * The answer is checked before anything uses it: a field of the wrong type makes the whole answer
 * `bad-response`, never a guess. This reads each agent's `lastHeartbeatMeta` (its known fields
 * only). `limits.cli` (the helpers' body and reply sizes) is read on its own: anything missing or unreadable
 * there is today's value, never a bad response. Open source (`packages/cli`): HTTP only, through the CLI-token client.
 */
import { CliApiError, type CliApiClient } from './client';
import { cliReplyLimitsFromCliMe, type CliReplyLimits } from '../cli-limits';

export const CLI_ME_PATH = '/cli/me';

export interface CliMeAgent {
  id: string;
  slug: string;
  runtime: string;
  status: string;
  installSource: string | null;
  /** The machine row the agent was registered from, or null for an agent with none (a console agent). */
  machine: { id: string; hostname: string | null } | null;
  /** ISO 8601: the last SessionStart heartbeat, or null. */
  lastHeartbeatAt: string | null;
  /**
   * What that heartbeat said (the fields plus the `installedBy` and `payloadRuntime`), or
   * null (none yet, or a server from before this feature). Doctor's `vscode-harness` check reads it as runtime evidence.
   */
  lastHeartbeatMeta?: CliHeartbeatMeta | null;
  /** ISO 8601: the last signed request from the agent, or null. */
  lastSeenAt: string | null;
}

/** An agent's last heartbeat as `GET /cli/me` returns it (`cliHeartbeatMeta` on the server). */
export interface CliHeartbeatMeta {
  runtime: string;
  event: string;
  hookVersion: string;
  installMode: string;
  /** The hook's `--installed-by` label (`vscode-plugin`, `copilot-policy-d`), when it was given one. */
  installedBy?: string;
  /** The runtime the hook's payload detection resolved from the SessionStart payload. */
  payloadRuntime?: string;
}

export interface CliMe {
  user: { id: string; email: string };
  tenant: { slug: string; name: string | null };
  apiBase: string;
  mfaEnrolled: boolean;
  agents: CliMeAgent[];
  /** The CLI helpers' body and reply sizes (`limits.cli`), each today's value when not sent (an older server). */
  cliLimits: CliReplyLimits;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const optStr = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null);
const optTime = (v: unknown): string | null | undefined => (v === null || v === undefined ? null : typeof v === 'string' && Number.isFinite(Date.parse(v)) ? v : undefined);

/** The heartbeat's fields (nothing else is kept), null when absent, undefined when a field has the wrong type. */
function heartbeatMeta(v: unknown): CliHeartbeatMeta | null | undefined {
  if (v === null || v === undefined) return null;
  if (!isObject(v) || !str(v.runtime) || !str(v.event) || !str(v.hookVersion) || !str(v.installMode)) return undefined;
  if ((v.installedBy !== undefined && !str(v.installedBy)) || (v.payloadRuntime !== undefined && !str(v.payloadRuntime))) return undefined;
  return {
    runtime: v.runtime,
    event: v.event,
    hookVersion: v.hookVersion,
    installMode: v.installMode,
    ...(v.installedBy !== undefined ? { installedBy: v.installedBy as string } : {}),
    ...(v.payloadRuntime !== undefined ? { payloadRuntime: v.payloadRuntime as string } : {}),
  };
}

/** The answer, or null when it is not the shape `GET /cli/me` answers with. */
export function parseCliMe(body: unknown): CliMe | null {
  if (!isObject(body) || !isObject(body.user) || !isObject(body.tenant) || !Array.isArray(body.agents)) return null;
  if (!str(body.user.id) || !str(body.user.email) || !str(body.tenant.slug) || !str(body.apiBase) || typeof body.mfaEnrolled !== 'boolean') return null;
  const agents: CliMeAgent[] = [];
  for (const a of body.agents) {
    if (!isObject(a) || !str(a.id) || !str(a.slug) || !str(a.runtime) || !str(a.status)) return null;
    const heartbeat = optTime(a.lastHeartbeatAt);
    const seen = optTime(a.lastSeenAt);
    const meta = heartbeatMeta(a.lastHeartbeatMeta);
    if (heartbeat === undefined || seen === undefined || meta === undefined) return null;
    let machine: CliMeAgent['machine'] = null;
    if (a.machine !== null && a.machine !== undefined) {
      if (!isObject(a.machine) || !str(a.machine.id)) return null;
      machine = { id: a.machine.id, hostname: optStr(a.machine.hostname) };
    }
    agents.push({ id: a.id, slug: a.slug, runtime: a.runtime, status: a.status, installSource: optStr(a.installSource), machine, lastHeartbeatAt: heartbeat, lastHeartbeatMeta: meta, lastSeenAt: seen });
  }
  return { user: { id: body.user.id, email: body.user.email }, tenant: { slug: body.tenant.slug, name: optStr(body.tenant.name) }, apiBase: body.apiBase, mfaEnrolled: body.mfaEnrolled, agents, cliLimits: cliReplyLimitsFromCliMe(body.limits) };
}

/** `GET /cli/me` with the stored login. Throws what the client throws, and `CliApiError` for an answer of another shape. */
export async function readCliMe(client: Pick<CliApiClient, 'request'>): Promise<CliMe> {
  const body = await client.request<unknown>('GET', CLI_ME_PATH);
  const me = parseCliMe(body);
  if (!me) throw new CliApiError(`GET ${CLI_ME_PATH} answered with an unexpected body`, 200, body);
  return me;
}

/** The later of an agent's last heartbeat and last signed request (any hook event proves the hook ran), or null. */
export function lastHookEventAt(agent: Pick<CliMeAgent, 'lastHeartbeatAt' | 'lastSeenAt'>): string | null {
  const times = [agent.lastHeartbeatAt, agent.lastSeenAt].filter((t): t is string => t !== null);
  if (times.length === 0) return null;
  return times.reduce((a, b) => (Date.parse(b) > Date.parse(a) ? b : a));
}
