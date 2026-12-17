/**
 * The control-plane client of `governagents copy`: signed-agent requests to
 * `/t/{slug}/copies…`, with the same identity, signing and transport the lease daemon uses for `/t/{slug}/broker…`
 * (`../daemon/control-plane.ts`): the hook's configuration (`../hook/config.ts`), the agent's Ed25519 key
 * (`signedHeaders`, plus the unsigned key-id hint), `hookFetch` (no proxy from the environment, explicit roots, the
 * file's private CA, no redirects).
 *
 * `--runtime` picks the runtime's own agent (`configForRuntime`), as the hook signs that runtime's calls: an approval
 * belongs to the agent whose call was held.
 */
import { readFileSync } from 'node:fs';
import { rootCertificates } from 'node:tls';
import { HEADER_KEY_ID, signedHeaders } from '@governagents/agent-identity';
import { configForRuntime, type ConfigResult, type HookConfig, type KeyResult } from '../hook/config';
import { loadCliLimits, type CliReplyLimits } from '../cli-limits';
import { hookFetch, type HookFetch } from '../hook/http-client';

/** A copy as the control plane shows it (`ChangeCopyView` in the tenant package; the CLI is open and never imports it). */
export interface CopyView {
  id: string;
  status: string;
  target: string | null;
  method: string | null;
  /** `developer-machine`: what this machine reported; `swayantra`: what Govern Agents ran itself. */
  reportedBy: string | null;
  reason: string | null;
  detail: string | null;
  summary: Record<string, unknown> | null;
  sourceName: string | null;
  deadlineAt: string | null;
  cleanup: { status: string; detail: string | null } | null;
}

export const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

/** The `copy` of a reply, or null when it has no id and status. */
export function parseCopyView(value: unknown): CopyView | null {
  if (!isRecord(value) || typeof value.id !== 'string' || !value.id || typeof value.status !== 'string') return null;
  const cleanup = isRecord(value.cleanup) && typeof value.cleanup.status === 'string' ? { status: value.cleanup.status, detail: str(value.cleanup.detail) } : null;
  return {
    id: value.id, status: value.status, target: str(value.target), method: str(value.method), reportedBy: str(value.reportedBy),
    reason: str(value.reason), detail: str(value.detail), summary: isRecord(value.summary) ? value.summary : null,
    sourceName: str(value.sourceName), deadlineAt: str(value.deadlineAt), cleanup,
  };
}

/** A refusal or failure from the control plane: the HTTP status (0 when no answer came) and its `{ error, message }`. */
export class CopyApiError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(message); }
}

export interface CopyClient {
  readonly config: HookConfig;
  /**
   * One signed call to `/t/{slug}/copies{suffix}`; resolves to the 2xx reply's JSON object, throws `CopyApiError`
   * otherwise. `timeoutMs: null` waits for the control plane, which bounds that work itself by the plan.
   */
  request(method: 'GET' | 'POST', suffix: string, body?: Record<string, unknown>, opts?: { timeoutMs?: number | null }): Promise<{ status: number; body: Record<string, unknown> }>;
}

export interface CopyClientDeps {
  loadConfig(): ConfigResult | Promise<ConfigResult>;
  readKey(keyPath: string): KeyResult;
  /** Default: `hookFetch` through the configuration's own proxy, if any. */
  fetch?: HookFetch;
  /** Reads the configuration's private CA file. Default: `readFileSync`. */
  readCa?(path: string): string;
  /** The reply size; default: the kept `~/.swayantra/limits.json`, else 4 MiB. */
  limits?(config: HookConfig): CliReplyLimits;
}

/**
 * Largest reply read by default (a Kubernetes copy's per-item summary is the largest; the server bounds it well below
 * this). The value in force is operatingLimits.cliCopyReplyMaxBytes (the kept ~/.swayantra/limits.json).
 */
const MAX_REPLY_BYTES = 4 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 60_000;

/** One line, no control characters, bounded: what a server message may put on the terminal. */
export const oneLine = (s: string, max = 400) => s.replace(/[\r\n\0\t]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, '').slice(0, max);

export async function copyClient(deps: CopyClientDeps, runtime: string | null): Promise<CopyClient> {
  const loaded = await deps.loadConfig();
  if (!loaded.ok) throw new CopyApiError(0, 'not-configured', `this machine has no Govern Agents agent configured (${oneLine(loaded.reason)}); run governagents init`);
  const config = runtime ? configForRuntime(loaded.config, runtime) : loaded.config;
  const key = deps.readKey(config.keyPath);
  if (!key.ok) throw new CopyApiError(0, 'key-unavailable', oneLine(key.reason));
  let ca: string[] = [];
  if (config.caFile) {
    ca = (deps.readCa ?? ((p: string) => readFileSync(p, 'utf8')))(config.caFile).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
    if (!ca.length) throw new CopyApiError(0, 'invalid-ca', 'the configured CA file contains no PEM certificate');
  }
  const maxReply = deps.limits ? deps.limits(config).copyReplyMaxBytes : config.stateDir ? loadCliLimits(config.stateDir).copyReplyMaxBytes : MAX_REPLY_BYTES;
  const send = deps.fetch ?? hookFetch(config.proxy, { maxBodyBytes: maxReply });
  return {
    config,
    async request(method, suffix, value, opts = {}) {
      const path = `/t/${config.tenant}/copies${suffix}`;
      const body = method === 'POST' ? JSON.stringify(value ?? {}) : '';
      let reply;
      try {
        reply = await send(config.origin + path, {
          method, ...(method === 'POST' ? { body } : {}),
          headers: { ...signedHeaders({ agentId: config.agentId, privateKeyPem: key.pem, method, path, body }), ...(config.keyId ? { [HEADER_KEY_ID]: config.keyId } : {}), 'content-type': 'application/json', accept: 'application/json' },
          redirect: 'manual', ...(opts.timeoutMs === null ? {} : { signal: AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS) }),
          ...(config.origin.startsWith('https:') ? { tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...ca] } } : {}),
        });
      } catch (e) {
        const timedOut = e && typeof e === 'object' && 'name' in e && e.name === 'TimeoutError';
        throw new CopyApiError(0, 'control-plane-unavailable', timedOut ? 'the control plane did not answer in time' : 'could not reach the control plane');
      }
      let parsed: unknown = null;
      try { parsed = JSON.parse(await reply.text()); } catch { parsed = null; }
      const out = isRecord(parsed) ? parsed : null;
      if (reply.status < 200 || reply.status >= 300) {
        const code = out && typeof out.error === 'string' ? oneLine(out.error, 80) : `http-${reply.status}`;
        const message = out && typeof out.message === 'string' ? oneLine(out.message) : `the control plane refused the request (HTTP ${reply.status})`;
        throw new CopyApiError(reply.status, code, message);
      }
      if (!out) throw new CopyApiError(reply.status, 'invalid-reply', 'the control plane returned an invalid reply');
      return { status: reply.status, body: out };
    },
  };
}
