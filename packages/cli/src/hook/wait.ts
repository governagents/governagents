/**
 * Wait mode ("A gated reply is held open").
 *
 * When the control plane answers `outcome: 'wait'`, the hook holds the tool
 * call open and long-polls the signed-agent status route
 * `GET /t/{tenant}/agent/approvals/{id}?wait=25` (1.3) until the approval is
 * decided or the wait's deadline passes. The deadline is the tenant's wait
 * (`hookWaitSeconds` in the decision) or the runtime's `--timeout` minus
 * 10 s, whichever is shorter, both counted from the hook's start; the 10 s
 * leave room for the approved re-POST inside the runtime's timeout. Then:
 *
 *   - approved: `./main.ts` re-POSTs the same payload with
 *     `swayantra_approval_id` inside the signed body; the full pipeline runs
 *     again (kill switches, policy changes) and consumes the approval;
 *   - rejected or expired: a deny with the reason, and on a rejection what the
 *     person wrote, so the agent can try another way;
 *   - the deadline: a deny whose reason starts with the machine-readable
 *     pending-approval line (`pendingReason`):
 *     `governagents: pending_approval id=<id> status_url=<url> channels=<list>
 *     expires=<iso>` (`swayantra:` before the rename), then the sentence for people, which names the channels
 *     asked and the expiry and says that the exact same command, re-run once
 *     approved, matches it server-side by its request hash (1.2.1). The
 *     status URL is the signed-agent route built from the configured origin
 *     and tenant, never the server's text, so it is never an approval link.
 *
 * A status request that fails is retried (a long poll through a proxy can be
 * cut), at most `MAX_POLL_FAILURES` times in a row; a 400, 401, 403 or 404
 * ends the wait at once. Any failure ends in a deny: nothing here allows.
 */
import { pendingApprovalExpiry, pendingApprovalLine } from '@governagents/connectors/hooks';
import { whoWasAsked } from './notify';
import type { ApprovalStatus, StatusResult, TransportFailure } from './transport';

/** Seconds of the runtime's timeout the wait leaves for the re-POST and the answer. */
export const WAIT_MARGIN_SECONDS = 10;
/** The status route's longest server-side wait (1.3). */
export const MAX_POLL_WAIT_SECONDS = 25;
/** The least time between two status requests that came back pending, so a fast reply cannot spin. */
export const MIN_POLL_INTERVAL_MS = 500;
/** Failed status requests in a row before the wait gives up. */
export const MAX_POLL_FAILURES = 3;
/** HTTP statuses that end the wait at once: retrying cannot change them. */
const FINAL_HTTP = new Set([400, 401, 403, 404]);

/**
 * When the wait ends, in milliseconds from the hook's start:
 * `min(tenant wait, --timeout − 10 s)`. A tenant wait of null (the default)
 * leaves only the runtime bound. The result can be in the past (a timeout of
 * 10 s or less): the hook then denies with the waiting sentence at once.
 */
export function waitDeadlineMs(timeoutSeconds: number, hookWaitSeconds: number | null): number {
  const runtimeBound = (timeoutSeconds - WAIT_MARGIN_SECONDS) * 1000;
  const tenantBound = typeof hookWaitSeconds === 'number' && Number.isFinite(hookWaitSeconds) && hookWaitSeconds > 0 ? hookWaitSeconds * 1000 : Number.POSITIVE_INFINITY;
  return Math.min(runtimeBound, tenantBound);
}

/**
 * The sentence for people when the deadline passes first: who was
 * asked and, when known (1.11), when the request expires.
 */
export function deadlineReason(channels: readonly string[], votesRequired: number | null, expiresAt: string | null = null): string {
  const expires = pendingApprovalExpiry(expiresAt);
  return `Waiting for approval (${whoWasAsked(channels, votesRequired)}${expires ? `; the request expires at ${expires}` : ''}). Re-run the exact same command once approved.`;
}

export interface PendingReasonInput {
  approvalId: string;
  /** The configured control plane origin and tenant slug: the status URL is built from them, never from the server's reply. */
  origin: string;
  tenant: string;
  channels: readonly string[];
  votesRequired: number | null;
  expiresAt: string | null;
}

/**
 * The deny reason at the deadline: the pending-approval line,
 * then `deadlineReason`'s sentence. Only the sentence when the line cannot be
 * built (an id that is not a uuid, which `parseHookDecision` already refuses).
 */
export function pendingReason(input: PendingReasonInput): string {
  const sentence = deadlineReason(input.channels, input.votesRequired, input.expiresAt);
  const line = pendingApprovalLine({ approvalId: input.approvalId, tenantSlug: input.tenant, origin: input.origin, channels: input.channels, expiresAt: input.expiresAt });
  return line ? `${line}\n${sentence}` : sentence;
}

export function rejectedReason(approvalId: string, said?: string | null): string {
  return `Govern Agents: approval ${approvalId} was rejected, so this call is denied.${said ? ` The person who said no wrote: "${said.replace(/"/g, "'")}"` : ''}`;
}

export function expiredReason(approvalId: string): string {
  return `Govern Agents: approval ${approvalId} expired before anyone approved it, so this call is denied. Re-running the command asks again.`;
}

export type WaitOutcome =
  | { kind: 'approved'; status: ApprovalStatus }
  | { kind: 'rejected'; status: ApprovalStatus }
  | { kind: 'expired'; status: ApprovalStatus }
  | { kind: 'deadline'; status: ApprovalStatus | null }
  | { kind: 'failed'; failure: TransportFailure; status: ApprovalStatus | null };

export interface WaitOptions {
  approvalId: string;
  /** The wait's deadline, on the `now()` clock (ms from the hook's start). */
  deadlineAt: number;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  poll: (approvalId: string, opts: { waitSeconds: number; deadlineAt: number }) => Promise<StatusResult>;
}

/** Long-poll until the approval is decided, the deadline passes, or the status cannot be read. Never throws. */
export async function waitForApproval(opts: WaitOptions): Promise<WaitOutcome> {
  let last: ApprovalStatus | null = null;
  let failures = 0;
  for (;;) {
    const remaining = opts.deadlineAt - opts.now();
    if (remaining <= 0) return { kind: 'deadline', status: last };
    // Ask the server to hold the request a little less than what is left, so its answer arrives in time.
    const waitSeconds = Math.max(0, Math.min(MAX_POLL_WAIT_SECONDS, Math.floor(remaining / 1000) - 1));
    const started = opts.now();
    let r: StatusResult;
    try {
      r = await opts.poll(opts.approvalId, { waitSeconds, deadlineAt: opts.deadlineAt });
    } catch {
      r = { ok: false, failure: { class: 'local', reason: 'governagents hook: the approval status request failed' } };
    }
    if (!r.ok) {
      // A request cut at the deadline is the deadline, not a failure.
      if (opts.now() >= opts.deadlineAt) return { kind: 'deadline', status: last };
      if ((r.failure.class === 'http' && FINAL_HTTP.has(r.failure.status)) || r.failure.class === 'local') return { kind: 'failed', failure: r.failure, status: last };
      failures += 1;
      if (failures >= MAX_POLL_FAILURES) return { kind: 'failed', failure: r.failure, status: last };
      await opts.sleep(Math.min(MIN_POLL_INTERVAL_MS, Math.max(0, opts.deadlineAt - opts.now())));
      continue;
    }
    failures = 0;
    last = r.status;
    if (r.status.status === 'approved') return { kind: 'approved', status: r.status };
    if (r.status.status === 'rejected') return { kind: 'rejected', status: r.status };
    if (r.status.status === 'expired') return { kind: 'expired', status: r.status };
    const took = opts.now() - started;
    if (took < MIN_POLL_INTERVAL_MS) await opts.sleep(Math.min(MIN_POLL_INTERVAL_MS - took, Math.max(0, opts.deadlineAt - opts.now())));
  }
}
