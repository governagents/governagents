/**
 * The pending-approval status line ("A pending
 * approval is a status the agent understands").
 *
 * When a gated call ends before anyone decided its approval, the agent is
 * told so in a fixed, machine-readable first line, followed by a sentence for
 * people:
 *
 *   governagents: pending_approval id=<uuid> status_url=<url> channels=<list> expires=<iso>
 *
 * Before the rename the line started `swayantra: pending_approval`. Every reader
 * here accepts both, so a hook or gateway from before the rename, and an agent
 * told about the old words, keep working.
 *
 * The hook (`governagents hook`, at its wait deadline) and the MCP gateway (the
 * `request_created` tool result) print the same line, and the skill file
 * `governagents docs agents` writes teaches the model to read it.
 *
 *   - `id`: the approval id, a lowercase uuid.
 *   - `status_url`: the signed-agent status route
 *     `/t/{slug}/agent/approvals/{id}` (1.3), absolute when the caller knows
 *     the control plane's origin (the hook does), else the path. It is built
 *     here from the tenant slug and the id, never taken from free text, so it
 *     is never an approval link (`/t/{slug}/approve/{token}`) and never
 *     carries a `syal_` link token. A browser cannot open it: the route needs
 *     a signed agent.
 *   - `channels`: where the request reached approvers so far, from the fixed
 *     list `slack`, `teams`, `telegram`, `email`, comma-separated in that
 *     order, or `none` before any delivery.
 *   - `expires`: the approval's expiry as ISO-8601 UTC, or `unknown`.
 *
 * Pure and cedar-free: no I/O, no imports.
 */

/** The channels a request can be delivered on, in the order the line lists them (`approval-status.ts`'s order). */
export const PENDING_APPROVAL_CHANNELS = ['slack', 'teams', 'telegram', 'email'] as const;
export type PendingApprovalChannel = (typeof PENDING_APPROVAL_CHANNELS)[number];

/** What the line starts with. */
export const PENDING_APPROVAL_PREFIX = 'governagents: pending_approval';

/** What the line started with before the rename: still read, never written. */
export const LEGACY_PENDING_APPROVAL_PREFIX = 'swayantra: pending_approval';

/** The MCP result's `structuredContent.status` for a gated call. */
export const REQUEST_CREATED_STATUS = 'request_created';

/** The MCP method a bearer-token client reads the status through (the status route answers it 403 `signed-agent-required`). */
export const PENDING_APPROVAL_STATUS_METHOD = 'approvals/status';

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const CHANNEL = '(?:slack|teams|telegram|email)';
const SLUG = '[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?';

/**
 * The fixed regex the first line parses with. It starts with the new prefix or
 * the one from before the rename. `status_url` is an optional
 * `http(s)://host[:port]` origin followed by the signed-agent route of the
 * same id; nothing else matches.
 */
export const PENDING_APPROVAL_LINE_RE = new RegExp(
  `^(?:governagents|swayantra): pending_approval id=(${UUID}) status_url=((?:https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?)?/t/${SLUG}/agent/approvals/(${UUID})) channels=(none|${CHANNEL}(?:,${CHANNEL})*) expires=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z|unknown)$`,
);

const UUID_RE = new RegExp(`^${UUID}$`, 'i');
const SLUG_RE = new RegExp(`^${SLUG}$`);

/** The signed-agent status route of an approval: `/t/{slug}/agent/approvals/{id}` (1.3). Never an approval link. */
export function pendingApprovalStatusPath(tenantSlug: string, approvalId: string): string {
  return `/t/${encodeURIComponent(tenantSlug)}/agent/approvals/${encodeURIComponent(approvalId.toLowerCase())}`;
}

/** The status URL: `origin` + the route when `origin` is an http(s) origin, else the route alone. */
export function pendingApprovalStatusUrl(tenantSlug: string, approvalId: string, origin?: string | null): string {
  const path = pendingApprovalStatusPath(tenantSlug, approvalId);
  if (!origin) return path;
  try {
    const u = new URL(origin);
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.origin === 'null') return path;
    return `${u.origin}${path}`;
  } catch {
    return path;
  }
}

/** The known channels in `channels`, deduplicated, in the line's order. */
export function pendingApprovalChannels(channels: readonly string[]): PendingApprovalChannel[] {
  return PENDING_APPROVAL_CHANNELS.filter((c) => channels.includes(c));
}

/** An expiry as ISO-8601 UTC, or null when it is not a date. */
export function pendingApprovalExpiry(expiresAt: string | null | undefined): string | null {
  if (typeof expiresAt !== 'string' || expiresAt === '') return null;
  const t = Date.parse(expiresAt);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

export interface PendingApprovalLineInput {
  approvalId: string;
  tenantSlug: string;
  /** The control plane's origin when the caller knows it (the hook's configured `url`); the line then carries an absolute URL. */
  origin?: string | null;
  channels: readonly string[];
  expiresAt: string | null;
}

/**
 * The line, or null when the approval id is not a uuid or the slug is not a
 * tenant slug (the caller then has no pending approval it can name). Total:
 * never throws.
 */
export function pendingApprovalLine(input: PendingApprovalLineInput): string | null {
  if (typeof input.approvalId !== 'string' || !UUID_RE.test(input.approvalId)) return null;
  if (typeof input.tenantSlug !== 'string' || !SLUG_RE.test(input.tenantSlug)) return null;
  const id = input.approvalId.toLowerCase();
  const channels = pendingApprovalChannels(input.channels ?? []);
  const line = `${PENDING_APPROVAL_PREFIX} id=${id} status_url=${pendingApprovalStatusUrl(input.tenantSlug, id, input.origin)} channels=${channels.length ? channels.join(',') : 'none'} expires=${pendingApprovalExpiry(input.expiresAt) ?? 'unknown'}`;
  // The builder only makes lines the regex reads; anything else (an origin with an odd host) loses the origin.
  if (PENDING_APPROVAL_LINE_RE.test(line)) return line;
  return input.origin ? pendingApprovalLine({ ...input, origin: null }) : null;
}

export interface ParsedPendingApproval {
  approvalId: string;
  statusUrl: string;
  channels: PendingApprovalChannel[];
  /** ISO-8601, or null for `unknown`. */
  expiresAt: string | null;
}

/** The first line of `text` read with `PENDING_APPROVAL_LINE_RE`, or null when it is not a pending-approval line (or names two ids). */
export function parsePendingApprovalLine(text: string): ParsedPendingApproval | null {
  if (typeof text !== 'string') return null;
  const first = text.split('\n', 1)[0]!.replace(/\r$/, '');
  const m = PENDING_APPROVAL_LINE_RE.exec(first);
  if (!m || m[1] !== m[3]) return null;
  return { approvalId: m[1]!, statusUrl: m[2]!, channels: m[4] === 'none' ? [] : (m[4]!.split(',') as PendingApprovalChannel[]), expiresAt: m[5] === 'unknown' ? null : m[5]! };
}
