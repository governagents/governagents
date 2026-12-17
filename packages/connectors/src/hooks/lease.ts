import { parseSwyToken } from '@governagents/agent-identity/token-family';
import { parseCommand } from '@governagents/policy/commands';
import type { HookDecisionV2, HookEventV2 } from './event';

export function isLeaseNonce(value: unknown): value is string {
  return typeof value === 'string' && parseSwyToken(value)?.kind === 'lease';
}

/** Assign only at parser-proven command boundaries, never inside a quoted string. */
export function rewriteLeaseCommand(command: string, leases: NonNullable<HookDecisionV2['leases']>): string {
  const parsed = parseCommand(command);
  if (!parsed.ok) throw new Error('cannot parse the credential-using command');
  const insertions = new Map<number, string>();
  for (const lease of leases) {
    if (!isLeaseNonce(lease.nonce)) throw new Error('invalid credential lease nonce');
    const segment = parsed.segments[lease.segment ?? 0];
    if (!segment || segment.start === undefined || insertions.has(segment.start)) throw new Error('ambiguous credential lease segment');
    insertions.set(segment.start, `SWAYANTRA_LEASE=${lease.nonce} `);
  }
  let out = command;
  for (const [at, text] of [...insertions].sort(([a], [b]) => b - a)) out = out.slice(0, at) + text + out.slice(at);
  return out;
}

/**
 * The Windows forms of the assignment the hook writes for PowerShell (`$env:SWAYANTRA_LEASE='<nonce>'; `)
 * and cmd (`set "SWAYANTRA_LEASE=<nonce>" && `), only ever at the start of a one-segment command
 * (`windowsBrokerLeaseRewrite` in the CLI). Removed exactly, with a valid nonce only.
 */
const WINDOWS_LEASE_PREFIX = /^(?:\$env:SWAYANTRA_LEASE='(swyl_[A-Za-z0-9]+)'; |set "SWAYANTRA_LEASE=(swyl_[A-Za-z0-9]+)" && )/;

/** PostToolUse must pair with the original command, without treating our nonce as user-supplied content. */
export function stripLeaseAssignments(command: string): string {
  const win = WINDOWS_LEASE_PREFIX.exec(command);
  if (win && isLeaseNonce(win[1] ?? win[2])) return command.slice(win[0].length);
  const parsed = parseCommand(command);
  if (!parsed.ok) return command;
  let out = command;
  for (const segment of [...parsed.segments].reverse()) {
    if (segment.start === undefined) continue;
    const match = /^SWAYANTRA_LEASE=(swyl_[A-Za-z0-9]+) /.exec(segment.text);
    if (match && isLeaseNonce(match[1])) out = out.slice(0, segment.start) + out.slice(segment.start + match[0].length);
  }

  return out;
}

export function withoutLeaseAssignments(event: HookEventV2): HookEventV2 {
  if (event.phase !== 'post' || event.family !== 'shell' || typeof event.rawInput !== 'string') return event;
  const command = stripLeaseAssignments(event.rawInput);
  return { ...event, rawInput: command, args: { ...event.args, command } };
}

export function withLeaseRewrite(decision: HookDecisionV2, event: HookEventV2): HookDecisionV2 {
  if (decision.updatedInput || decision.outcome !== 'allow' || !decision.leases?.length || event.phase !== 'pre' || event.family !== 'shell' || typeof event.rawInput !== 'string') return decision;
  return { ...decision, updatedInput: { ...event.args, command: rewriteLeaseCommand(event.rawInput, decision.leases) } };
}

/** Command time, not the hook registration's timeout. Unknown vendor limits use our explicit 600s bound. */
export function leaseNonceSeconds(runtime: string, args: Record<string, unknown>, settings: unknown): number {
  const s = settings as { broker?: { nonce_max_seconds?: unknown } } | null;
  const configured = s?.broker?.nonce_max_seconds;
  if (configured !== undefined && (!Number.isInteger(configured) || typeof configured !== 'number' || configured < 1 || configured > 86_400)) throw new Error('broker.nonce_max_seconds must be an integer from 1 to 86400');
  const bound = typeof configured === 'number' ? configured : 600;
  // Only Claude Code documents Bash's timeout in milliseconds. Other runtimes' fixtures do not document a unit.
  const timeout = runtime === 'claude-code' && args.run_in_background !== true && typeof args.timeout === 'number' && Number.isFinite(args.timeout) && args.timeout > 0 ? Math.ceil(args.timeout / 1000) : bound;
  return Math.min(timeout, bound);
}
