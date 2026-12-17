/**
 * `clock-skew`: this machine's clock against the control
 * plane's, from the `Date` header of the same `GET {apiBase}/readyz` reachability makes (no login).
 * Signed requests are refused when their timestamp is more than `DEFAULT_MAX_SKEW_MS` (5 minutes,
 * `@governagents/agent-identity`) from the server's clock, so past that every hook call fails and is
 * denied: `fail`. The server's clock is taken at the midpoint of the request, and the header's
 * one-second resolution is allowed for.
 */
import { DEFAULT_MAX_SKEW_MS } from '@governagents/agent-identity';
import type { DoctorCheck } from '../types';

/** This machine's clock minus the server's, in ms (positive: this machine is ahead), or null without a usable `Date`. */
export function clockSkewMs(date: string | null, sentAt: number, receivedAt: number): number | null {
  if (!date) return null;
  const server = Date.parse(date);
  if (!Number.isFinite(server)) return null;
  // The header is whole seconds: the server's clock was in [server, server + 1000).
  return (sentAt + receivedAt) / 2 - (server + 500);
}

const seconds = (ms: number) => `${Math.round(Math.abs(ms) / 1000)} s`;

export const clockSkew: DoctorCheck = {
  id: 'clock-skew',
  title: 'this machine\'s clock is within 5 minutes of the control plane\'s',
  network: 'anonymous',
  step: '5.6a',
  async run(ctx) {
    const p = await ctx.readyz();
    if (!p) return [{ status: 'warn', message: 'no control plane to compare the clock with', fix: 'run governagents init, or pass --url' }];
    if (!p.ok) return [{ status: 'warn', message: `could not read the control plane's clock (${p.error})`, fix: 'see reachability' }];
    const skew = clockSkewMs(p.date, p.sentAt, p.receivedAt);
    if (skew === null) return [{ status: 'warn', message: `${p.target.origin}/readyz sent no usable Date header, so the clock could not be compared` }];
    const dir = skew > 0 ? 'ahead of' : 'behind';
    if (Math.abs(skew) > DEFAULT_MAX_SKEW_MS + 500) {
      return [{ status: 'fail', message: `this machine's clock is ${seconds(skew)} ${dir} the control plane's; signed requests more than ${DEFAULT_MAX_SKEW_MS / 1000} s off are refused, so every hook call is denied`, fix: ctx.platform.os === 'darwin' ? 'turn on "Set time and date automatically" (System Settings, General, Date & Time)' : ctx.platform.os === 'win32' ? 'turn on "Set time automatically" (Settings, Time & language, Date & time), then "Sync now"' : 'turn on network time: sudo timedatectl set-ntp true' }];
    }
    return [{ status: 'ok', message: `this machine's clock is within ${Math.max(1, Math.round(Math.abs(skew) / 1000))} s of the control plane's (limit ${DEFAULT_MAX_SKEW_MS / 1000} s)` }];
  },
};
