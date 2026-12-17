/**
 * `region`: the workspace answers
 * the CLI login at the address this machine uses, and is not pinned to another region.
 *
 *   - `GET /cli/me` refused with 403 `region-mismatch` (the workspace is pinned to a region this
 *     address does not serve, 4.2): `fail`; every hook call to that address is refused the same way.
 *   - It answers, but its `apiBase` (the workspace's region address) is not the hook config's `url`:
 *     `warn`, since the hook talks to another address than the workspace names.
 *   - It answers from the hook's address: `ok`.
 *   - Any other refusal, or no answer: `warn` (not checked); `reachability` says whether the address
 *     answers at all.
 *
 * Without a usable CLI login it reports `warn` "sign in to check", never `ok`.
 */
import { localModeOf } from '../local-mode';
import { SIGN_IN_FIX, SIGN_IN_TO_CHECK } from '../login';
import type { DoctorCheck } from '../types';

const REINIT = 'run governagents init again: the device login names the workspace\'s region address (apiBase), and init points the CLI and the hook there';

export const region: DoctorCheck = {
  id: 'region',
  title: 'the workspace is served from the address this machine uses (no region-mismatch)',
  network: 'login',
  step: '5.5b',
  async run(ctx) {
    if (localModeOf(ctx)) return []; // local mode: no workspace, no region
    const probe = await ctx.cliMe();
    if (probe.state === 'signed-out') return [{ status: 'warn', message: `the workspace's region is not checked: ${SIGN_IN_TO_CHECK} (${probe.reason})`, fix: SIGN_IN_FIX }];
    if (probe.state === 'refused' && probe.error === 'region-mismatch') {
      const pinned = typeof probe.body?.pinned === 'string' ? probe.body.pinned : 'another region';
      const served = typeof probe.body?.region === 'string' ? ` (this address serves ${probe.body.region})` : '';
      return [{ status: 'fail', message: `the workspace is pinned to ${pinned}${served}: GET /cli/me was refused with region-mismatch, and every hook call to this address is refused the same way`, fix: REINIT }];
    }
    if (probe.state === 'refused') return [{ status: 'warn', message: `the workspace's region is not checked: GET /cli/me was refused (${probe.detail})`, fix: 'check the CLI login (governagents init signs in again) and run governagents doctor again' }];
    if (probe.state === 'error') return [{ status: 'warn', message: `the workspace's region is not checked: GET /cli/me failed (${probe.reason})`, fix: 'see reachability, then run governagents doctor again' }];
    let apiBase: string;
    try { apiBase = new URL(probe.me.apiBase).origin; } catch { apiBase = probe.me.apiBase; }
    const cfg = ctx.hookConfig().result;
    if (cfg.ok && cfg.config.origin !== apiBase) {
      return [{ status: 'warn', path: cfg.config.path, message: `the hook talks to ${cfg.config.origin}, but the workspace's address is ${apiBase}: if the workspace is pinned to a region, the hook's calls there are refused with region-mismatch`, fix: REINIT }];
    }
    return [{ status: 'ok', message: `${probe.me.tenant.slug} answers at ${apiBase}${cfg.ok ? ', the address the hook uses' : ''}` }];
  },
};
