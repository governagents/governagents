/**
 * `reachability`: `GET {apiBase}/readyz` answers, over
 * the path the hook uses (the config file's proxy and private CA, never the environment's; TLS
 * verified; no redirect followed). It sends no credential: readiness is public.
 *
 *   - HTTP 200: `ok`;
 *   - HTTP 503 (the control plane is up but refuses traffic: its database, keys or migrations are not
 *     ready): `warn`, since hook calls are then answered with errors, which the hook denies;
 *   - any other status: `fail` (probably not a Govern Agents control plane at that address);
 *   - no answer (DNS, TCP, TLS, timeout): `fail`; the hook then decides offline, which denies
 *     what its bundle does not allow;
 *   - no control plane configured (no config, no `--url`): `warn`.
 *
 * `apiBase` is `--url` when given, else the hook config's `url`. The region check (`region-mismatch`
 * from `GET /cli/me`) is the `region`.
 */
import { localModeOf } from '../local-mode';
import type { DoctorCheck } from '../types';

export const reachability: DoctorCheck = {
  id: 'reachability',
  title: 'the control plane answers GET /readyz over the hook\'s own path',
  network: 'anonymous',
  step: '5.6a',
  async run(ctx) {
    // Local mode has no control plane to reach.
    if (localModeOf(ctx) && !ctx.controlPlane()) return [];
    const p = await ctx.readyz();
    if (!p) return [{ status: 'warn', message: 'no control plane to check: the hook has no configuration and no --url was given', fix: 'run governagents init, or pass --url https://<your control plane>' }];
    const via = p.target.proxy ? ` through the proxy ${p.target.proxy}` : '';
    if (!p.ok) return [{ status: 'fail', message: `${p.target.origin}/readyz is unreachable${via} (${p.error}): hook calls then go offline, which denies what the offline bundle does not allow`, fix: p.error.startsWith('TLS') ? 'check the certificate chain (the config\'s caFile for a private CA)' : 'check the network, the proxy in ~/.swayantra/config.json and the control plane\'s status' }];
    const ms = Math.max(0, Math.round(p.receivedAt - p.sentAt));
    if (p.status === 200) return [{ status: 'ok', message: `${p.target.origin} is reachable and ready${via} (HTTP 200 in ${ms} ms)` }];
    if (p.status === 503) return [{ status: 'warn', message: `${p.target.origin}/readyz answered HTTP 503: the control plane is up but not ready, so hook calls fail and are denied until it is`, fix: 'wait, or check the control plane\'s status page' }];
    return [{ status: 'fail', message: `${p.target.origin}/readyz answered HTTP ${p.status}, not a Govern Agents readiness answer: hook calls to it are denied`, fix: p.target.source === 'flag' ? 'check the --url' : 'check the url in the hook\'s config (run governagents init to rewrite it)' }];
  },
};
