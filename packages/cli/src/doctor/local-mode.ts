/** Whether this machine's hook is in local mode (`governagents init --local`): the checks that need a workspace then have nothing to check. */
import type { LocalModeConfig } from '../hook/config';
import type { DoctorContext } from './context';

export function localModeOf(ctx: Pick<DoctorContext, 'hookConfig'>): LocalModeConfig | null {
  const r = ctx.hookConfig().result;
  return r.ok ? null : r.local ?? null;
}
