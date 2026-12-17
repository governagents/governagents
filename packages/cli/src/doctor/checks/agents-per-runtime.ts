/**
 * `agents-per-runtime`: this machine has at most one agent per runtime.
 *
 * From `GET /cli/me` with the CLI login (`ctx.cliMe()`): this machine's agents are the agents the hook
 * configuration names (its own agent and `runtimeAgents`), and every agent of yours registered from
 * the same machine row as any of them. Two or more of those for one runtime is a `fail`: each call is
 * signed as only one of them, while the other stays registered, holds a seat, and is what a kill
 * switch or budget an admin sets on "this machine's agent" may reach instead. One per runtime is `ok`.
 *
 * Without a usable CLI login it reports `warn` "sign in to check", never `ok`. With no usable hook
 * configuration it reports nothing (`hook-config` says why).
 */
import { SIGN_IN_FIX, SIGN_IN_TO_CHECK } from '../login';
import type { DoctorCheck } from '../types';

export const agentsPerRuntime: DoctorCheck = {
  id: 'agents-per-runtime',
  title: 'this machine has one agent per runtime, not two',
  network: 'login',
  step: '5.5b',
  async run(ctx) {
    const cfg = ctx.hookConfig().result;
    if (!cfg.ok) return [];
    const probe = await ctx.cliMe();
    if (probe.state !== 'ok') {
      const why = probe.state === 'signed-out' ? probe.reason : probe.state === 'refused' ? `GET /cli/me was refused: ${probe.detail}` : `GET /cli/me failed: ${probe.reason}`;
      return [{ status: 'warn', message: `whether two agents serve one runtime on this machine is not checked: ${SIGN_IN_TO_CHECK} (${why})`, fix: SIGN_IN_FIX }];
    }
    const named = new Set([cfg.config.agentId, ...Object.values(cfg.config.runtimeAgents ?? {}).map((a) => a.agentId)]);
    const machines = new Set(probe.me.agents.filter((a) => named.has(a.id) && a.machine).map((a) => a.machine!.id));
    const mine = probe.me.agents.filter((a) => named.has(a.id) || (a.machine !== null && machines.has(a.machine.id)));
    if (mine.length === 0) {
      return [{ status: 'warn', message: `no agent the hook config names (${[...named].join(', ')}) is one of ${probe.me.user.email}'s agents in ${probe.me.tenant.slug}, so this machine's agents cannot be told`, fix: 'run governagents init, which registers this machine\'s agents and rewrites the hook config', path: cfg.config.path }];
    }
    const byRuntime = new Map<string, typeof mine>();
    for (const a of mine) byRuntime.set(a.runtime, [...(byRuntime.get(a.runtime) ?? []), a]);
    const doubled = [...byRuntime].filter(([, list]) => list.length > 1);
    if (doubled.length === 0) {
      return [{ status: 'ok', message: `one agent per runtime on this machine (${[...byRuntime].map(([runtime, [a]]) => `${runtime}: ${a!.slug}`).join(', ')})` }];
    }
    return doubled.map(([runtime, list]) => ({
      status: 'fail' as const,
      runtime,
      message: `${runtime}: ${list.length} agents on this machine (${list.map((a) => `${a.slug}${named.has(a.id) ? ', in the hook config' : ''}`).join('; ')}): each call is signed as only one of them, while the others stay registered and hold a seat`,
      fix: 'keep the agent the hook config names, retire the others in the console (Agents, Agents), then run governagents init',
    }));
  },
};
