/**
 * `hooks-live`: each
 * runtime whose hook entries are on this machine has reported in since its config was last written.
 *
 *   - Which runtimes: every writer runtime with a Govern Agents entry in its user or repository hook file
 *     (as `hooks-present` reads them). No entry anywhere: no finding.
 *   - The evidence, from `GET /cli/me` with the CLI login (`ctx.cliMe()`), on the agent the hook signs
 *     that runtime's calls as (`configForRuntime`): `last_heartbeat_at` (the SessionStart
 *     heartbeat) for a runtime whose entries include a session-start event (Claude Code, Cursor); for
 *     one with none (Codex, Copilot CLI) the agent's last signed request (`last_seen_at`).
 *   - "The config write": the latest change to the hook file holding the entries and to the hook's
 *     configuration (`~/.swayantra/config.json`). An event after it is `ok`; none, or an older one, is
 *     `warn` "not yet seen" (open a new session). When a change time cannot be read it is `warn` too.
 *
 * Without a usable CLI login each runtime reports `warn` "sign in to check", never `ok`.
 */
import { localModeOf } from '../local-mode';
import { WRITER_LABELS, WRITER_RUNTIMES } from '../../writers/index';
import { allCommands, hookFileState } from '../hook-files';
import { agentForRuntime, SIGN_IN_FIX, SIGN_IN_TO_CHECK } from '../login';
import type { DoctorContext } from '../context';
import type { DoctorCheck, DoctorFinding } from '../types';

/** Whether a runtime's entries in a mode include a session-start event (the heartbeat). */
function sessionStart(ctx: DoctorContext, runtime: string, mode: 'user' | 'repo'): boolean {
  return Boolean(ctx.hookInstall(runtime, mode)?.events.some((e) => e.event.toLowerCase() === 'sessionstart'));
}

function changedAt(ctx: DoctorContext, files: readonly string[]): number | null {
  let latest = 0;
  for (const f of files) {
    if (!ctx.fs.mtimeMs) return null;
    try { latest = Math.max(latest, ctx.fs.mtimeMs(f)); } catch { return null; }
  }
  return latest;
}

export const hooksLive: DoctorCheck = {
  id: 'hooks-live',
  title: 'each configured runtime\'s hook has reported in since its config was written (the SessionStart heartbeat)',
  network: 'login',
  step: '5.5b',
  async run(ctx) {
    if (localModeOf(ctx)) return []; // local mode sends no heartbeat
    const configured: Array<{ runtime: (typeof WRITER_RUNTIMES)[number]; files: string[]; heartbeat: boolean }> = [];
    for (const runtime of ctx.writerRuntimes) {
      const files: string[] = [];
      let heartbeat = false;
      for (const mode of ['user', 'repo'] as const) {
        const s = hookFileState(ctx, runtime, mode);
        if (!s || allCommands(s).length === 0) continue;
        files.push(s.file.path);
        heartbeat ||= sessionStart(ctx, runtime, mode);
      }
      if (files.length) configured.push({ runtime, files, heartbeat });
    }
    if (configured.length === 0) return [];
    const probe = await ctx.cliMe();
    if (probe.state !== 'ok') {
      const why = probe.state === 'signed-out' ? probe.reason : probe.state === 'refused' ? `GET /cli/me was refused: ${probe.detail}` : `GET /cli/me failed: ${probe.reason}`;
      return configured.map((c): DoctorFinding => ({ status: 'warn', runtime: c.runtime, message: `${WRITER_LABELS[c.runtime]}: whether the hook reports in is not checked: ${SIGN_IN_TO_CHECK} (${why})`, fix: SIGN_IN_FIX }));
    }
    const cfg = ctx.hookConfig();
    const out: DoctorFinding[] = [];
    for (const c of configured) {
      const label = WRITER_LABELS[c.runtime];
      const found = agentForRuntime(probe, cfg.result, c.runtime);
      if (!found.agent) {
        out.push({ status: 'warn', runtime: c.runtime, message: `${label}: not yet seen: ${found.why}`, fix: 'run governagents init, which registers this machine\'s agents and writes their hooks' });
        continue;
      }
      const kind = c.heartbeat ? 'SessionStart heartbeat' : 'hook call';
      const at = c.heartbeat ? found.agent.lastHeartbeatAt : found.agent.lastSeenAt;
      const since = changedAt(ctx, [...c.files, cfg.result.ok ? cfg.result.config.path : cfg.userPath]);
      const where = c.files.join(' and ');
      if (at && since !== null && Date.parse(at) >= since) {
        out.push({ status: 'ok', runtime: c.runtime, path: c.files[0], message: `${label}: the hook reported in at ${at} (its ${kind}, as agent ${found.agent.slug}), after ${where} and the hook config last changed` });
        continue;
      }
      const evidence = at === null ? `no ${kind} from agent ${found.agent.slug} yet` : since === null ? `the last ${kind} was at ${at}, but when ${where} last changed is unknown` : `the last ${kind} (${at}) is older than the last change to ${where} or the hook config (${new Date(since).toISOString()})`;
      out.push({
        status: 'warn',
        runtime: c.runtime,
        path: c.files[0],
        message: `${label}: not yet seen: ${evidence}`,
        fix: c.heartbeat ? `open a new ${label} session: its SessionStart hook reports in when it starts` : `run one command in a new ${label} session: its hooks have no session-start event, so the first governed call reports in`,
      });
    }
    return out;
  },
};
