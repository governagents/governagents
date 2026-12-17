/**
 * `hook-config`: the hook's configuration loads, the way the hook loads it
 * (`loadHookConfig` in `../../hook/config.ts`: the root-owned `/etc/governagents/config.json` first,
 * else `~/.swayantra/config.json` of the account the hook runs as, which must be that account's
 * and writable by nobody else). Without it the hook denies every call ("governagents hook: not
 * configured"), so a missing or refused file while Govern Agents hook entries are registered is a
 * `fail`; with nothing registered it is a `warn`.
 *
 * One that exists and fails it (a folder an ordinary
 * user created, a write right for Users, a junction) is ignored by the hook, which reads the user config instead:
 * `warn` while the user config loads, `fail` when there is none (the hook then denies every call). Any user can
 * create folders under `ProgramData`, so this is how one local user could try to steer another's hook.
 */
import { NOT_CONFIGURED_REASON } from '../../hook/config';
import { localLogPath } from '../../hook/local-mode';
import { parseEnrollStatus } from '../../managed/windows-install';
import { allCommands, hookFileState } from '../hook-files';
import type { DoctorCheck, DoctorFinding } from '../types';
import type { DoctorContext } from '../context';

function anyHookRegistered(ctx: DoctorContext): boolean {
  for (const runtime of ctx.writerRuntimes) for (const mode of ['user', 'repo'] as const) {
    const s = hookFileState(ctx, runtime, mode);
    if (s && allCommands(s).length > 0) return true;
  }
  return false;
}

export const hookConfig: DoctorCheck = {
  id: 'hook-config',
  title: 'the hook\'s configuration loads, as the hook loads it',
  network: 'none',
  step: '5.6a',
  async run(ctx) {
    const state = ctx.hookConfig();
    const out: DoctorFinding[] = [];
    const windows = ctx.platform.os === 'win32';
    // The hook loads the same Windows platform layer; where it does not load, the hook denies every call.
    if (windows && !ctx.windows) return [{ status: 'fail', message: `${state.result.ok ? 'the Windows platform layer did not load' : state.result.reason.replace(/^(?:governagents|swayantra) hook: /, '')}; the hook, which needs the same layer, denies every call`, fix: 'reinstall governagents (the signed Windows build), then run governagents doctor again' }];
    // An untrusted machine config on Windows is ignored, never trusted; say so.
    const mt = state.machineTrust;
    if (windows && mt && !mt.ok && !mt.missing) {
      out.push({ status: state.result.ok ? 'warn' : 'fail', path: state.managedPath, message: `the machine configuration ${state.managedPath} is ignored: ${mt.reason}. Only an administrator-only file in a protected folder is trusted, so the hook reads ${state.userPath}${state.result.ok ? '' : ', and with none it denies every call'}`, fix: `if your administrator did not put it there, delete the GovernAgents folder under ProgramData (any user can create folders there); a managed install re-creates it with a protected DACL` });
    }
    const sameHome = windows ? state.account.home.toLowerCase() === ctx.paths.home.toLowerCase() : state.account.home === ctx.paths.home;
    if (!sameHome) {
      out.push({ status: 'warn', message: `HOME is ${ctx.paths.home}, but the hook reads ${state.userPath}, under your account's home ${state.account.home} (it never reads $HOME)`, fix: 'run governagents with HOME set to your account\'s home, so init and doctor look where the hook looks' });
    }
    const r = state.result;
    if (r.ok) {
      const c = r.config;
      out.push({ status: 'ok', message: `${c.path} (${c.source} install): tenant ${c.tenant} on ${c.origin}, agent ${c.agentId}${c.offline?.mode === 'fail-closed' ? ', offline calls denied' : ''}`, path: c.path });
      return out;
    }
    const registered = anyHookRegistered(ctx);
    if (r.local) {
      out.push(registered
        ? { status: 'ok', path: r.local.path, message: `${r.local.path} (local mode): calls are checked on this machine only, with no workspace; decisions are in ${localLogPath(r.local.stateDir)}` }
        : { status: 'warn', path: r.local.path, message: 'local mode is set, but no coding agent on this machine runs the hook', fix: 'run governagents init --local' });
      return out;
    }
    if (r.reason === NOT_CONFIGURED_REASON) {
      out.push(registered
        ? { status: 'fail', message: `Govern Agents hook entries are registered, but there is no ${state.userPath} (or ${state.managedPath}): the hook denies every call ("not configured")`, fix: 'run governagents init', path: state.userPath }
        : { status: 'warn', message: `not set up on this machine: no ${state.userPath}`, fix: 'run governagents init', path: state.userPath });
      return out;
    }
    // A Windows managed install with no agent for this account yet: the sign-in task enrolls it; say what it last said.
    if (windows && mt?.ok && /has no agent for the OS account/.test(r.reason)) {
      out.push({ status: 'fail', path: state.managedPath, message: `${r.reason.replace(/^(?:governagents|swayantra) hook: /, '')}: this account has no agent on the managed install yet, so the hook denies every call. The sign-in task (\\GovernAgents\\EnrollNewAccounts) enrolls an account at sign-in${windowsEnrollNote(ctx, state.managedPath)}`, fix: 'sign out and in again (the sign-in task then enrolls this account); if it still fails, ask your administrator for a new package version with a fresh fleet token' });
      return out;
    }
    out.push({ status: registered ? 'fail' : 'warn', message: `${r.reason.replace(/^(?:governagents|swayantra) hook: /, '')}; the hook denies every call until it is fixed`, fix: windows ? 'run governagents init to rewrite it (it gets a DACL for you and SYSTEM only); the managed one is your administrator\'s' : 'fix the file as the message says (chmod 600 and your own ownership for the user file; root:0644 in a root-owned directory for the managed one), or run governagents init to rewrite it' });
    return out;
  },
};

/** What the sign-in task's last run said for this account (`<ProgramData>\\GovernAgents\\enroll-status.json`), as a clause. */
function windowsEnrollNote(ctx: DoctorContext, managedPath: string): string {
  let sid: string;
  try { sid = ctx.windows!.userSid(); } catch { return ''; }
  let text: string | null = null;
  try { text = ctx.fs.readFile(ctx.path.join(ctx.path.dirname(managedPath), 'enroll-status.json')); } catch { text = null; }
  const entry = parseEnrollStatus(text)?.accounts[sid.toUpperCase()] ?? parseEnrollStatus(text)?.accounts[sid];
  if (!entry) return '; it has not run for this account yet (or this account signed in before the install, and has not signed in since)';
  return entry.status === 'failed' ? `; its last run for this account (${entry.at}) failed: ${entry.detail ?? 'no reason recorded'}` : `; its last run for this account (${entry.at}) enrolled it: run governagents doctor again in a new session`;
}
