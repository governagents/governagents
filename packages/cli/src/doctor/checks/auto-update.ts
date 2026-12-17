/**
 * What the daemon's automatic update last found on this account
 * (`../../daemon/auto-update.ts`, `docs/dev/cli-self-update.md`). It reads the state file the daemon writes
 * (`~/.governagents/auto-update.json`) and sends nothing. `ok` or `warn`, never `fail`: an update that did not happen
 * never breaks what the install guarantees.
 */
import { AUTO_UPDATE_STATE_FILE, OWNED_ELSEWHERE_REASONS, parseAutoUpdateState } from '../../daemon/auto-update';
import { stateFile } from '../../platform/state-dir';
import type { DoctorCheck } from '../types';

const OWNER_WORDS: Record<string, string> = {
  managed: 'device management keeps this machine\'s version',
  homebrew: 'Homebrew keeps this machine\'s version (brew upgrade governagents)',
  'not-compiled': 'this is a run from source, which no release replaces',
};

const hours = (n: number) => (n === 1 ? 'every hour' : `every ${n} hours`);

export const autoUpdate: DoctorCheck = {
  id: 'auto-update',
  title: 'the daemon keeps the command-line tool current as the workspace chose',
  network: 'none',
  step: 'reuse-7',
  async run(ctx) {
    let file: string;
    try { file = stateFile(ctx.paths.home, AUTO_UPDATE_STATE_FILE); } catch { return []; }
    let text: string | null = null;
    try { text = ctx.fs.readFile(file); } catch { text = null; }
    const state = parseAutoUpdateState(text);
    if (!state) {
      return [{ status: 'ok', path: file, message: 'no automatic update check has run on this account yet: the user lease daemon makes the first a few minutes after it starts (a managed install is updated by device management)' }];
    }
    const p = state.policy;
    const mode = p.mode === 'off' ? 'off' : `${p.mode === 'auto' ? 'automatic' : 'notify only'}, ${hours(p.checkEveryHours)}`;
    const from = p.source === 'server' ? 'as the workspace chose' : p.source === 'saved' ? 'from the last answer the workspace gave' : 'the default; the workspace could not be asked';
    const last = state.last;
    if (!last) return [{ status: 'ok', path: file, message: `automatic updates: ${mode} (${from}); no check recorded yet` }];
    const ageH = (ctx.now() - Date.parse(last.at)) / 3_600_000;
    const findings = [];
    if (p.mode !== 'off' && Number.isFinite(ageH) && ageH > Math.max(24, 3 * p.checkEveryHours)) {
      findings.push({ status: 'warn' as const, path: file, message: `the last automatic update check was ${Math.round(ageH)} hours ago (${last.at}), so the lease daemon may not be running`, fix: 'see the daemon check above; governagents update checks by hand' });
    }
    const head = `automatic updates: ${mode} (${from}); last check ${last.at}`;
    switch (last.result) {
      case 'off': findings.push({ status: 'ok' as const, path: file, message: `${head}: off for this workspace; governagents update installs a newer release by hand` }); break;
      case 'current': findings.push({ status: 'ok' as const, path: file, message: `${head}: ${last.version ?? 'the installed version'} is the current ${last.channel ?? ''} release`.replace('  ', ' ') }); break;
      case 'updated': findings.push({ status: 'ok' as const, path: file, message: `${head}: updated from ${last.from} to ${last.to}; the daemon restarts on it once idle` }); break;
      case 'available': findings.push({ status: 'warn' as const, path: file, message: `${head}: ${last.to} is available (installed: ${last.from}); this workspace only notifies`, fix: 'run governagents update' }); break;
      case 'repair-needed': findings.push({ status: 'warn' as const, path: file, message: `${head}: the installed binary does not match the released ${last.version}, and automatic updates do not overwrite it`, fix: 'see the binary check; governagents update reinstalls the released binary' }); break;
      case 'refused':
        if (OWNED_ELSEWHERE_REASONS.includes(last.reason ?? '')) findings.push({ status: 'ok' as const, path: file, message: `${head}: ${OWNER_WORDS[last.reason!]}` });
        else findings.push({ status: 'warn' as const, path: file, message: `${head}: governagents update refused (${last.reason}${last.detail ? `: ${last.detail}` : ''})`, fix: last.fix ?? 'run governagents update to see why' });
        break;
      default: findings.push({ status: 'warn' as const, path: file, message: `${head}: the check failed (${last.detail ?? 'unknown error'})`, fix: 'the next check tries again; governagents update checks by hand' });
    }
    return findings;
  },
};
