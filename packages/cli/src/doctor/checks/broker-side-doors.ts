import { relative } from 'node:path';
import { jsonEqual, parseJsonObject } from '../../writers/common';
import { parseInstalledSideDoors } from '../../writers/side-doors';
import { parseToml, tomlGet } from '../../writers/toml-edit';
import { resolveInstallFile } from '../../platform/index';
import type { DoctorCheck } from '../types';
import { stateFile } from '../../platform/state-dir';

export const brokerSideDoors: DoctorCheck = {
  id: 'broker-side-doors', title: 'Standing-credential side-door restrictions', network: 'none', step: '7.5.1',
  async run(ctx) {
    // The side-door restrictions are not written on Windows (their native rules are POSIX paths, and no
    // Windows form is documented or captured), so none is checked or claimed there.
    if (ctx.platform?.os === 'win32') return [{ status: 'ok', message: 'not checked on Windows: init writes no side-door restrictions there (their native rules have no documented Windows form yet), so no side-door isolation is claimed; the server policy still applies' }];
    const file = stateFile(ctx.paths.home, 'side-doors.json');
    let text: string;
    try { text = ctx.fs.readFile(file); } catch (e) {
      if (e && typeof e === 'object' && 'code' in e && e.code === 'ENOENT') return [{ status: 'warn', message: 'No installed side-door opt-in; tenant restrictions default off', fix: 'enable the tenant opt-in in Credentials, then run governagents init or update' }];
      return [{ status: 'fail', message: 'Cannot read installed side-door settings', fix: 'repair permissions and run governagents update', path: file }];
    }
    try {
      const state = parseInstalledSideDoors(text);
      if (!state.settings.enabled) return [{ status: 'ok', message: 'Last synchronized tenant setting: standing-credential restrictions are disabled (off by default); no side-door isolation is claimed' }];
      const problems: string[] = [];
      if (!state.files.length || !state.settings.denyPaths.length) problems.push('No installed credential-file restrictions');
      const claude = ctx.hookInstall('claude-code', 'user');
      const claudeFile = claude ? resolveInstallFile(ctx.platform, claude.file, ctx.paths) : null;
      for (const f of state.files) {
        const doc = f.format === 'toml' ? parseToml(ctx.fs.readFile(f.file)) : parseJsonObject(ctx.fs.readFile(f.file), f.file);
        for (const change of f.changes) {
          const current = tomlGet(doc, change.key);
          if (change.added ? !Array.isArray(current) || !Array.isArray(change.written) || !change.written.every((v) => current.some((c) => jsonEqual(c, v))) : !jsonEqual(current, change.written)) problems.push(`${f.file}: ${change.key.join('.')} no longer has the configured restriction`);
        }
        if (f.format === 'json' && f.file === claudeFile) {
          if (tomlGet(doc, ['sandbox', 'enabled']) !== true || tomlGet(doc, ['sandbox', 'filesystem', 'disabled']) === true) problems.push('Claude Code sandbox filesystem isolation is not enabled');
        }
      }
      problems.push(...state.warnings.filter((w) => /no native|not enabled|filesystem isolation is disabled/.test(w)));
      const outside = ctx.paths.projectDir ? relative(ctx.paths.home, ctx.paths.projectDir).startsWith('..') : false;
      if (outside && state.settings.denyPaths.some((p) => p.startsWith('**/'))) problems.push('This repository is outside home; user sandbox wildcard rules do not cover it. Add project sandbox deny rules.');
      const limit = 'A user install can be bypassed; unsandboxed processes and same-user helpers are not isolated. A managed install can run the lease daemon as a separate OS user (governagents install --managed --daemon-user; macOS and Linux only; on Windows governagentsd runs per user).';
      return problems.length ? [{ status: 'warn', message: `${problems.join('; ')}. ${limit}`, fix: 'run governagents update, enable sandbox filesystem isolation and reconcile the listed settings' }]
        : [{ status: 'ok', message: `Side doors closed for governed calls and the configured sandbox. ${limit}` }];
    } catch (e) { return [{ status: 'fail', message: `Cannot verify side-door restrictions: ${e instanceof Error ? e.message : 'invalid settings'}`, fix: 'repair the native settings and run governagents update', path: file }]; }
  },
};
