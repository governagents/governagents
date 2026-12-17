import type { DoctorCheck } from '../types';

export const gitCredentialHelpers: DoctorCheck = {
  id: 'git-credential-helpers',
  title: 'GitHub uses only the Govern Agents credential helper',
  network: 'none',
  step: '7.3.1',
  async run(ctx) {
    // On Windows too (Git for Windows reads the same effective config; the helper's path is written with forward slashes).
    const result = ctx.exec('git', [...(ctx.paths.projectDir ? ['-C', ctx.paths.projectDir] : []), 'config', '--null', '--list', '--includes'], { timeoutMs: 3000, env: ctx.paths.env });
    if (result.status !== 0) return [{ status: 'warn', message: 'cannot inspect effective Git credential helpers', fix: 'install Git and run doctor in the repository' }];
    let helpers: string[] = [];
    const proxyHelpers = new Map<string, string[]>();
    const ownedProxy = /git-credential --proxy /;
    const entries = result.stdout.split('\0').map((entry) => {
      const at = entry.indexOf('\n');
      return { key: entry.slice(0, at).toLowerCase(), value: entry.slice(at + 1), valid: at >= 0 };
    });
    for (const { key, value, valid } of entries) {
      if (valid && /^credential\.https:\/\/.+\.helper$/.test(key) && ownedProxy.test(value)) proxyHelpers.set(key, []);
    }
    for (const { key, value, valid } of entries) {
      if (!valid) continue;
      for (const [base, proxy] of proxyHelpers) {
        if (key !== 'credential.helper' && key !== base && !(key.startsWith(base.slice(0, -'.helper'.length) + '/') && key.endsWith('.helper'))) continue;
        if (value === '') proxy.length = 0; else proxy.push(value);
      }
      if (key !== 'credential.helper' && !/^credential\.https:\/\/github\.com(?:\/.*)?\.helper$/.test(key)) continue;
      if (value === '') helpers = [];
      else helpers.push(value);
    }
    const ok = helpers.length === 1 && /^!.*(?:^|[ /'])(?:governagents|swayantra)(?:\.exe)?(?:')? git-credential$/i.test(helpers[0]!)
      && [...proxyHelpers.values()].every((values) => values.length === 1 && /^!.*(?:^|[ /'])(?:governagents|swayantra)(?:\.exe)?(?:')? git-credential --proxy /i.test(values[0]!));
    return [{ status: ok ? 'ok' : 'warn', message: ok ? 'only the Govern Agents GitHub helper is configured' : 'GitHub may consult another helper, or the Govern Agents helper is missing',
      ...(ok ? {} : { fix: 'run governagents init; remove later GitHub credential.helper overrides before requesting a lease' }) }];
  },
};
