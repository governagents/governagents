/**
 * `governagents doctor`: whether the coding tools on this computer run commands in their own sandbox. Off is a person's
 * or a company's choice, so it is only said; a sandbox that is turned on and cannot start is a warning.
 */
import { readSandbox } from '../../sandbox/state';
import { SCAN_RUNTIME_TABLE } from '../../scan/runtimes';
import type { DoctorCheck, DoctorFinding } from '../types';

export const sandbox: DoctorCheck = {
  id: 'sandbox',
  title: 'the coding tools\' own sandbox',
  network: 'none',
  step: 'sandbox',
  async run(ctx) {
    const out: DoctorFinding[] = [];
    const said: string[] = [];
    for (const runtime of ctx.writerRuntimes) {
      if (!(await ctx.detect(runtime)).installed) continue;
      const label = SCAN_RUNTIME_TABLE.find((e) => e.runtime === runtime)?.label ?? runtime;
      const r = readSandbox(ctx, runtime);
      if (r.state === 'cannot-start') out.push({ status: 'warn', runtime, ...(r.file ? { path: r.file } : {}), message: `${label}: its sandbox is ${r.why}, so it does not protect anything`, fix: 'install what is missing (https://governagents.io/docs/cli/sandbox#linux), or turn it off: governagents sandbox off' });
      else said.push(`${label} ${r.state === 'on' ? 'on' : r.state === 'off' ? 'off' : r.state === 'openshell' ? 'inside OpenShell' : 'not known'}`);
    }
    if (said.length) out.push({ status: 'ok', message: `sandbox for commands: ${said.join(', ')} (governagents sandbox shows and sets it)` });
    return out;
  },
};
