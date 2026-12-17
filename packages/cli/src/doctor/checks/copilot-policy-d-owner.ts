/**
 * `copilot-policy-d-owner`: the Copilot CLI `policy.d`
 * install is a file Copilot CLI loads and a user without admin rights cannot change.
 *
 * When `/etc/github-copilot/policy.d/governagents.json` exists (the path of
 * `copilotCli.hookInstall.managed`, through the path tables), the file and the `policy.d`
 * directory must be owned by root and not writable by group or others (`mode & 0o022` is 0);
 * GitHub: "On POSIX systems, policy files must be owned by root and must not be group- or
 * world-writable" (hooks reference, read 2026-10-16). Anything else is `fail`: a file Copilot CLI may
 * refuse, or one a user could edit or replace, is not the T3 install describes. A symbolic
 * link is `fail` too (the managed writer, 5.7.2, writes the file itself), and so is a file that is
 * not one Copilot CLI can read as hooks; a root-owned file with no Govern Agents entry is a `warn`.
 *
 * The binary the entries run (the managed install's `/usr/local/lib/governagents/governagents`) is held to
 * the same rule, as a regular file, and so is every directory above it up to `/` (`policyDBinaryProblems`): a user who
 * can replace it, for example where an Intel Mac's Homebrew owns `/usr/local/lib`, can make every call allowed. A
 * missing binary is `fail` too (Copilot CLI then denies every call with its own "hook errored" reason).
 *
 * When there is no `policy.d` file, it reports nothing. `stat` is the context's (`DoctorFs`), and
 * the path is read through `systemPath`, so tests run the rules without root.
 */
import { CAPABILITIES } from '@governagents/connectors';
import { windowsManagedPath } from '../../platform/windows-managed-table';
import { COPILOT_CLI, copilotPolicyD } from '../copilot';
import type { DoctorContext } from '../context';
import type { DoctorCheck, DoctorFinding } from '../types';
import { chainTrustProblem } from '../windows-managed';

/**
 * The Windows branch. `C:\ProgramData\GitHub\Copilot\policy.d\governagents.json` (from `FOLDERID_ProgramData`
 * and `capabilities.json` `windowsManaged`), its folders and the file pass the administrator-only check (the `adminOnlyProblem`) in place of the POSIX owner and mode test, the same rule the managed writer's `verify` applies.
 */
async function windowsPolicyD(ctx: DoctorContext): Promise<DoctorFinding[]> {
  if (!ctx.windowsManaged) return [];
  let host;
  try { host = await ctx.windowsManaged(); } catch { return []; }
  const file = windowsManagedPath('copilot-cli.policy.managed', host.roots, ctx.capabilities ?? CAPABILITIES);
  if (!file || !host.inspect(file)) return [];
  const problem = chainTrustProblem(host, file, host.roots.programData);
  if (problem) return [{ status: 'fail', runtime: COPILOT_CLI, path: file, message: `${problem}: Copilot CLI's policy.d hooks there could be changed by a user, so the managed install does not hold`, fix: 'ask your device management admin to run the managed installer again (governagents install --managed, elevated): it re-secures the folder and moves stray files to the quarantine folder' }];
  return [{ status: 'ok', runtime: COPILOT_CLI, path: file, message: `${file} and every folder above it can be changed by administrators only (the Windows form of the policy.d owner test); policy.d hooks, no T2 floor on Windows` }];
}

export const copilotPolicyDOwner: DoctorCheck = {
  id: 'copilot-policy-d-owner',
  title: 'the Copilot CLI policy.d file and its directory are root-owned and not writable by group or others',
  network: 'none',
  step: '3.3b',
  async run(ctx) {
    if (ctx.platform.os === 'win32') return windowsPolicyD(ctx);
    const p = copilotPolicyD(ctx);
    if (!p) return [];
    const out: DoctorFinding[] = p.problems.map((x) => ({
      status: 'fail' as const,
      runtime: COPILOT_CLI,
      path: x.path,
      message: `${x.path} is ${x.problem}: Copilot CLI may refuse the policy.d hooks, or a user could change them, so the managed install does not hold`,
      fix: x.fix,
    }));
    if (p.readError) out.push({ status: 'fail', runtime: COPILOT_CLI, path: p.file, message: `${p.readError}: Copilot CLI cannot load the Govern Agents policy.d hooks from it`, fix: 'run governagents install --managed again, as root' });
    else if (p.commands === 0) out.push({ status: 'warn', runtime: COPILOT_CLI, path: p.file, message: `${p.file} holds no Govern Agents hook entry, so the managed install governs nothing`, fix: 'run governagents install --managed again, as root' });
    if (out.length === 0) out.push({ status: 'ok', runtime: COPILOT_CLI, path: p.file, message: `${p.file} and ${p.dir} are owned by root and not writable by group or others; their ${p.commands} Govern Agents entr${p.commands === 1 ? 'y runs' : 'ies run'} on the host and ignore disableAllHooks and folder trust` });
    return out;
  },
};
