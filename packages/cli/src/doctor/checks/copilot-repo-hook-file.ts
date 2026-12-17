/**
 * `copilot-repo-hook-file`: the repository's committed Copilot hook
 * file, normally the cloud agent's `.github/hooks/governagents.json`, is one Copilot CLI can run on this machine, and it
 * does not decide Copilot CLI's calls twice.
 *
 * Copilot CLI loads a repository's `.github/hooks/*.json` as well as its user and `policy.d` files, runs every entry
 * from every source, and denies a call when a `preToolUse` hook errors
 * (docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference, read 2026-10-17; capabilities.json
 * copilot-cli `findings.repo-file-double-delivery`). The cloud agent's file runs the managed install's root-owned
 * binary (`/usr/local/lib/governagents/governagents`), so in such a repository:
 *
 *   - an entry whose binary is missing here (a laptop without a managed install), or is not an executable file: `fail`
 *     when Copilot CLI is set up here (a user or `policy.d` install of ours), because Copilot CLI then denies every tool
 *     call in the repository with its own "hook errored" reason; `warn` otherwise (Copilot CLI, if it is used here,
 *     does the same; VS Code's Local harness treats the missing command as non-blocking);
 *   - the binary present and a Copilot CLI user or `policy.d` install as well: `warn`, because each Copilot CLI call
 *     is decided twice, the second time sent to `/hooks/copilot-cloud-agent` and recorded as a cloud-agent call (the
 *     payloads are identical), and a gated call raises a second approval;
 *   - the binary present and no other Copilot CLI install: `ok`, noting that Copilot CLI's calls here are labelled
 *     `copilot-cloud-agent`.
 *
 * No repository hook file with Govern Agents entries: nothing. Where the files are comes from capabilities.json's
 * copilot-cli `hookSwitches.hookFiles` (`repoHookFiles`), never a literal here. A machine-wide binary is read through
 * `ctx.systemPath`, so the tests run without one. Read only; local files only (`lint:oss`).
 */
import * as path from 'node:path';
import { hookSwitchesFor } from '@governagents/connectors';
import { COPILOT_CLI, COPILOT_REPO_RUNTIME, copilotPolicyD, copilotUserInstall, repoHookCommands } from '../copilot';
import type { DoctorContext } from '../context';
import { hookCommandBinary } from '../hook-files';
import type { DoctorCheck, DoctorFinding } from '../types';

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');

/** Why the binary cannot start here, or null when it is an executable regular file. */
function binaryProblem(ctx: DoctorContext, binary: string): string | null {
  const home = ctx.paths.home.replace(/\/+$/, '');
  const at = path.isAbsolute(binary) && binary !== home && !binary.startsWith(`${home}/`) ? ctx.systemPath(binary) : binary;
  try {
    const f = ctx.fs.stat(at);
    if (!f.isFile) return 'not a regular file';
    if ((f.mode & 0o111) === 0) return 'not executable';
    return null;
  } catch (e) {
    const code = errCode(e);
    return code === 'ENOENT' || code === 'ENOTDIR' ? 'missing' : `unreadable (${code || 'error'})`;
  }
}

export const copilotRepoHookFile: DoctorCheck = {
  id: 'copilot-repo-hook-file',
  title: 'the repository\'s Copilot hook file can run here, and does not decide Copilot CLI\'s calls twice',
  network: 'none',
  step: '3.3b',
  async run(ctx) {
    const rec = hookSwitchesFor(COPILOT_CLI);
    if (!rec) return [];
    const files = repoHookCommands(ctx, rec);
    if (files.length === 0) return [];
    const user = copilotUserInstall(ctx);
    const policy = copilotPolicyD(ctx);
    const other = [user ? user.path : null, policy && policy.commands > 0 ? policy.file : null].filter((x): x is string => x !== null);
    const out: DoctorFinding[] = [];
    for (const f of files) {
      const binaries = [...new Set(f.commands.map((c) => hookCommandBinary(c, ctx.paths.home)).filter((b): b is string => b !== null))];
      let broken = false;
      for (const b of binaries) {
        const problem = binaryProblem(ctx, b);
        if (!problem) continue;
        broken = true;
        out.push({
          status: other.length ? 'fail' : 'warn',
          runtime: COPILOT_CLI,
          path: f.path,
          message: `${f.path} runs ${b}, which is ${problem} on this machine; Copilot CLI loads this file too, and a preToolUse hook that cannot start denies the call, so ${other.length ? 'every Copilot CLI tool call in this repository is denied' : 'Copilot CLI, if it is used here, denies every tool call in this repository'} with Copilot's own "hook errored" reason (VS Code's Local harness lets the call proceed)`,
          fix: `install the managed binary (governagents install --managed, as root), or keep ${path.basename(f.path)} for the cloud agent only by not running Copilot CLI in this repository`,
        });
      }
      if (broken) continue;
      if (other.length) {
        out.push({
          status: 'warn',
          runtime: COPILOT_CLI,
          path: f.path,
          message: `Copilot CLI runs both ${f.path} and ${other.join(' and ')}, so each Copilot CLI call here is decided twice: the second decision goes to /hooks/${COPILOT_REPO_RUNTIME} (Copilot CLI's and the cloud agent's payloads are identical), is recorded as a cloud-agent call, and a gated call raises a second approval`,
          fix: 'expected while the repository serves the cloud agent; the payload cannot tell the two apart, so read the copilot-cloud-agent decisions from this machine as Copilot CLI\'s',
        });
      } else {
        out.push({ status: 'ok', runtime: COPILOT_CLI, path: f.path, message: `${f.path} can run here (${binaries.join(', ')}); a Copilot CLI call in this repository runs it and is recorded as a ${COPILOT_REPO_RUNTIME} call` });
      }
    }
    return out;
  },
};
