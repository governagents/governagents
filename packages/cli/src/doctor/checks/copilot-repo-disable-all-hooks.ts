/**
 * `copilot-repo-disable-all-hooks`: the current repository's Copilot settings and hook files do not switch the
 * Govern Agents hooks off for Copilot CLI.
 *
 * Where Copilot CLI reads `disableAllHooks` is `capabilities.json`'s copilot-cli `hookSwitches`
 * (GitHub's hooks reference and CLI configuration-directory reference, read 2026-10-16), resolved
 * through the path tables; this check names no path of its own:
 *
 *   - `~/.copilot/settings.json` (or `$COPILOT_HOME/settings.json`), then the repository's
 *     `.github/copilot/settings.json`, then its `.github/copilot/settings.local.json`: a later file's
 *     value overrides an earlier one ("Repository takes precedence"), and a `true` that applies skips
 *     every user, repository and plugin hook, Govern Agents' included;
 *   - the cross-tool `.claude/settings.json` and `.claude/settings.local.json`, which Copilot CLI also
 *     reads for `disableAllHooks`; GitHub does not say where they rank, so a `true` there fails unless
 *     a `.github/copilot` file sets `false`, and then it is a `warn` (doctor cannot tell which wins);
 *   - a hook file of ours that sets the key itself (the user file, or a repository
 *     `.github/hooks/*.json` with Govern Agents entries): that file's hooks are skipped.
 *
 * Statuses:
 *   - a switch that applies, on a user install (or a `policy.d` file Copilot CLI may refuse, see
 *     `copilot-policy-d-owner`): `fail`;
 *   - the same with a sound `policy.d` install: `ok`, with the note that `policy.d` hooks ignore
 *     `disableAllHooks` (3.3);
 *   - a settings file that is not JSON: `warn`;
 *   - no Copilot install here (no user file of ours, no `policy.d` file, no repository hook file of
 *     ours): no finding.
 *
 * Claude Code's own reading of the `.claude` files is `project-hooks-disabled`'s.
 */
import { hookSwitchesFor } from '@governagents/connectors';
import { COPILOT_CLI, COPILOT_REPO_RUNTIME, copilotPolicyD, copilotSwitches, copilotUserInstall, policyDProtects, repoHookFiles, setsSwitch, type SwitchValue } from '../copilot';
import type { DoctorCheck, DoctorFinding } from '../types';

const IMMUNE_FIX = 'only the policy.d install (governagents install --managed) ignores it';

/** What a switch that applies turns off, by the file it is in. */
function disabledMessage(v: SwitchValue, projectDir: string | undefined): { message: string; fix: string } {
  const where = projectDir ? ` in ${projectDir}` : '';
  switch (v.record.id) {
    case 'copilot-cli.settings.user':
      return { message: `${v.path} sets "disableAllHooks": true, so Copilot CLI runs no user or repository hook${where}, Govern Agents' included`, fix: `remove "disableAllHooks" from ${v.path}; ${IMMUNE_FIX}` };
    case 'copilot-cli.settings.project':
      return { message: `${v.path} sets "disableAllHooks": true, so Copilot CLI runs no hook from any source but policy.d${where}, Govern Agents' user hooks included`, fix: `remove "disableAllHooks" from ${v.path} (it is committed: every clone has it); ${IMMUNE_FIX}` };
    case 'copilot-cli.settings.local':
      return { message: `${v.path} sets "disableAllHooks": true, so Copilot CLI runs no hook from any source but policy.d${where}, Govern Agents' user hooks included`, fix: `remove "disableAllHooks" from ${v.path} (a personal, usually ignored file); ${IMMUNE_FIX}` };
    default:
      return { message: `${v.path} sets "disableAllHooks": true, and Copilot CLI reads it from the cross-tool ${v.record.path}, so it runs no hook from any source but policy.d${where}, Govern Agents' user hooks included`, fix: `remove "disableAllHooks" from ${v.path}; ${IMMUNE_FIX}` };
  }
}

export const copilotRepoDisableAllHooks: DoctorCheck = {
  id: 'copilot-repo-disable-all-hooks',
  title: 'the Copilot settings and hook files here do not switch the Govern Agents hooks off',
  network: 'none',
  step: '3.3b',
  async run(ctx) {
    const rec = hookSwitchesFor(COPILOT_CLI);
    const user = copilotUserInstall(ctx);
    const policy = copilotPolicyD(ctx);
    const repoFiles = rec ? repoHookFiles(ctx, rec) : [];
    if (!user && !policy && repoFiles.length === 0) return [];
    if (!rec) return [{ status: 'warn', runtime: COPILOT_CLI, message: 'capabilities.json records no hook switches for Copilot CLI, so doctor cannot check them', fix: 'update governagents' }];
    const out: DoctorFinding[] = [];
    const sound = policyDProtects(policy) ? policy : null;
    const protects = sound !== null;
    const immune = sound ? `; the policy.d hooks (${sound.file}) ignore disableAllHooks, so they still govern Copilot CLI here` : '';

    let checked: string[] = [];
    if (user || policy) {
      const sw = copilotSwitches(ctx, rec)!;
      checked = sw.values.map((v) => v.path);
      for (const v of sw.values) if (v.error) out.push({ status: 'warn', runtime: COPILOT_CLI, path: v.path, message: `${v.error}; doctor cannot tell whether it disables the Copilot CLI hooks`, fix: `fix the JSON in ${v.path}` });
      const applies = sw.ranked?.value === true ? sw.ranked : null;
      const projectFalse = sw.ranked?.value === false && sw.ranked.record.scope === 'project' ? sw.ranked : null;
      const unranked = sw.unrankedTrue[0] ?? null;
      const by = applies ?? (unranked && !projectFalse ? unranked : null);
      if (by) {
        const m = disabledMessage(by, ctx.paths.projectDir);
        if (protects) out.push({ status: 'ok', runtime: COPILOT_CLI, path: by.path, message: `${by.path} sets "disableAllHooks": true${immune}` });
        else out.push({ status: 'fail', runtime: COPILOT_CLI, path: by.path, message: `${m.message}${!user && policy ? `; the policy.d file ${policy.file} is not one Copilot CLI can be relied on to load (see copilot-policy-d-owner)` : ''}`, fix: m.fix });
      } else if (unranked && projectFalse) {
        out.push({
          status: protects ? 'ok' : 'warn',
          runtime: COPILOT_CLI,
          path: unranked.path,
          message: `${unranked.path} sets "disableAllHooks": true and ${projectFalse.path} sets it to false; GitHub does not document which wins, so doctor cannot tell whether Copilot CLI runs the Govern Agents hooks here${immune}`,
          ...(protects ? {} : { fix: `remove "disableAllHooks" from ${unranked.path}` }),
        });
      }
    }

    if (user && setsSwitch(user.file, rec.key)) out.push({ status: 'fail', runtime: COPILOT_CLI, path: user.path, message: `${user.path} sets "disableAllHooks": true, which skips the Govern Agents hooks declared in it`, fix: `remove "disableAllHooks" from ${user.path}, or run governagents init` });
    for (const f of repoFiles) {
      if (f.switched) out.push({ status: 'fail', runtime: COPILOT_REPO_RUNTIME, path: f.path, message: `${f.path} sets "disableAllHooks": true, so Copilot CLI and the cloud agent skip the Govern Agents hooks declared in it`, fix: `remove "disableAllHooks" from ${f.path} (it is committed: every clone has it), or run governagents init --repo` });
    }

    if (out.length === 0) {
      const what = !(user || policy)
        ? `the Govern Agents hook files of ${ctx.paths.projectDir} do not set "disableAllHooks"`
        : ctx.paths.projectDir
          ? `the Copilot CLI settings that hold "disableAllHooks" (${checked.join(', ')}) do not disable hooks in ${ctx.paths.projectDir}`
          : `not run in a repository: only ${checked.join(', ')} was checked, and it does not disable hooks (run doctor inside the repository, or pass --dir)`;
      out.push({ status: 'ok', runtime: user || policy ? COPILOT_CLI : COPILOT_REPO_RUNTIME, message: `${what}${sound ? `; the policy.d hooks (${sound.file}) ignore disableAllHooks anyway` : ''}` });
    }
    return out;
  },
};
