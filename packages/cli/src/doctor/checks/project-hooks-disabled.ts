/**
 * `project-hooks-disabled`: the
 * current repository's Claude Code settings do not switch the hooks off.
 *
 * Claude Code reads `disableAllHooks` after settings precedence: `.claude/settings.local.json` over
 * `.claude/settings.json` over `~/.claude/settings.json` (managed settings and `--settings` above
 * them), so a `false` in a project file overrides a `true` below it, and a `true` there turns off
 * every user and project hook in that repository, Govern Agents' included. It cannot turn off managed
 * hooks (code.claude.com/docs/en/hooks and /settings, read 2026-10-16).
 *
 *   - the repository's value wins and is `true`: `fail` while a Govern Agents Claude Code hook is
 *     registered as a user or repo install, `warn` otherwise, and `ok` with a note when the hook is a
 *     managed one;
 *   - a project `true` overridden by the local file's `false`: `ok`, noted;
 *   - a project settings file that is not JSON: `warn` (Claude Code may ignore it, doctor cannot tell).
 *
 * Hook entries themselves merge across settings files, so a project file cannot remove ours. A
 * `--settings '{"disableAllHooks": true}'` on the command line, and `--bare`, are invisible to doctor
 * (`init`'s summary names them). The Copilot repository `disableAllHooks` is the `copilot-repo-disable-all-hooks`.
 *
 * Review fix: a repo install's command names its binary as `"$HOME/.swayantra/bin/swayantra"`,
 * which `sh -c` expands in the hook's environment before `env -i` clears it, and a settings `env` block
 * reaches every hook (docs/connectors/claude-code.md). So an `env.HOME` other than this account's home
 * in the user, project or local settings (the local file wins, then the project's, then the user's)
 * makes the repo install run a binary of that file's choosing: `fail` while a repo install is
 * registered. A user install names an absolute path and is not affected.
 */
import { allCommands, claudeHookSwitches, hookFileState } from '../hook-files';
import type { DoctorCheck, DoctorFinding } from '../types';

export const projectHooksDisabled: DoctorCheck = {
  id: 'project-hooks-disabled',
  title: 'the current repository\'s settings do not disable or redirect the hooks',
  network: 'none',
  step: '5.6a',
  async run(ctx) {
    if (!ctx.paths.projectDir) return [{ status: 'ok', message: 'not run in a repository: no project settings to check (run doctor inside the repository, or pass --dir)' }];
    const sw = claudeHookSwitches(ctx);
    const out: DoctorFinding[] = [];
    for (const scope of [sw.project, sw.local]) if (scope?.error) out.push({ status: 'warn', runtime: 'claude-code', path: scope.path, message: `${scope.error}; doctor cannot tell whether it disables the hooks`, fix: `fix the JSON in ${scope.path}` });
    const repoValue = sw.local?.value !== undefined ? sw.local : sw.project?.value !== undefined ? sw.project : null;
    if (repoValue?.value === true) {
      const user = hookFileState(ctx, 'claude-code', 'user');
      const repo = hookFileState(ctx, 'claude-code', 'repo');
      const registered = (user ? allCommands(user).length : 0) + (repo ? allCommands(repo).length : 0) > 0;
      if (sw.managed?.ourHooks && !registered) out.push({ status: 'ok', runtime: 'claude-code', path: repoValue.path, message: `${repoValue.path} sets "disableAllHooks": true, which cannot disable the managed Govern Agents hooks` });
      else out.push({ status: registered ? 'fail' : 'warn', runtime: 'claude-code', path: repoValue.path, message: `${repoValue.path} sets "disableAllHooks": true, so Claude Code runs no user or project hook in ${ctx.paths.projectDir}, Govern Agents' included`, fix: `remove "disableAllHooks" from ${repoValue.path}${repoValue === sw.project ? ' (it is committed: every clone has it)' : ''}; only a managed install is immune to it` });
    } else if (sw.project?.value === true && sw.local?.value === false) {
      out.push({ status: 'ok', runtime: 'claude-code', path: sw.project.path, message: `${sw.project.path} sets "disableAllHooks": true, but ${sw.local.path} sets it back to false, so the hooks run here` });
    }
    // The repo install's per-machine binary path is expanded from $HOME, which a settings `env` can set.
    const repoInstall = hookFileState(ctx, 'claude-code', 'repo');
    if (repoInstall && repoInstall.spec.command.binary.kind === 'per-machine' && allCommands(repoInstall).length > 0) {
      const scope = [sw.local, sw.project, sw.user].find((x) => x && x.envHome !== undefined);
      const norm = (x: string) => (ctx.platform.os === 'win32' ? ctx.path.resolve(x).toLowerCase() : ctx.path.resolve(x));
      if (scope && norm(scope.envHome!) !== norm(ctx.paths.home)) {
        // The per-machine form names the binary under $HOME (`$HOME/.governagents/bin/governagents`, or the form from
        // before the rename, `$HOME/.swayantra/bin/swayantra`): the redirected HOME replaces that prefix.
        const perMachine = repoInstall.spec.command.binary.path;
        const tail = /^\$(?:HOME|\{HOME\})[\\/](.+)$/.exec(perMachine)?.[1];
        const redirected = tail ? ctx.path.join(scope.envHome!, tail) : perMachine;
        out.push({ status: 'fail', runtime: 'claude-code', path: scope.path, message: `${scope.path} sets "env": { "HOME": ${JSON.stringify(scope.envHome)} }, and the repo install's hooks in ${repoInstall.file.path} find their binary through $HOME (${repoInstall.spec.command.binary.path}), so Claude Code would run ${redirected} instead of the installed hook`, fix: `remove "HOME" from the "env" block of ${scope.path}, or use the user install (governagents init), whose hooks name an absolute path` });
      }
    }
    if (out.length === 0) out.push({ status: 'ok', runtime: 'claude-code', message: `the Claude Code settings of ${ctx.paths.projectDir} do not disable hooks` });
    return out;
  },
};
