/**
 * The Codex writer. User mode only (the managed
 * `requirements.toml` is 5.7.2's). What it writes is `connector('codex').hookInstall.user` and
 * `mcpBridgeInstall.user`, and nothing else:
 *
 *   ~/.codex/hooks.json   PreToolUse, PermissionRequest and PostToolUse, each
 *                         { matcher: "", hooks: [{ type: "command", command: "/usr/bin/env -i <abs> hook codex --timeout 600", timeout: 600 }] }
 *                         (the generic JSON writer, `createHookWriter`);
 *   ~/.codex/config.toml  `[features] hooks = true` and the bridge's table, edited line by line
 *                         (`./extra-files.ts`, `./toml-edit.ts`; `CODEX_HOME` moves the file):
 *                           [mcp_servers.governagents]
 *                           command = "/usr/bin/env"
 *                           args = ["-i", "<abs>", "mcp", "--runtime", "codex", "--tool-timeout", "600"]
 *                           tool_timeout_sec = 600
 *   ~/.codex/rules/governagents.rules  the 2b.3 floor, `renderCodexRulesFile(compileNativeFloor('codex'))`
 *                         (`nativeFloorFile`): prefix_rule entries with decision "forbidden".
 *
 * Codex runs a user hook only after the one-time `/hooks` trust step, which no installer can do, so
 * the plan carries it as a user step (`userSteps`) and `verify` reports trust through the `codexHookTrustState`, exactly as `doctor`'s `codex-hooks-trusted` reads it. Codex lets a call
 * proceed when a user hook cannot start, crashes or times out (T5), so `detect` makes no
 * fail-closed claim.
 *
 * The same three files under the profile (`<profile>\.codex\hooks.json`,
 * `config.toml` and `rules\governagents.rules`; `../platform/windows-table.ts`), written with the file
 * handling (`WriterEnv.fs`). The entry's `command` is the quoted line, `"<swayantra.exe>" hook codex
 * --timeout 600` (`WINDOWS_HOOK_LAUNCHERS.codex`: Codex runs a hook through `%COMSPEC%`, cmd.exe by
 * default, `/C`); no `commandWindows` override is written. The bridge's table is not written on Windows
 * (`./extra-files.ts`). `verify` reads trust through the writer's own reads there.
 */
import { connector } from '@governagents/connectors';
import type { DoctorFs } from '../doctor/context';
import { windowsEnvGet } from '../platform/windows';
import { isWindowsPath } from '../platform/windows-paths';
import { createHookWriter, detectRuntime, type ExtraContext } from './common';
import { configExtras } from './extra-files';
import type { WriterFs } from './fs';
import { WRITER_LABELS, type RuntimeWriter, type VerifyCheck, type WriterEnv } from './types';

const CODEX = WRITER_LABELS.codex;

/** The trust step, as `doctor` words its fix (`CODEX_TRUST_FIX` in `../doctor/checks/codex-hooks-trusted.ts`; a test keeps them equal). */
export const CODEX_TRUST_STEP = 'open ChatGPT (Codex), run `/hooks` and trust the Govern Agents hooks';

function codexNotes(x: ExtraContext): string[] {
  const out: string[] = [];
  // On Windows the variable is looked up by Windows's case rule, and an absolute value is a drive or UNC path.
  const windows = x.env.fs?.os === 'win32';
  const home = windows ? windowsEnvGet(x.env.paths.env, 'CODEX_HOME') : x.env.paths.env.CODEX_HOME;
  if (home && (windows ? isWindowsPath(home) : home.startsWith('/'))) {
    out.push(`CODEX_HOME is ${home}: config.toml and the rules file go there, but the hooks page of ${CODEX} names only ~/.codex/hooks.json, so whether it reads the hooks from there while CODEX_HOME is set is not verified yet; run governagents doctor after a ${CODEX} session`);
  }
  if (windows) out.push(`on Windows ${CODEX} runs the hook command through %COMSPEC% (cmd.exe unless COMSPEC names another shell; its documentation names no Windows shell, its source does), and lets the call proceed when the hook cannot start (T5); governagents doctor reports a ${CODEX} hook that has not reached Govern Agents`);
  return out;
}

/** Doctor's reads over the writer's own (on Windows, the fake in the tests), for the trust reading. */
function doctorFsOver(fs: WriterFs): DoctorFs {
  const enoent = (p: string) => Object.assign(new Error(`ENOENT: no such file or directory, '${p}'`), { code: 'ENOENT' });
  const facts = (p: string, follow: boolean) => {
    const s = follow ? fs.stat(p) : fs.lstat(p);
    if (!s) throw enoent(p);
    return { isFile: s.kind === 'file', isDirectory: s.kind === 'dir', isSymlink: s.kind === 'link', uid: s.uid ?? -1, mode: s.mode ?? 0, size: 0 };
  };
  return {
    lstat: (p) => facts(p, false),
    stat: (p) => facts(p, true),
    readFile: (p) => { const b = fs.readFile(p); if (b === null) throw enoent(p); return b.toString('utf8'); },
    readdir: () => { throw Object.assign(new Error('the writer reads no directory listing'), { code: 'ENOTSUP' }); },
    realpath: (p) => fs.realpath(p),
  };
}

/** The reading of trust, from local files (the module is loaded on demand: doctor's context imports the writers). */
async function codexTrust(x: ExtraContext): Promise<VerifyCheck[]> {
  const { codexHookTrustState } = await import('../doctor/checks/codex-hooks-trusted');
  const version = detectRuntime('codex', CODEX, x.env, x.spec).version;
  // On Windows through the writer's own reads (`node:fs` there; a fake Windows machine in the tests).
  const s = codexHookTrustState(x.env.paths, version, { platform: x.env.platform, spec: x.spec, ...(x.env.fs?.os === 'win32' ? { fs: doctorFsOver(x.env.fs) } : {}) });
  const check = (ok: boolean, detail: string, path?: string): VerifyCheck[] => [{ id: 'trust', ok, detail, ...(path ? { path } : {}) }];
  switch (s.state) {
    case 'no-hook':
      return check(false, `${s.hooksFile} has no Govern Agents hook for ${CODEX} to trust`, s.hooksFile);
    case 'hooks-unreadable':
      return check(false, s.reason, s.hooksFile);
    case 'trusted':
      return check(true, `${CODEX} ${s.version} trusts the Govern Agents hooks (${s.trustFile})`, s.trustFile);
    case 'untrusted':
      return check(false, `${CODEX} ${s.version} has not trusted the Govern Agents hooks (${s.trustFileMissing ? `${s.trustFile} does not exist` : `${s.trustFile} does not name ${s.untrusted.length} of them`}), so it skips them: ${CODEX_TRUST_STEP}`, s.trustFile);
    case 'unknown':
      return check(false, `whether ${CODEX} trusts the Govern Agents hooks is not verified (${s.why}): ${CODEX_TRUST_STEP}; governagents doctor confirms it once a ${CODEX} hook event reaches Govern Agents`, s.hooksFile);
  }
}

export function codexWriter(env: WriterEnv): RuntimeWriter {
  const def = connector('codex');
  return createHookWriter({
    runtime: 'codex',
    install: def?.hookInstall,
    // The bridge's entry is a TOML table in config.toml beside features.hooks, so the extras write it, not the JSON path.
    extras: configExtras({
      ...(def?.mcpBridgeInstall ? { mcp: def.mcpBridgeInstall } : {}),
      notes: codexNotes,
      userSteps: () => [`${CODEX} runs the Govern Agents hooks only once you trust them: ${CODEX_TRUST_STEP}. No installer can do this for you, and it asks again whenever the hooks change.`],
      verify: codexTrust,
    }),
    detect: async (e, spec) => detectRuntime('codex', CODEX, e, spec),
  }, env);
}
