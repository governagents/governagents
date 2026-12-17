/**
 * Windows and Git Bash path forms.
 *
 * `paths.ts` matches its sensitivity sets on lower-cased path segments
 * anywhere in a path, with `\` read as a separator. This file adds the forms
 * a Windows command names a path with, so the same sets and the same location
 * rules (root, home, outside the workspace) hold on Windows:
 *
 *   - **The profile**: `%USERPROFILE%` (cmd), `$env:USERPROFILE` and
 *     `${env:USERPROFILE}` (PowerShell), `$USERPROFILE` (Git Bash, which
 *     inherits the Windows environment), `%HOMEDRIVE%%HOMEPATH%` and its
 *     PowerShell form, all read as `~`; `%APPDATA%` and `%LOCALAPPDATA%` as
 *     the folders under it. `~` and `$HOME` are `paths.ts`'s own.
 *   - **Machine folders**: `%ProgramData%`, `%ProgramFiles%`,
 *     `%SystemDrive%`, `%SystemRoot%` and the rest, read as their default
 *     locations on the system drive (`C:`). A machine whose folders live
 *     elsewhere still matches the sensitivity sets, which match segments
 *     anywhere; only the root and home flags assume `C:`.
 *   - **Drive letters**: `C:\x`, `c:/x` and Git Bash's `/c/x` are the same
 *     path, written `/c/x` here; `D:\` is a drive root. A
 *     drive with no separator (`D:`, `D:x`) is relative to that drive's
 *     current directory, which nobody can resolve, so it reads as a variable
 *     (unresolved, outside the workspace).
 *   - **Long and device forms**: `\\?\C:\x` is `C:\x`; `\\?\UNC\server\share`
 *     is `\\server\share`; `\\.\PhysicalDrive0` and `\\.\C:` are devices
 *     (`/dev/…`), so a write to them is `fs.device-write`.
 *   - **Other spellings of one folder** (review): a segment's
 *     trailing periods and spaces, the `All Users` and `Documents and
 *     Settings` aliases of `ProgramData` and `Users` (`windowsSegmentForms`),
 *     and 8.3 short names such as `PROGRA~3` and `CLAUDE~1`
 *     (`shortNameCovers`), all when the sets are matched.
 *
 * A single-letter top-level directory is read as a drive root on every
 * platform, so `rm -rf /x` on macOS or Linux also reports `targetsRoot`; it
 * is critical either way, because it is outside the workspace.
 *
 * `WINDOWS_PATH_RULES` adds the Windows-only members of the sets: the managed
 * install's key and config folders under `ProgramData`, the install folders
 * of `governagents.exe` and `swayantra.exe` (whose `.old-*` files `update` leaves there), the
 * PSReadLine history file, the Startup folders, the registry Run keys (as
 * `windows.ts` names registry paths), the event logs, Copilot's and VS
 * Code's machine-wide policy folders and keys, and
 * Claude Code's, Codex's and Cursor's managed folders (Claude Code's legacy
 * `C:\ProgramData\ClaudeCode\` among them), Claude Code's and Copilot's MDM registry keys.
 * `agentPolicyRegistryKey` tells `windows.ts` which registry keys those are.
 * Copilot's user hook folder (`~/.copilot/hooks/`) and VS Code's user
 * settings file (`%APPDATA%\Code\User\settings.json`) are in `paths.ts`'s own
 * set on every OS.
 *
 * Pure: no imports but types, so `@swayantra/policy/commands` stays free of
 * Cedar.
 */
import type { PathClass } from './paths';

/** A sensitivity rule over lower-cased segments, in `paths.ts`'s `Rule` shape. */
export interface WindowsPathRule {
  cls: PathClass;
  seq?: readonly string[];
  exact?: boolean;
  abs?: readonly string[];
  base?: RegExp;
}

/** Windows variables that name the profile or a folder under it (`~`-relative). */
const PROFILE_VARIABLES: Readonly<Record<string, string>> = {
  userprofile: '~',
  home: '~',
  appdata: '~/AppData/Roaming',
  localappdata: '~/AppData/Local',
  onedrive: '~/OneDrive',
};

/** Machine folders, at their default locations on the system drive. */
const MACHINE_VARIABLES: Readonly<Record<string, string>> = {
  programdata: '/c/ProgramData',
  allusersprofile: '/c/ProgramData',
  programfiles: '/c/Program Files',
  'programfiles(x86)': '/c/Program Files (x86)',
  programw6432: '/c/Program Files',
  commonprogramfiles: '/c/Program Files/Common Files',
  systemdrive: '/c',
  systemroot: '/c/Windows',
  windir: '/c/Windows',
  public: '/c/Users/Public',
};

/** `%HOMEDRIVE%%HOMEPATH%` and its PowerShell and Git Bash forms: the profile. */
const HOMEDRIVE_HOMEPATH = /^(?:%homedrive%%homepath%|\$env:homedrive\$env:homepath|\$\{env:homedrive\}\$\{env:homepath\}|\$\{?homedrive\}?\$\{?homepath\}?)(?=[\\/]|$)/i;

/** A leading Windows variable: `%NAME%`, `$env:NAME`, `${env:NAME}`, or (Git Bash) `$NAME` / `${NAME}`. */
const LEADING_VARIABLE = /^(?:%([A-Za-z_][A-Za-z0-9_()]*)%|\$\{env:([A-Za-z_][A-Za-z0-9_()]*)\}|\$env:([A-Za-z_][A-Za-z0-9_]*(?:\(x86\))?)|\$\{([A-Za-z_][A-Za-z0-9_()]*)\}|\$([A-Za-z_][A-Za-z0-9_]*))(?=[\\/]|$)/i;

/**
 * A path written in any Windows or Git Bash form, as `paths.ts` reads paths:
 * `/` separators, `~` for the profile, `/c/…` for drive `C:`. A path with no
 * Windows form comes back with only its backslashes turned into `/`.
 */
export function windowsPathForm(path: string): string {
  let p = path;
  const hd = HOMEDRIVE_HOMEPATH.exec(p);
  if (hd) p = `~${p.slice(hd[0].length)}`;
  else {
    const m = LEADING_VARIABLE.exec(p);
    if (m) {
      const name = (m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? '').toLowerCase();
      // Git Bash's `$NAME` form is only read for the Windows names (and PowerShell's `$home`, which is `$HOME`).
      const known = PROFILE_VARIABLES[name] ?? MACHINE_VARIABLES[name];
      if (known !== undefined) p = `${known}${p.slice(m[0].length)}`;
    }
  }
  p = p.replace(/\\/g, '/');
  // `\\?\C:\x`, `\\?\UNC\server\share\x`, `\\.\PhysicalDrive0`.
  if (/^\/\/\?\/unc\//i.test(p)) p = `//${p.slice('//?/UNC/'.length)}`;
  else if (/^\/\/[?.]\/[A-Za-z]:(?:\/|$)/.test(p) && p[2] === '?') p = p.slice(4);
  else if (/^\/\/\.\//.test(p)) p = `/dev/${p.slice(4).replace(/:$/, '')}`;
  const drive = /^([A-Za-z]):(\/.*)$/.exec(p);
  if (drive) return `/${drive[1]!.toLowerCase()}${drive[2]}`;
  // `D:` alone and `D:x`: relative to that drive's current directory.
  const relative = /^([A-Za-z]):([^/].*)?$/.exec(p);
  if (relative && !/^[A-Za-z]:\/\//.test(p)) return `$DRIVE_${relative[1]!.toUpperCase()}_CWD${relative[2] ? `/${relative[2]}` : ''}`;
  return p;
}

/** Does a path start at a root, a drive or the profile in any Windows form (`C:\x`, `\\server\x`, `%USERPROFILE%`, `$env:USERPROFILE`)? */
export function isWindowsRooted(path: string): boolean {
  const p = windowsPathForm(path);
  return p.startsWith('/') || p === '~' || p.startsWith('~/');
}

/** The segments of a drive root (`['c']` for `C:\`). */
export function isDriveRoot(segs: readonly string[]): boolean {
  return segs.length === 1 && /^[A-Za-z]$/.test(segs[0]!);
}

/**
 * The lower-cased segments `paths.ts` matches its sensitivity sets against, in Windows's own spellings of one folder
 * that `windowsPathForm` leaves as written (review):
 *
 *   - **Trailing periods and spaces.** Win32 path normalisation removes a single trailing period from a segment, and
 *     the trailing periods and spaces of the last one (Microsoft, "File path formats on Windows systems", Trim
 *     characters), so `C:\ProgramData\ClaudeCode.\x` is `C:\ProgramData\ClaudeCode\x`. Here every segment loses all
 *     of its trailing periods and spaces, on every OS and in the `\\?\` form too, which Windows does not trim: that
 *     over-matches, in the safe direction (a delete or write is judged as the folder's). A segment of periods only
 *     (`.`, `..`, `...`) is kept.
 *   - **The aliases of ProgramData.** `C:\Users\All Users` and `C:\Documents and Settings\All Users` are junctions to
 *     `C:\ProgramData`, and `C:\Documents and Settings` is one to `C:\Users`. A path through them is also matched as
 *     the aliased path: the second form returned, only when there is an alias.
 *
 * 8.3 short names (`PROGRA~3`, `CLAUDE~1`) are matched segment by segment instead (`shortNameCovers`).
 */
export function windowsSegmentForms(segs: readonly string[]): string[][] {
  let alias = false;
  const lower = segs.map((s) => {
    let l = s.toLowerCase();
    const last = l.charCodeAt(l.length - 1);
    if ((last === 46 || last === 32) && !/^\.+$/.test(l)) {
      const t = l.replace(/[. ]+$/, '');
      if (t) l = t;
    }
    if (l === 'all users' || l === 'documents and settings') alias = true;
    return l;
  });
  if (!alias) return [lower];
  const aliased: string[] = [];
  for (const s of lower) {
    if (s === 'documents and settings') aliased.push('users');
    else if (s === 'all users' && aliased[aliased.length - 1] === 'users') aliased[aliased.length - 1] = 'programdata';
    else aliased.push(s);
  }
  return [lower, aliased];
}

/** An 8.3 short name, lower-cased (`progra~1`, `claude~1`, `consol~1.txt`): up to six characters, `~`, a number, an optional extension. */
const SHORT_NAME = /^([a-z0-9_$%'@{}!#()&^`-]{1,6})~\d{1,6}(?:\.[a-z0-9_$%'@{}!#()&^`-]{1,3})?$/;

/** Does a lower-cased segment look like an 8.3 short name? */
export function isShortName(seg: string): boolean {
  return seg.includes('~') && SHORT_NAME.test(seg);
}

/**
 * Could the lower-cased 8.3 short name `seg` stand for the long name `want` (review)? Windows builds a
 * short name from the first six characters of the long name with its spaces and periods removed, so the stem must
 * start `want` once its spaces and periods are removed: `progra~3` covers `programdata` and `program files`,
 * `claude~1` covers `claudecode` and `.claude`. It over-matches, in the safe direction. The hashed form Windows uses
 * past four collisions (`PR1A2B~1`) is not read.
 */
export function shortNameCovers(seg: string, want: string): boolean {
  const m = SHORT_NAME.exec(seg);
  return m !== null && want.replace(/[ .]/g, '').startsWith(m[1]!);
}

/** `C:\Users\<name>` (lower-cased segments, drive first): the shape of a Windows profile folder. */
export function windowsHomeShaped(lower: readonly string[]): boolean {
  return lower.length === 3 && /^[a-z]$/.test(lower[0]!) && lower[1] === 'users' && !/^(?:public|default|default user|all users)$/.test(lower[2]!);
}

/** The profile folder a Windows workspace sits in (`C:\Users\<name>\…`), as segments; `undefined` when it is not under one. */
export function windowsHomeOf(segs: readonly string[]): string[] | undefined {
  if (segs.length >= 3 && /^[A-Za-z]$/.test(segs[0]!) && /^users$/i.test(segs[1]!) && !/^(?:public|default)$/i.test(segs[2]!)) return segs.slice(0, 3);
  return undefined;
}

const r = (cls: PathClass, spec: Omit<WindowsPathRule, 'cls'>): WindowsPathRule => ({ cls, ...spec });

/** The Windows-only members of `paths.ts`'s sensitivity sets (lower-cased segments). */
export const WINDOWS_PATH_RULES: readonly WindowsPathRule[] = [
  // The managed install: `<ProgramData>\SwaYantra\keys\` (each account's key) and the machine config, policy and quarantine.
  r('swayantra-keys', { seq: ['programdata', 'swayantra', 'keys'] }),
  r('swayantra-config', { seq: ['programdata', 'swayantra'] }),
  // The install folders of `swayantra.exe` and the `.old-*` files `update` renames aside there.
  r('hook-binary', { seq: ['appdata', 'local', 'programs', 'swayantra'] }),
  // Stage B part 2 of the rename: the user install's new folder, `%LOCALAPPDATA%\Programs\GovernAgents\governagents.exe`.
  r('hook-binary', { seq: ['appdata', 'local', 'programs', 'governagents'] }),
  r('hook-binary', { seq: ['program files', 'swayantra'] }),
  r('hook-binary', { seq: ['program files (x86)', 'swayantra'] }),
  // Stage B part 4 of the rename: the managed install's folders under the new name, `<ProgramData>\GovernAgents\`
  // (keys, machine config, policy and quarantine) and `<ProgramFiles>\GovernAgents\governagents.exe`; the old
  // folders above stay recognised.
  r('swayantra-keys', { seq: ['programdata', 'governagents', 'keys'] }),
  r('swayantra-config', { seq: ['programdata', 'governagents'] }),
  r('hook-binary', { seq: ['program files', 'governagents'] }),
  r('hook-binary', { seq: ['program files (x86)', 'governagents'] }),
  // Copilot's machine-wide files on Windows, `paths.ts`'s `/etc/github-copilot` set: the policy
  // hooks (`C:\ProgramData\GitHub\Copilot\policy.d\`, and the `HKLM\Software\Policies\GitHub\Copilot` values; GitHub's CLI
  // hooks reference, read 2026-10-17) and the managed-settings file (`%ProgramFiles%\GitHubCopilot\`); and VS Code's
  // device policies (`Software\Policies\Microsoft\VSCode`, capabilities.json copilot-vscode enterprisePolicies).
  r('agent-config', { seq: ['programdata', 'github', 'copilot'] }),
  r('agent-config', { seq: ['program files', 'githubcopilot'] }),
  r('agent-config', { seq: ['software', 'policies', 'github', 'copilot'] }),
  r('agent-config', { seq: ['software', 'policies', 'microsoft', 'vscode'] }),
  // Matched anywhere, so WSL's view of a Windows folder (`/mnt/c/Program Files/ClaudeCode/…`) is
  // the same member.
  //
  // Claude Code: `C:\Program Files\ClaudeCode\` (`managed-settings.json`, `managed-settings.d\`, `managed-mcp.json`, the
  // managed-policy `CLAUDE.md`; code.claude.com/docs/en/managed-settings, /docs/en/managed-mcp and /docs/en/memory), which
  // WSL also reads when `wslInheritsWindowsSettings` is on (/docs/en/settings-reference), and the `Settings` value under
  // `HKLM\SOFTWARE\Policies\ClaudeCode` and the user-writable `HKCU\SOFTWARE\Policies\ClaudeCode`.
  //
  // Claude Code's legacy Windows location, `C:\ProgramData\ClaudeCode\`, is a member too. The same page ("Where each mechanism stores the policy", read 2026-10-17) says "Claude Code doesn't read the
  // legacy Windows path `C:\ProgramData\ClaudeCode\managed-settings.json`"; it names no versions. We assume older
  // releases did read it, so a write there is still tampering, the same as a write to the current folder.
  // `%ProgramData%`, `%ALLUSERSPROFILE%` and their PowerShell and Git Bash forms read as `/c/ProgramData`
  // (`windowsPathForm`, above).
  r('agent-config', { seq: ['program files', 'claudecode'] }),
  r('agent-config', { seq: ['programdata', 'claudecode'] }),
  r('agent-config', { seq: ['software', 'policies', 'claudecode'] }),
  // Codex: `%ProgramData%\OpenAI\Codex\requirements.toml` (learn.chatgpt.com/docs/enterprise/managed-configuration and
  // /docs/enterprise/windows-deployment; developers.openai.com/codex redirects there).
  r('agent-config', { seq: ['programdata', 'openai', 'codex'] }),
  // Cursor: the enterprise hooks file `C:\ProgramData\Cursor\hooks.json` and the scripts beside it (cursor.com/docs/hooks).
  // Cursor's Group Policy key is named only inside the ADMX it ships, not in its docs, so it is not a member.
  r('agent-config', { seq: ['programdata', 'cursor'] }),
  // Copilot's MDM registry policy, `HKLM\SOFTWARE\Policies\GitHubCopilot`: one key, beside the policy hooks' `GitHub\Copilot`
  // (docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference "MDM managed settings sources", and
  // deploy-managed-settings).
  r('agent-config', { seq: ['software', 'policies', 'githubcopilot'] }),
  // PowerShell's PSReadLine history (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`).
  r('shell-history', { seq: ['psreadline', 'consolehost_history.txt'], exact: true }),
  // The per-user and all-users Startup folders.
  r('autostart', { seq: ['start menu', 'programs', 'startup'] }),
  // Registry Run keys, as `windows.ts` names registry paths (`/registry/hkcu/software/microsoft/windows/currentversion/run`).
  r('autostart', { seq: ['microsoft', 'windows', 'currentversion', 'run'] }),
  r('autostart', { seq: ['microsoft', 'windows', 'currentversion', 'runonce'] }),
  // The event logs.
  r('audit-log', { seq: ['system32', 'winevt', 'logs'] }),
];

/** The coding agents' registry policy keys among the members above (`software\policies\…`), lower-cased. */
const AGENT_POLICY_KEYS: readonly (readonly string[])[] = WINDOWS_PATH_RULES.filter((x) => x.cls === 'agent-config' && x.seq?.[0] === 'software' && x.seq[1] === 'policies').map((x) => x.seq!);

/**
 * Does a registry key, in any form `reg.exe` or PowerShell names it (`HKLM\SOFTWARE\Policies\ClaudeCode`,
 * `HKEY_LOCAL_MACHINE\…`, `HKLM:\…`, `Registry::HKLM\…`, `-Path:HKLM:\…`, `/registry/hklm/…`, any case), name a coding
 * agent's policy key or a key under it? `windows.ts` raises `agent.config-tamper` when `reg` or an `*-ItemProperty`
 * cmdlet changes one: those set a value without naming a file target.
 */
export function agentPolicyRegistryKey(key: string): boolean {
  const segs = key.toLowerCase().split(/[\\/]+/);
  return AGENT_POLICY_KEYS.some((seq) => segs.some((_, i) => seq.every((s, j) => segs[i + j] === s)));
}
