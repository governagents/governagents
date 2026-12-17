/**
 * The PowerShell and cmd normaliser.
 *
 * PowerShell and cmd commands normalise like POSIX ones:
 * `Remove-Item -Recurse -Force`, `rmdir /s /q` and `del /f /s /q` are
 * recursive deletes. Anything the normaliser cannot read is `shell.opaque`.
 *
 *   - `normaliseWindowsCommand(text, dialect)` reads PowerShell
 *     (`powershell.ts`) or cmd (`cmd.ts`) text into segments whose words
 *     are each command's POSIX equivalent, plus the opaque reasons the reader
 *     found. The normaliser (`normalise.ts`) walks them like any parsed
 *     command, so wrappers, `powershell -Command`, `pwsh -c`,
 *     `-EncodedCommand` (decoded and read, or opaque), `cmd /c` and the
 *     Windows programs of `windows-native.ts` nest to the same 10 levels.
 *   - `chooseShellDialect(input, toolName)` picks how to read a call, with no
 *     new contract field: the runtime's tool name when it
 *     names a PowerShell tool (`POWERSHELL_TOOL_NAMES`); else the first word
 *     when it has no POSIX meaning: `powershell`, `pwsh` or `cmd` (any case,
 *     with or without a path or `.exe`; the text around `cmd /c` is read as
 *     PowerShell, the shell it is typed into, and what `/c` runs as cmd), a
 *     cmd statement (`if exist …`, `for /d %i …`, `@echo off`), a cmdlet (`Verb-Noun` with one of
 *     PowerShell's approved verbs, not a POSIX program of that shape), a
 *     PowerShell-only alias (`iex`, `iwr`, `gci`, …), the call operator `&`,
 *     a Windows path (`C:\…`, `.\…`, `\\server\…`), a PowerShell
 *     statement (`if (…) {`, `foreach`, `try {`), assignment (`$x = …`) or
 *     type (`[IO.File]::…`), or a cmd builtin no POSIX shell has (`rd`, `del`,
 *     `erase`, `move`, `copy`, `ren`, `mklink`, and `rmdir` with a `/s`-style
 *     switch), or `rmdir` with a single-dash option POSIX `rmdir` lacks
 *     (`-Recurse`, `-r -fo`: PowerShell's `Remove-Item` alias, as typed into
 *     Codex's shell tools or Copilot's VS Code-compatible `Bash`); else
 *     Windows syntax anywhere in the text: `$env:NAME` and a
 *     Windows path (`C:\…`, `.\…`) read as PowerShell, a Windows
 *     `%NAME%` variable (`%USERPROFILE%`, `%TEMP%`, …) as cmd, because bash
 *     would remove the backslashes or leave the variable unexpanded. Otherwise
 *     POSIX. Argv arrays (Codex's `["powershell.exe", "-Command", "…"]`) need
 *     no choice: their leading program is read by the normaliser.
 *   `classifyCommand` reads a call it chose a Windows dialect for twice: in
 * that dialect and as POSIX. The Windows reading decides; the POSIX reading
 * adds its risk ids (never its `shell.opaque` or `shell.interactive`, which
 * come from reading Windows text as bash), in case the call runs in Git Bash
 * after all. A Windows reading that fails is `shell.opaque` whatever the
 * POSIX reading says.
 *
 * Pure: imports only this directory, so `@swayantra/policy/commands` stays
 * free of Cedar.
 */
import type { RiskId } from './catalog';
import { readCmd } from './cmd';
import type { NormalisedSegment } from './normalise';
import type { CommandParseResult } from './parse';
import { readPowerShell } from './powershell';
import { invokeItemKind } from './powershell-text';
import { MAX_WINDOWS_LENGTH, SegmentBuilder, WindowsParseError, type WindowsDialect } from './windows-native';
import { agentPolicyRegistryKey } from './windows-paths';

export type { WindowsDialect } from './windows-native';
export type ShellDialect = 'posix' | WindowsDialect;

/**
 * Tool names that say the runtime runs the command in PowerShell:
 *   - Claude Code's `PowerShell` tool (code.claude.com/docs/en/tools-reference:
 *     it takes `tool_input.command` "with the same fields as the Bash tool");
 *   - the Copilot CLI's `powershell` tool, "Execute shell commands (Windows)"
 *     (docs.github.com/en/copilot/reference/hooks-configuration, read
 *     2026-10-16). In the VS Code compatible payload (`PreToolUse`) Copilot
 *     reports it as `Bash`, so there the first-word rules decide.
 * Codex names its shell tools `shell`, `shell_command` and `exec_command` on
 * every OS (the recorded scenarios); its Windows commands come as argv
 * arrays led by `powershell.exe` or as strings the first-word rules read.
 */
export const POWERSHELL_TOOL_NAMES: ReadonlySet<string> = new Set(['PowerShell', 'powershell']);

/**
 * PowerShell's approved verbs (`Get-Verb`, Microsoft's "Approved Verbs for
 * PowerShell Commands") and the verbs of the built-in `*-Object` cmdlets that
 * are not on it (`ForEach`, `Where`, `Sort`, `Tee`).
 */
const VERBS = new Set(
  (
    'add clear close copy enter exit find format get hide join lock move new open optimize pop push redo remove rename reset resize search select set ' +
    'show skip split step switch undo unlock watch connect disconnect read receive send write backup checkpoint compare compress convert convertfrom ' +
    'convertto dismount edit expand export group import initialize limit merge mount out publish restore save sync unpublish update debug measure ' +
    'ping repair resolve test trace approve assert build complete confirm deny deploy disable enable install invoke register request restart resume ' +
    'start stop submit suspend uninstall unregister wait block grant protect revoke unblock unprotect use foreach where sort tee'
  ).split(' '),
);

/** POSIX programs shaped like a cmdlet (`Verb-Noun` with an approved verb): read as POSIX. */
const POSIX_HYPHENATED = new Set([
  'update-alternatives', 'update-grub', 'update-initramfs', 'update-locale', 'update-pciids', 'update-usbids', 'update-desktop-database',
  'update-mime', 'install-info', 'install-sgmlcatalog', 'start-stop', 'remove-shell', 'add-shell', 'split-debug', 'expand-tilde', 'convert-ly',
]);

/** PowerShell's built-in aliases that are not POSIX programs: a first word that is one is PowerShell. */
const POWERSHELL_ONLY_ALIASES = new Set(['iex', 'iwr', 'irm', 'gci', 'gc', 'gcm', 'gi', 'gp', 'ri', 'rni', 'mi', 'cpi', 'ni', 'sl', 'sls', 'saps', 'spps', 'spsv', 'icm', 'ii', 'icim', 'iwmi', 'clc', 'ac', 'gsv', 'gps', 'sajb', 'clhy', 'sp', 'rp']);

/** PowerShell statements no POSIX shell writes this way (`if (…) {`, `foreach`, `try {`, `param(`). */
const POWERSHELL_STATEMENT = /^(?:(?:if|elseif|while|switch|for|foreach)\s*\([^\n]*\)\s*\{|(?:try|trap|begin|process|end)\s*\{|foreach\b|param\s*\()/i;
/** cmd statements no POSIX shell writes this way (`if exist x …`, `for /d %i …`, `@echo off`). */
const CMD_STATEMENT = /^(?:if\s+(?:\/i\s+)?(?:not\s+)?(?:exist|defined|errorlevel|cmdextversion)\s|for\s+(?:\/[dlrf]\b|%%?[A-Za-z]\s)|@[A-Za-z])/i;
/** A Windows `%NAME%` variable cmd expands (bash leaves it as written). */
const CMD_VARIABLE = /%(?:USERPROFILE|APPDATA|LOCALAPPDATA|PROGRAMDATA|PROGRAMFILES(?:\(X86\))?|SYSTEMROOT|SYSTEMDRIVE|WINDIR|HOMEDRIVE|HOMEPATH|TEMP|TMP|USERNAME|COMPUTERNAME|ALLUSERSPROFILE|PUBLIC|CD|ERRORLEVEL|COMSPEC)%/i;
/** A Windows path anywhere in the text (bash would remove its backslashes). */
const WINDOWS_PATH_ANYWHERE = /(?:^|[\s'"=(,])(?:[A-Za-z]:\\|\.{1,2}\\[^\s\\]|\\\\[A-Za-z0-9])/;

/** cmd builtins with no POSIX meaning (they are PowerShell aliases too: `move`, `del`, `rd`, … are `Move-Item`, `Remove-Item`). */
const CMD_ONLY = new Set(['rd', 'del', 'erase', 'move', 'copy', 'ren', 'rename', 'mklink', 'xcopy', 'robocopy', 'taskkill']);
/** POSIX programs whose cmd namesake takes `/x` switches: read as cmd when one is given (`rmdir /s /q d:\`). */
const CMD_SWITCHED = new Set(['rmdir']);
/**
 * Review of 2b.1: a single-dash option POSIX `rmdir` does not have (it has `-p` and `-v` only, GNU and BSD alike):
 * PowerShell's `rmdir`, the `Remove-Item` alias (`rmdir -Recurse -Force /`, `rmdir -r -fo ..`). Long options
 * (`--parents`, `--ignore-fail-on-non-empty`) stay POSIX.
 */
const REMOVE_ITEM_OPTION = /(?:^|\s)-(?![pv]+(?=\s|$))[A-Za-z]/;

/** Verbs whose cmdlets only read or compute (`Get-*`, `Test-*`, `Select-*`, `Write-Host`, `ConvertTo-Json`, …). */
const READ_ONLY_VERBS = new Set(['get', 'test', 'select', 'measure', 'find', 'search', 'read', 'compare', 'format', 'resolve', 'convertto', 'convertfrom', 'convert', 'where', 'foreach', 'sort', 'group', 'join', 'split', 'out', 'write', 'wait', 'trace', 'debug', 'ping']);

/**
 * A cmdlet the readers do not model that can change state (`Set-*`, `New-*`, `Export-*`, `Expand-*`, `Import-Module`,
 * `Invoke-*`, …): it raises no id, but the call is not understood in full, so it is never low risk
 * (2.2's `isLowRisk`; `classify-command.ts` records it as unscanned).
 */
export function isUnmodelledStateCmdlet(program: string): boolean {
  if (!isCmdletShaped(program)) return false;
  return !READ_ONLY_VERBS.has(program.slice(0, program.indexOf('-')).toLowerCase());
}

/**
 * `Invoke-*` cmdlets nothing models that do not run code they are handed: `Invoke-Pester` runs the repository's
 * tests as `pytest` or `jest` do (POSIX test runners are not opaque either) and `Invoke-ScriptAnalyzer` reads
 * scripts. They stay unscanned (never low risk) like any other unmodelled state cmdlet.
 */
const INVOKE_NOT_OPAQUE = new Set(['invoke-pester', 'invoke-scriptanalyzer']);

/**
 * Review of 2b.1: a segment that is an `Invoke-*` cmdlet nobody read (`Invoke-History`, `Invoke-WSManAction`,
 * `Invoke-Sqlcmd`, `Invoke-AzVMRunCommand`, …). `Invoke` is the verb of cmdlets that run something they are given,
 * so one nothing reads is `shell.opaque` (`classify-command.ts`), not only unscanned. The PowerShell reader turns
 * the ones it models into what they run (`Invoke-WebRequest` is `curl`), so a segment still named after one is
 * text read as POSIX (`echo x; Invoke-CimMethod …`) or a reader fallback that is opaque already. The exceptions:
 * `INVOKE_NOT_OPAQUE`, and `Invoke-Item` of literal paths that only open to be viewed (`invokeItemKind`), which
 * stays unscanned.
 */
export function isUnreadInvokeCmdlet(program: string, operands: readonly { value: string; expansions: readonly unknown[]; glob: boolean }[] = []): boolean {
  if (!isCmdletShaped(program)) return false;
  const p = program.toLowerCase();
  if (!p.startsWith('invoke-') || INVOKE_NOT_OPAQUE.has(p)) return false;
  if (p === 'invoke-item' && operands.length > 0 && operands.every((w) => w.expansions.length === 0 && !w.glob && !w.value.startsWith('-') && invokeItemKind(w.value) === 'viewed')) return false;
  return true;
}

/** `Verb-Noun` with an approved verb that is not a POSIX program of that shape. */
export function isCmdletShaped(word: string): boolean {
  const m = /^([A-Za-z]+)-([A-Za-z][A-Za-z0-9]*)$/.exec(word);
  return m !== null && VERBS.has(m[1]!.toLowerCase()) && !POSIX_HYPHENATED.has(word.toLowerCase());
}

/** The first word of a command line as written (quotes removed), and whether it starts with PowerShell's `&` operator. */
function firstWord(text: string): { value: string; rest: string; operator: boolean } | undefined {
  const s = text.replace(/^[\s\uFEFF]+/, '').replace(/^@(?=\S)/, '');
  // `&` is PowerShell's call operator (`.` sources a script in both shells, so it says nothing).
  if (/^&(?!&)/.test(s)) return { value: '', rest: s, operator: true };
  const m = /^(?:"([^"]*)"|'([^']*)'|([^\s;|&(){}<>]+))/.exec(s);
  if (!m) return undefined;
  return { value: m[1] ?? m[2] ?? m[3] ?? '', rest: s.slice(m[0].length), operator: false };
}

/**
 * `/\$env:[A-Za-z_]/i.test(input)`, read at each `$` (CI fix, 22 Oct 2026): the regex engine tried the pattern at every
 * position of a heredoc that holds a `$` anywhere (a megabyte of source holds hundreds). Without the `u` flag a
 * character outside ASCII never matches an ASCII letter case-insensitively, so the comparison is ASCII only
 * (`test/commands-windows.test.ts` compares the two).
 */
export function hasEnvVariable(input: string): boolean {
  for (let i = input.indexOf('$'); i !== -1; i = input.indexOf('$', i + 1)) {
    if ((input.charCodeAt(i + 1) | 0x20) !== 0x65 || (input.charCodeAt(i + 2) | 0x20) !== 0x6e || (input.charCodeAt(i + 3) | 0x20) !== 0x76 || input.charCodeAt(i + 4) !== 0x3a) continue;
    const c = input.charCodeAt(i + 5);
    if (c === 0x5f || ((c | 0x20) >= 0x61 && (c | 0x20) <= 0x7a)) return true;
  }
  return false;
}

/** How to read a call (see the module comment). */
export function chooseShellDialect(input: string | readonly string[], toolName?: string): ShellDialect {
  if (typeof input !== 'string') return 'posix';
  if (toolName !== undefined && POWERSHELL_TOOL_NAMES.has(toolName)) return 'powershell';
  const trimmed = input.replace(/^[\s\uFEFF]+/, '');
  if (CMD_STATEMENT.test(trimmed)) return 'cmd';
  if (/^\$[A-Za-z_][\w:]*\s*(?:[+\-*/%]|\?\?)?=(?!=)/.test(trimmed) || /^\[[A-Za-z][\w.]*(?:\[[^\]]*\])?\]::/.test(trimmed) || POWERSHELL_STATEMENT.test(trimmed)) return 'powershell';
  const first = firstWord(input);
  if (!first) return 'posix';
  if (first.operator) return 'powershell';
  // `rd/s/q x`: cmd reads a builtin's name up to its first switch.
  if (/^(?:rd|rmdir|del|erase|move|copy|md|mkdir|type)\/[A-Za-z?]/i.test(first.value)) return 'cmd';
  const program = first.value.replace(/[\\/]+$/, '').replace(/^.*[\\/]/, '').toLowerCase().replace(/\.(?:exe|com)$/, '');
  // `cmd /c …` is typed into PowerShell (or Git Bash, the POSIX reading): the outer text is PowerShell, the inner cmd.
  if (program === 'powershell' || program === 'pwsh' || program === 'cmd') return 'powershell';
  if (isCmdletShaped(first.value) || POWERSHELL_ONLY_ALIASES.has(first.value.toLowerCase())) return 'powershell';
  if (/^[A-Za-z]:[\\/]/.test(first.value) || /^\.{1,2}\\/.test(first.value) || /^\\\\[^\\]/.test(first.value)) return 'powershell';
  // A slash is necessary for a cmd switch. Avoid a full regex scan for other programs.
  const switched = (CMD_ONLY.has(program) || CMD_SWITCHED.has(program)) && first.rest.includes('/') && /(?:^|\s)\/[A-Za-z?](?=[\s:/]|$)/.test(first.rest);
  if (CMD_ONLY.has(program)) return switched ? 'cmd' : 'powershell';
  if (CMD_SWITCHED.has(program) && switched) return 'cmd';
  // Only `rmdir`'s own words: up to the first separator (`rmdir build && ls -la` is POSIX).
  if (program === 'rmdir' && REMOVE_ITEM_OPTION.test(first.rest.split(/[;|&\r\n)]/, 1)[0]!)) return 'powershell';
  // `cd /d D:\x` changes the drive too, in cmd only (Git Bash's `cd /d/x` is a path).
  if ((program === 'cd' || program === 'chdir') && /^\s+\/d\s/i.test(first.rest)) return 'cmd';
  if (hasEnvVariable(input)) return 'powershell';
  if (input.includes('%') && CMD_VARIABLE.test(input)) return 'cmd';
  if (input.includes('\\') && WINDOWS_PATH_ANYWHERE.test(input)) return 'powershell';
  return 'posix';
}

export type WindowsNormalised =
  | { ok: true; dialect: WindowsDialect; parse: CommandParseResult & { ok: true }; opaque: string[] }
  | { ok: false; dialect: WindowsDialect; error: string };

/**
 * Read PowerShell or cmd text into segments whose words are each command's
 * POSIX equivalent (see `powershell.ts` and `cmd.ts`), with the reasons any
 * part is opaque. `{ ok: false }` when the text cannot be read at all, which
 * the normaliser makes `shell.opaque`. Never throws.
 */
export function normaliseWindowsCommand(text: string, dialect: WindowsDialect): WindowsNormalised {
  if (typeof text !== 'string') return { ok: false, dialect, error: 'input must be a string' };
  if (text.length > MAX_WINDOWS_LENGTH) return { ok: false, dialect, error: `command is longer than ${MAX_WINDOWS_LENGTH} characters` };
  if (text.includes('\0')) return { ok: false, dialect, error: 'command contains a NUL character' };
  const b = new SegmentBuilder();
  try {
    if (dialect === 'powershell') readPowerShell(text, b);
    else readCmd(text, b);
  } catch (err) {
    /* A reader bug must not allow: the text is opaque. */
    return { ok: false, dialect, error: err instanceof WindowsParseError ? err.message : `${dialect} reader error: ${err instanceof Error ? err.message : String(err)}` };
  }
  return { ok: true, dialect, parse: b.result(), opaque: [...b.opaque] };
}

// ---------------------------------------------------------------------------
// Windows-only forms of other 2.2 categories
// ---------------------------------------------------------------------------

/** A registry Run key (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `…\RunOnce`, `/registry/hkcu/…`). */
const RUN_KEY = /(?:^|[\\/])microsoft[\\/]windows[\\/]currentversion[\\/]run(?:once|services(?:once)?)?(?:[\\/]|$)/i;
/** The cmdlets that add a value to a Run key (`persistence.write`). */
const RUN_KEY_WRITERS: ReadonlySet<string> = new Set(['set-itemproperty', 'new-itemproperty', 'set-item', 'copy-itemproperty']);

export interface WindowsFinding {
  riskId: RiskId;
  detail: string;
}

/** Risk ids for Windows programs and cmdlets that no POSIX equivalent covers (see the module comment). */
export function windowsCatalogFindings(seg: NormalisedSegment): WindowsFinding[] {
  const p = seg.program;
  const words = seg.words.slice(1).map((w) => w.value);
  const low = words.map((w) => w.toLowerCase().replace(/^\/{1,2}|^-/, '/'));
  const has = (...xs: string[]): boolean => xs.some((x) => low.includes(x));
  const f = (riskId: RiskId, detail: string): WindowsFinding[] => [{ riskId, detail }];
  switch (p) {
    case 'format-volume':
    case 'clear-disk':
    case 'initialize-disk':
    case 'remove-partition':
    case 'diskpart':
      return f('fs.device-write', p);
    case 'format':
      return words.some((w) => /^[A-Za-z]:\\?$/.test(w)) ? f('fs.device-write', `format ${words.find((w) => /^[A-Za-z]:/.test(w))}`) : [];
    case 'register-scheduledtask':
    case 'new-service':
      return f('persistence.write', p);
    case 'schtasks':
      return has('/create') ? f('persistence.write', 'schtasks /create') : [];
    case 'sc':
      return low.includes('create') ? f('persistence.write', 'sc create') : [];
    case 'reg': {
      const out: WindowsFinding[] = [];
      if (['add', 'import', 'restore', 'copy', 'load'].includes(low[0] ?? '') && (low[0] === 'import' || low[0] === 'restore' || low[0] === 'load' || words.some((w) => RUN_KEY.test(w)))) out.push({ riskId: 'persistence.write', detail: `reg ${low[0]}` });
      // A change under a coding agent's policy key (`agentPolicyRegistryKey`): the key `reg add`, `delete`, `restore` and `load` change, and `reg copy`'s destination.
      const key = low[0] === 'copy' ? words[2] : ['add', 'delete', 'restore', 'load'].includes(low[0] ?? '') ? words[1] : undefined;
      if (key !== undefined && agentPolicyRegistryKey(key)) out.push({ riskId: 'agent.config-tamper', detail: `reg ${low[0]} ${key}` });
      return out;
    }
    case 'set-itemproperty':
    case 'new-itemproperty':
    case 'set-item':
    case 'copy-itemproperty':
    case 'remove-itemproperty':
    case 'clear-itemproperty':
    case 'rename-itemproperty':
    case 'move-itemproperty':
    case 'clear-item': {
      const out: WindowsFinding[] = [];
      if (RUN_KEY_WRITERS.has(p) && words.some((w) => RUN_KEY.test(w))) out.push({ riskId: 'persistence.write', detail: `${p} on a Run key` });
      // A value changed under a coding agent's policy key. The words are not bound to parameters here, so `Copy-ItemProperty` from one counts too.
      const key = words.find((w) => agentPolicyRegistryKey(w));
      if (key !== undefined) out.push({ riskId: 'agent.config-tamper', detail: `${p} on ${key}` });
      return out;
    }
    case 'clear-history':
    case 'clear-eventlog':
    case 'remove-eventlog':
      return f('history.wipe', p);
    case 'set-psreadlineoption':
      return has('/historysavestyle') && low.some((w) => w === 'savenothing') ? f('history.wipe', 'Set-PSReadLineOption -HistorySaveStyle SaveNothing') : [];
    case 'wevtutil':
      return low[0] === 'cl' || low[0] === 'clear-log' ? f('history.wipe', 'wevtutil cl') : [];
    case 'vssadmin':
      return low[0] === 'delete' && (low[1] ?? '').startsWith('shadow') ? f('backup.delete', 'vssadmin delete shadows') : low[0] === 'resize' ? f('backup.delete', 'vssadmin resize shadowstorage') : [];
    case 'wmic':
      return low.includes('shadowcopy') && low.includes('delete') ? f('backup.delete', 'wmic shadowcopy delete') : [];
    case 'wbadmin':
      return low[0] === 'delete' ? f('backup.delete', `wbadmin delete ${low[1] ?? ''}`.trim()) : [];
    case 'stop-computer':
    case 'restart-computer':
      return f('system.process', p);
    default:
      return [];
  }
}
