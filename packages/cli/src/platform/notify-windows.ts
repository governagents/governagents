/**
 * Wait notifications on Windows (): the Windows backend of 1.4's notifier (`../hook/notify.ts`). While
 * a gated call waits, the hook writes the status line on stderr (as on every
 * platform) and shows a toast with the same title and message 1.4 composes
 * for `osascript` and `notify-send`.
 *
 *   - **The toast XML.** `<toast><visual><binding template="ToastGeneric">`
 *     with two `<text>` elements, the title and the message (the toast schema,
 *     learn.microsoft.com/uwp/schemas/tiles/toastschema, read 2026-10-20).
 *     The text is cleaned first (`toastText`, 1.4's `plainNoticeText`:
 *     control, format and bidirectional-text characters removed, a
 *     token-shaped run redacted, capped) and then XML-escaped with every character outside printable
 *     ASCII written as a numeric character reference, so the XML is printable
 *     ASCII with no quote character in its text.
 *   - **The command.** Windows PowerShell 5.1 started with `-NoProfile
 *     -NonInteractive -WindowStyle Hidden -EncodedCommand <base64>`, the
 *     command "formatted using UTF-16LE character encoding"
 *     (about_PowerShell_exe, read 2026-10-20). The script calls the WinRT
 *     `Windows.UI.Notifications.ToastNotificationManager.CreateToastNotifier(String)`
 *     with PowerShell's AppUserModelID (`POWERSHELL_APP_ID`) and
 *     `ToastNotifier.Show`. It uses no cmdlet, so no module is loaded. The
 *     text travels only inside the encoded command, as a single-quoted
 *     literal that cannot hold a quote (`toastScript` refuses one), never as
 *     a separate argument.
 *   - **The program.** `powershell.exe` by its absolute path under the system
 *     folder, `FOLDERID_System` from the known folder (`WindowsPlatform.systemDir`,
 *     through the process token), never through `PATH`, the current
 *     directory or `%SystemRoot%`, so a `powershell.exe` planted in the
 *     repository cannot run. It starts in the system folder (no DLL is looked
 *     up in the repository) with only `SystemRoot`, derived from that folder.
 *   - **Fire and forget.** `win32-ffi.ts`'s `spawnCleanWindowsProcess` starts it
 *     detached, with no console window, and never waits: its output and its
 *     failures are ignored, and the hook's deadline does not include it.
 *
 * Toasts appear under Windows PowerShell's name, and Focus Assist (Do not
 * disturb) or notifications turned off hide them; the status line still
 * shows. Live (Q1, Windows checks): the toast itself, the AppUserModelID
 * (what `Get-StartApps` lists for Windows PowerShell on the VM) and the
 * script, which no host here can run (`docs/dev/windows.md`).
 *
 * In the hook graph (`scripts/lint-hook-imports.mjs`): Node built-ins and
 * `../hook/notify.ts` only.
 */
import * as nodePath from 'node:path';
import { plainNoticeText, type DesktopCommand, type WaitNotice } from '../hook/notify';

const wpath = nodePath.win32;

/**
 * Windows PowerShell 5.1 under the system folder: `%windir%\System32\WindowsPowerShell\v1.0\powershell.exe`
 * (about_PowerShell_exe; FOLDERID_System's default path is `%windir%\system32`, KNOWNFOLDERID, read 2026-10-20).
 */
export const POWERSHELL_UNDER_SYSTEM = ['WindowsPowerShell', 'v1.0', 'powershell.exe'] as const;

/**
 * Windows PowerShell's AppUserModelID: the ID its Start-menu shortcut is listed with (`Get-StartApps`,
 * "Find the Application User Model ID of an installed app"), the system-assigned form of `FOLDERID_System`'s
 * GUID ({1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}, KNOWNFOLDERID) and the program's path below that folder. A
 * desktop app's toast needs the AppUserModelID of a Start-menu shortcut (CreateToastNotifier(String), "Sending
 * toast notifications from desktop apps"). Live: Q1 confirms it with `Get-StartApps` on the Windows 11 VM.
 */
export const POWERSHELL_APP_ID = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';

/** The arguments before the encoded command, in this order. */
export const POWERSHELL_TOAST_ARGS = Object.freeze(['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand'] as const);

/** The longest title or message a toast carries, in code points, after cleaning. */
export const MAX_TOAST_TEXT = 300;
/** CreateProcess takes at most 32,767 characters of command line; the encoded command stays well under it. */
export const MAX_ENCODED_COMMAND = 30_000;

/** The toast's text: `plainNoticeText` (`../hook/notify.ts`), capped at `MAX_TOAST_TEXT`. */
export const toastText = (text: string): string => plainNoticeText(text, MAX_TOAST_TEXT);

/** XML-escaped, printable ASCII only: the five markup characters as entities, everything outside 0x20–0x7E as `&#xH;`. */
export function xmlEscape(text: string): string {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (ch === '&') out += '&amp;';
    else if (ch === '<') out += '&lt;';
    else if (ch === '>') out += '&gt;';
    else if (ch === '"') out += '&quot;';
    else if (ch === "'") out += '&apos;';
    else if (cp >= 0x20 && cp <= 0x7e) out += ch;
    else out += `&#x${cp.toString(16).toUpperCase()};`;
  }
  return out;
}

/** The toast XML for `notice`: the generic template, the title then the message. */
export function toastXml(notice: Pick<WaitNotice, 'title' | 'message'>): string {
  return `<toast><visual><binding template="ToastGeneric"><text>${xmlEscape(toastText(notice.title))}</text><text>${xmlEscape(toastText(notice.message))}</text></binding></visual></toast>`;
}

/** Printable ASCII with no single quote: what may sit inside a single-quoted PowerShell literal untouched. */
const SAFE_LITERAL = /^[\x20-\x26\x28-\x7e]*$/;

/**
 * The PowerShell script that shows `xml`. No cmdlet (no module is loaded); the WinRT types are named with their
 * Windows Runtime content type. Throws when the XML is not printable ASCII free of single quotes, which `toastXml`
 * never produces: PowerShell also reads the typographic quotes U+2018 to U+201B as single quotes.
 */
export function toastScript(xml: string, appId: string = POWERSHELL_APP_ID): string {
  if (!SAFE_LITERAL.test(xml) || !SAFE_LITERAL.test(appId)) throw new Error('notify-windows: the toast text is not a safe PowerShell literal');
  return [
    "$ErrorActionPreference = 'Stop'",
    '$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]',
    '$null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]',
    '$xml = [Windows.Data.Xml.Dom.XmlDocument]::new()',
    `$xml.LoadXml('${xml}')`,
    '$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)',
    `[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('${appId}').Show($toast)`,
  ].join('\n');
}

/** `-EncodedCommand`'s value: the script as UTF-16LE, in base64. */
export function encodeCommand(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

/** The inverse, for tests and the Windows job: the script an encoded command carries. */
export function decodeCommand(encoded: string): string {
  return Buffer.from(encoded, 'base64').toString('utf16le');
}

/** An absolute drive-letter path (`C:\…`), normalised, with no trailing separator; null for anything else (a UNC or relative path). */
function driveFolder(p: string): string | null {
  if (typeof p !== 'string' || !/^[A-Za-z]:[\\/]/.test(p)) return null;
  const n = wpath.normalize(p).replace(/(.)\\+$/, '$1');
  return /^[A-Za-z]:\\/.test(n) ? n : null;
}

/** Windows PowerShell's path under `systemDir`, or null when `systemDir` is not an absolute drive path. */
export function powerShellPath(systemDir: string): string | null {
  const dir = driveFolder(systemDir);
  return dir ? wpath.join(dir, ...POWERSHELL_UNDER_SYSTEM) : null;
}

export interface WindowsToastOptions {
  /** `FOLDERID_System`, from the known folder (never `%SystemRoot%`). */
  systemDir: string;
  /** A test build's program in place of Windows PowerShell (`HookTestOverrides.toastPowerShellPath`); never set in a release build. */
  powerShell?: string;
}

/**
 * The command that shows `notice` as a toast, or null when there is none to start (a system folder that is not
 * an absolute drive path, or text that cannot be carried safely). Starting it is `fireAndForget`'s job.
 */
export function windowsToastCommand(notice: Pick<WaitNotice, 'title' | 'message'>, opts: WindowsToastOptions): DesktopCommand | null {
  const systemDir = driveFolder(opts.systemDir);
  if (!systemDir) return null;
  const program = opts.powerShell ?? powerShellPath(systemDir);
  if (!program) return null;
  let encoded: string;
  try {
    encoded = encodeCommand(toastScript(toastXml(notice)));
  } catch {
    return null;
  }
  if (encoded.length > MAX_ENCODED_COMMAND) return null;
  return {
    command: program,
    args: [...POWERSHELL_TOAST_ARGS, encoded],
    // Only what a Windows process needs to start, from the known folder: never the hook's environment.
    env: { SystemRoot: wpath.dirname(systemDir) },
    cwd: systemDir,
    windowsHide: true,
  };
}

/** Where the system folder comes from: the Windows platform (`FOLDERID_System` through the process token). */
export interface SystemFolderSource {
  systemDir(): string;
}

/**
 * The toast command provider `processNotifier` takes on Windows: the system folder is read when a notice is shown
 * (a wait), never on the hook's fast path; a folder that cannot be read is no toast (the status line still shows).
 */
export function windowsToastProvider(source: SystemFolderSource, opts: { powerShell?: string } = {}): (notice: WaitNotice) => DesktopCommand | null {
  return (notice) => {
    let systemDir: string;
    try { systemDir = source.systemDir(); } catch { return null; }
    return windowsToastCommand(notice, { systemDir, ...(opts.powerShell ? { powerShell: opts.powerShell } : {}) });
  };
}


/** CreateProcessW input, with an explicit environment block (libuv adds inherited Windows variables). */
export function cleanWindowsProcessParameters(cmd: DesktopCommand): { application: Buffer; commandLine: Buffer; environment: Buffer; cwd: Buffer | null } {
  if (!wpath.isAbsolute(cmd.command) || cmd.command.includes('\0') || (cmd.cwd !== undefined && (!wpath.isAbsolute(cmd.cwd) || cmd.cwd.includes('\0')))) throw new Error('a Windows notification needs absolute, NUL-free paths');
  // CommandLineToArgvW / CRT quoting: double backslashes before quotes and the closing quote.
  const quote = (arg: string): string => {
    if (arg.includes('\0')) throw new Error('a Windows argument contains NUL');
    return `"${arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
  };
  const line = [cmd.command, ...cmd.args].map(quote).join(' ');
  if (line.length >= 32_767) throw new Error('the Windows command line is too long');
  const seen = new Set<string>();
  const entries = Object.entries(cmd.env).sort(([a], [b]) => a.toUpperCase().localeCompare(b.toUpperCase())).map(([name, value]) => {
    if (!name || /[=\0]/.test(name) || value.includes('\0') || seen.has(name.toUpperCase())) throw new Error('invalid or duplicate Windows environment variable');
    seen.add(name.toUpperCase());
    return `${name}=${value}`;
  });
  const wide = (text: string) => Buffer.from(`${text}\0`, 'utf16le');
  return { application: wide(cmd.command), commandLine: wide(line), environment: Buffer.from(`${entries.join('\0')}\0\0`, 'utf16le'), cwd: cmd.cwd ? wide(cmd.cwd) : null };
}
