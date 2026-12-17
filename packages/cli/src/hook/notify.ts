/**
 * The developer sees the wait ("The developer
 * sees the wait"): while the hook holds a gated call it writes one status
 * line on stderr and sends a desktop notification, fire-and-forget:
 *
 *   - macOS: `/usr/bin/osascript`, with the text passed as arguments to the
 *     script's `run` handler, never spliced into the AppleScript source;
 *   - Linux: `notify-send`, from a fixed absolute path only (a `PATH` from the
 *     environment could name any program), with the display and session-bus
 *     variables it needs and nothing else;
 *   - Windows: a toast through Windows PowerShell, started by
 *     its absolute path under the system folder with the text inside an
 *     encoded command (`../platform/notify-windows.ts`); the hook passes it
 *     as `processNotifier`'s `command`, because the system folder comes from
 *     the Windows platform layer.
 *
 * The text is composed here from structured fields only: the runtime, the
 * tool name, the approval id, the number of approvals needed and the channel
 * names from a fixed list. No server free text, and so never a link or a
 * `syal_` link token (the status route never returns one either); a
 * token-shaped run in the tool name is redacted too. The status line
 * is plain text on every platform (`plainNoticeText`: no terminal control
 * sequence, no control or bidirectional-text character).
 * A notifier never throws and never delays the hook.
 */
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import type { HookAdapterRuntime } from '@governagents/connectors/hooks';

export interface WaitNotice {
  /** The one status line written to stderr. */
  statusLine: string;
  title: string;
  message: string;
}

export interface Notifier {
  /** Show the notice; returns at once. */
  notify(notice: WaitNotice): void;
}

/** Channel names as people read them, in the status route's order. */
const CHANNEL_NAMES: Readonly<Record<string, string>> = Object.freeze({ slack: 'Slack', teams: 'Microsoft Teams', telegram: 'Telegram', email: 'email' });

/** The channels a request reached, as words: only the known names, in a fixed order. */
export function channelWords(channels: readonly string[]): string {
  const names = Object.keys(CHANNEL_NAMES).filter((c) => channels.includes(c)).map((c) => CHANNEL_NAMES[c]!);
  if (names.length === 0) return '';
  if (names.length === 1) return names[0]!;
  return `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/**
 * Who has been asked, for the reason and the notice: "2 approvals needed,
 * asked on Slack and email", or, before the request reaches a channel, "1
 * approval needed; not delivered to a channel yet". `votesRequired` is null
 * when no status has been read.
 */
export function whoWasAsked(channels: readonly string[], votesRequired: number | null): string {
  const words = channelWords(channels);
  const needed = votesRequired !== null && votesRequired > 0 ? plural(votesRequired, 'approval', 'approvals') + ' needed' : '';
  if (words) return needed ? `${needed}, asked on ${words}` : `asked on ${words}`;
  return needed ? `${needed}; not delivered to a channel yet` : 'not delivered to a channel yet';
}

/** Terminal escape sequences, removed whole: CSI (`ESC [` … final byte), OSC (`ESC ]` … BEL or ST), C1 CSI, and a lone ESC with its next byte. */
const ESCAPE_SEQUENCES = /\u001b\[[0-?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|\u009b[0-?]*[ -/]*[@-~]|\u001b[@-_]?/g;
/** Govern Agents' approval-link prefix (`syal_`) and its token family (`swy<kind>_`), with what follows. */
const TOKEN_SHAPED = /(?:syal|swy[a-z]?)_[0-9A-Za-z._~-]*/g;
/** The longest status line, in code points. */
export const MAX_STATUS_LINE = 500;

/**
 * Text fit for a status line or a notification: terminal escape sequences removed; control characters (C0,
 * DEL, C1) and the line and paragraph separators as spaces; format characters (the bidirectional-text marks,
 * embeddings, overrides and isolates, zero-width characters, the byte-order mark), lone surrogates and the two XML
 * non-characters removed; a link-token-shaped run as `[redacted]`; spaces collapsed; at most `max` code points.
 * Ordinary text comes back unchanged.
 */
export function plainNoticeText(text: string, max: number = MAX_STATUS_LINE): string {
  const flat = text
    .replace(ESCAPE_SEQUENCES, '')
    .replace(/[\p{Cc}\u2028\u2029]/gu, ' ')
    .replace(/[\p{Cf}\p{Cs}\uFFFE\uFFFF]/gu, '')
    .replace(TOKEN_SHAPED, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim();
  const points = Array.from(flat);
  return points.length > max ? `${points.slice(0, Math.max(0, max - 1)).join('')}…` : flat;
}

/** A tool name fit for one line of a notification: printable, short, and never a token-shaped run. */
function toolLabel(toolName: string): string {
  const flat = toolName.replace(/[^\x20-\x7e]+/g, ' ').replace(TOKEN_SHAPED, '[redacted]').trim();
  return flat.length > 60 ? `${flat.slice(0, 60)}…` : flat || 'a tool call';
}

/** The name each tool the hook and the bridge serve goes by in the notice; a tool missing here is a type error. */
export const RUNTIME_NAMES: Readonly<Record<HookAdapterRuntime, string>> = Object.freeze({ 'claude-code': 'Claude Code', cursor: 'Grok Build (Cursor)', codex: 'ChatGPT (Codex)', 'copilot-cli': 'Copilot CLI', 'copilot-vscode': 'VS Code agent mode', 'copilot-cloud-agent': 'The Copilot cloud agent' });

export function composeWaitNotice(input: { runtime: string; toolName: string; approvalId: string; channels: readonly string[]; votesRequired: number | null; waitSeconds: number }): WaitNotice {
  const runtime = (RUNTIME_NAMES as Readonly<Record<string, string>>)[input.runtime] ?? 'The agent';
  const who = whoWasAsked(input.channels, input.votesRequired);
  const secs = Math.max(0, Math.round(input.waitSeconds));
  return {
    statusLine: `governagents: waiting up to ${secs}s for approval ${input.approvalId} (${who})`,
    title: 'Govern Agents: approval needed',
    message: `${runtime} is waiting for approval of ${toolLabel(input.toolName)} (${who}). It continues on its own once approved.`,
  };
}

/** No desktop notification (tests, and platforms without one). */
export const silentNotifier: Notifier = { notify: () => {} };

/** Where Linux distributions install `notify-send`; nothing from `PATH`. */
export const NOTIFY_SEND_PATHS = ['/usr/bin/notify-send', '/bin/notify-send', '/usr/local/bin/notify-send'];
/** The variables `notify-send` needs to reach the desktop session. */
const NOTIFY_SEND_ENV = ['DISPLAY', 'WAYLAND_DISPLAY', 'DBUS_SESSION_BUS_ADDRESS', 'XDG_RUNTIME_DIR'];

export interface DesktopCommand {
  command: string;
  args: string[];
  env: Record<string, string>;
  /** Where it starts (the Windows toast starts in the system folder); the hook's directory when unset. */
  cwd?: string;
  /** Windows: no console window for it. */
  windowsHide?: boolean;
}

/** The command that shows `notice` on this platform, or null where there is none. */
export function desktopCommand(notice: Pick<WaitNotice, 'title' | 'message'>, platform: string = process.platform, exists: (p: string) => boolean = existsSync, env: Record<string, string | undefined> = process.env): DesktopCommand | null {
  // Text that starts with "-" could be read as an option.
  const safe = (s: string) => s.replace(/^-+/, '').trim();
  if (platform === 'darwin') {
    return { command: '/usr/bin/osascript', args: ['-e', 'on run argv', '-e', 'display notification (item 1 of argv) with title (item 2 of argv)', '-e', 'end run', safe(notice.message), safe(notice.title)], env: {} };
  }
  if (platform === 'linux') {
    const bin = NOTIFY_SEND_PATHS.find((p) => exists(p));
    if (!bin) return null;
    const pass: Record<string, string> = {};
    for (const k of NOTIFY_SEND_ENV) if (typeof env[k] === 'string') pass[k] = env[k]!;
    return { command: bin, args: [safe(notice.title), safe(notice.message)], env: pass };
  }
  return null;
}

/** Runs `command` detached and forgets it: no wait, no output, errors ignored. */
export function fireAndForget(cmd: DesktopCommand): void {
  try {
    const child = spawn(cmd.command, cmd.args, { stdio: 'ignore', detached: true, env: cmd.env, ...(cmd.cwd ? { cwd: cmd.cwd } : {}), ...(cmd.windowsHide ? { windowsHide: true } : {}) });
    child.on('error', () => {});
    child.unref();
  } catch {
    // A notification is a convenience; its failure never touches the hook's answer.
  }
}

/**
 * The status line on stderr (plain text, `plainNoticeText`) plus the desktop notification. `command` is the
 * platform's notification command when `desktopCommand` cannot build it alone: on Windows the toast
 * (`../platform/notify-windows.ts`, `windowsToastProvider`), which needs the system folder from the platform layer.
 */
export function processNotifier(opts: { status: (line: string) => void; desktop: boolean; run?: (cmd: DesktopCommand) => void; command?: (notice: WaitNotice) => DesktopCommand | null }): Notifier {
  const run = opts.run ?? fireAndForget;
  const command = opts.command ?? ((notice: WaitNotice) => desktopCommand(notice));
  return {
    notify(notice) {
      try { opts.status(plainNoticeText(notice.statusLine)); } catch { /* stderr closed: nothing to do */ }
      if (!opts.desktop) return;
      try {
        const cmd = command(notice);
        if (cmd) run(cmd);
      } catch { /* never let a notification fail the hook */ }
    },
  };
}
