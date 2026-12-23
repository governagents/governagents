/**
 * The claims check's own hook entry: which coding tools show their agent's last message to a hook, on which event, and
 * the command that reads it. It is a separate command from `governagents hook`, which refuses a call when it cannot
 * answer: `governagents claims` decides nothing, so nothing it does can hold a call or a turn.
 *
 * Copilot (CLI, VS Code and the cloud agent) documents no event with the agent's last message, so it is not here.
 */
import { hookBinaryWord, equivalentInstallBinaries, shellWord } from './hook-install';
import type { HookInstallModeSpec } from './types';

export interface ClaimsHook {
  event: string;
  /** The payload field with the message. */
  textField: string;
  /** What the command prints: Codex expects JSON on stdout when a Stop hook exits 0. */
  answer: '' | '{}';
}

export const CLAIMS_HOOKS: Readonly<Record<string, ClaimsHook>> = Object.freeze({
  'claude-code': { event: 'Stop', textField: 'last_assistant_message', answer: '' },
  codex: { event: 'Stop', textField: 'last_assistant_message', answer: '{}' },
  cursor: { event: 'afterAgentResponse', textField: 'text', answer: '' },
});

/** Seconds the coding tool gives the command; it stops by itself well before. */
export const CLAIMS_TIMEOUT_SECONDS = 10;

/** The command for a user install on macOS or Linux; null for a tool or an install that has none. */
export function claimsCommand(spec: Pick<HookInstallModeSpec, 'command'>, binary: string | undefined): string | null {
  if (spec.command.binary.kind !== 'absolute' || !binary || !CLAIMS_HOOKS[spec.command.runtime]) return null;
  return [...spec.command.prefix.map(shellWord), hookBinaryWord(spec.command, binary), 'claims', shellWord(spec.command.runtime)].join(' ');
}

/** The starts of a claims command of ours, under every name the installed binary has had. */
export function claimsCommandPrefixes(spec: Pick<HookInstallModeSpec, 'command'>, binary: string | undefined): string[] {
  if (spec.command.binary.kind !== 'absolute' || !binary?.startsWith('/')) return [];
  const prefix = spec.command.prefix.map(shellWord).join(' ');
  return equivalentInstallBinaries(binary).map((b) => `${prefix ? `${prefix} ` : ''}${shellWord(b)} claims `);
}

/** Whether a command is a claims command of ours, whatever binary it names. */
export function looksLikeClaimsCommand(command: unknown): command is string {
  return typeof command === 'string' && /(^|[\s/'"])governagents['"]? claims [a-z]/.test(command);
}
