/**
 * The words a shell command hands its programs after quote removal, for the
 * secret scan (guardrails fix).
 *
 * The shell joins adjacent quoted pieces into one word and drops escaping
 * backslashes, so `curl -u "sk_live_""4eC3…"` sends the key `sk_live_4eC3…`,
 * but a scan of the command text sees two harmless pieces. The DLP request
 * step (`packages/mcp-gateway/src/steps/dlp-request.ts`) scans these words
 * beside the command, and the hook's local scan (`packages/cli/src/hook/local-scan.ts`)
 * refuses to send a command whose words hold a secret its text does not.
 *
 * What is returned: every word of every segment (nested `bash -c` strings
 * and wrappers included, after unwrapping), every assignment's value and
 * every redirect target, as the parser spells them without quotes, keeping
 * only those that do not occur verbatim in the command (those are scanned
 * already). Nothing when the command has no quote or backslash: then every
 * word occurs verbatim. Never throws (an unreadable command gives nothing:
 * the classifier's opaque rules judge it).
 *
 * Pure: imports only this directory.
 */
import { normalise } from './normalise';
import { parseCommand, type CommandSegment } from './parse';

/** At most this many words are returned: the scan is bounded by the engine's budget as well. */
export const SHELL_SCAN_WORDS_MAX = 2_000;

const QUOTING = /['"\\]/;

function segmentWords(seg: Pick<CommandSegment, 'words' | 'assignments' | 'redirects'>, add: (w: string) => void): void {
  for (const w of seg.words) add(w.value);
  for (const a of seg.assignments) add(a.value);
  for (const r of seg.redirects) if (r.target) add(r.target.value);
}

/** The words the shell joins from quoted pieces that the command text does not hold verbatim (see the module comment). */
export function shellWordsForScan(command: string | readonly string[] | null | undefined): string[] {
  try {
    if (command === null || command === undefined) return [];
    const text = typeof command === 'string' ? command : Array.isArray(command) && command.every((s) => typeof s === 'string') ? command.join('\n') : '';
    if (!text || !QUOTING.test(text)) return [];
    const parsed = parseCommand(command);
    if (!parsed.ok) return [];
    const out = new Set<string>();
    const add = (w: string): void => {
      if (out.size < SHELL_SCAN_WORDS_MAX && w.length > 0 && !text.includes(w)) out.add(w);
    };
    // The parsed segments carry assignment-only commands (`KEY="a""b"`); the normalised ones the commands nested strings run.
    for (const seg of parsed.segments) segmentWords(seg, add);
    for (const seg of normalise(parsed).segments) {
      for (const w of seg.words) add(w.value);
      segmentWords(seg.origin, add);
    }
    return [...out];
  } catch {
    return [];
  }
}
