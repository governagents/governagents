/**
 * The terminal side of `governagents init`: yes/no questions, "press Enter
 * to skip" while a wait polls, and opening a page in the browser.
 *
 *   - Questions go to stderr (stdout carries the code and the summary); an answer is one line on stdin.
 *     An empty line takes the default. End of input answers "no" and skips every wait, so an install
 *     that loses its terminal writes nothing it did not already confirm.
 *   - The browser is opened with the system's opener (`/usr/bin/open` on macOS, `xdg-open` from the
 *     system directories on Linux), never through a shell or `$PATH`, and only for an https URL (or
 *     plain http to a loopback host). Without an opener the URL is only printed.
 *
 * `--non-interactive` never asks: `init` takes the documented non-interactive answer for each step
 * instead (`../commands/init.ts`). Open source (`packages/cli`).
 */
import { spawn } from 'node:child_process';
import { statSync } from 'node:fs';
import * as readline from 'node:readline';
import { deviceBaseUrl } from '../login/device';

export interface InitPrompt {
  /** A yes/no question; the default on an empty line; false at end of input. */
  confirm(question: string, defaultYes: boolean): Promise<boolean>;
  /** Resolves when the user presses Enter (`enter`) or input ends (`closed`); never after `signal` aborts. */
  enter(signal: AbortSignal): Promise<'enter' | 'closed' | 'aborted'>;
  close(): void;
}

/** The prompt on this process's terminal: stdin for answers, stderr for questions. */
export function terminalPrompt(input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stderr): InitPrompt {
  let rl: readline.Interface | null = null;
  let closed = false;
  const lines: string[] = [];
  const waiters: Array<(line: string | null) => void> = [];
  const open = (): readline.Interface => {
    if (rl) return rl;
    rl = readline.createInterface({ input, terminal: false });
    rl.on('line', (line) => { const w = waiters.shift(); if (w) w(line); else lines.push(line); });
    rl.on('close', () => { closed = true; for (const w of waiters.splice(0)) w(null); });
    return rl;
  };
  const nextLine = (): Promise<string | null> => {
    open();
    if (lines.length) return Promise.resolve(lines.shift()!);
    if (closed) return Promise.resolve(null);
    return new Promise((resolve) => waiters.push(resolve));
  };
  return {
    async confirm(question, defaultYes) {
      output.write(`${question} ${defaultYes ? '[Y/n]' : '[y/N]'} `);
      for (;;) {
        const line = await nextLine();
        if (line === null) { output.write('\n'); return false; }
        const a = line.trim().toLowerCase();
        if (a === '') return defaultYes;
        if (a === 'y' || a === 'yes') return true;
        if (a === 'n' || a === 'no') return false;
        output.write('Please answer y or n: ');
      }
    },
    enter(signal) {
      if (signal.aborted) return Promise.resolve('aborted');
      return new Promise((resolve) => {
        let done = false;
        const finish = (v: 'enter' | 'closed' | 'aborted') => { if (!done) { done = true; resolve(v); } };
        signal.addEventListener('abort', () => {
          // Leave no waiter behind that would swallow the next answer.
          const i = waiters.indexOf(onLine);
          if (i >= 0) waiters.splice(i, 1);
          finish('aborted');
        }, { once: true });
        const onLine = (line: string | null) => finish(line === null ? 'closed' : 'enter');
        open();
        if (lines.length) { lines.shift(); finish('enter'); return; }
        if (closed) { finish('closed'); return; }
        waiters.push(onLine);
      });
    },
    close() {
      rl?.close();
    },
  };
}

/** The opener programs, by absolute path (never `$PATH`). */
export const BROWSER_OPENERS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  darwin: ['/usr/bin/open'],
  linux: ['/usr/bin/xdg-open', '/usr/local/bin/xdg-open', '/bin/xdg-open'],
});

/** Open `url` in the browser; false when the URL is not https (or loopback http) or there is no opener. Never waits for the browser. */
export function openInBrowser(url: string, platform: string = process.platform): boolean {
  if (deviceBaseUrl(url) === null) return false;
  const opener = (BROWSER_OPENERS[platform] ?? []).find((p) => { try { return statSync(p).isFile(); } catch { return false; } });
  if (!opener) return false;
  try {
    const child = spawn(opener, [url], { stdio: 'ignore', detached: true });
    child.on('error', () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}
