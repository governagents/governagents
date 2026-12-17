import { describe, expect, it } from 'bun:test';
import { PassThrough } from 'node:stream';
import { openInBrowser, terminalPrompt } from '../src/init/prompt';

// `governagents init`'s terminal: yes/no questions and "press Enter to skip", on in-memory streams.

function streams() {
  const input = new PassThrough();
  const output = new PassThrough();
  let written = '';
  output.on('data', (c: Buffer) => { written += c.toString(); });
  return { input, output, written: () => written };
}
const tick = () => new Promise((r) => setTimeout(r, 5));

describe('terminalPrompt.confirm', () => {
  it('takes the default on an empty line, yes and no in either form, and asks again on anything else', async () => {
    const s = streams();
    const p = terminalPrompt(s.input, s.output);
    s.input.write('\n\ny\nYES\n n \nNo\nmaybe\ny\n');
    expect(await p.confirm('Install the hook?', true)).toBe(true);
    expect(await p.confirm('Send a scan?', false)).toBe(false);
    expect(await p.confirm('a', false)).toBe(true);
    expect(await p.confirm('b', false)).toBe(true);
    expect(await p.confirm('c', true)).toBe(false);
    expect(await p.confirm('d', true)).toBe(false);
    expect(await p.confirm('e', false)).toBe(true);
    const out = s.written();
    expect(out).toContain('Install the hook? [Y/n] ');
    expect(out).toContain('Send a scan? [y/N] ');
    expect(out).toContain('Please answer y or n: ');
    p.close();
  });

  it('answers no at the end of input, and waits for a line not yet typed', async () => {
    const s = streams();
    const p = terminalPrompt(s.input, s.output);
    const pending = p.confirm('Continue?', true);
    await tick();
    s.input.write('y\n');
    expect(await pending).toBe(true);
    const last = p.confirm('Again?', true);
    await tick();
    s.input.end();
    expect(await last).toBe(false);
    expect(s.written().endsWith('\n')).toBe(true);
    // once closed, every later question is no without waiting
    expect(await p.confirm('After?', true)).toBe(false);
  });
});

describe('terminalPrompt.enter', () => {
  it('resolves enter on a line, closed at end of input, and aborted when the wait ends first', async () => {
    const s = streams();
    const p = terminalPrompt(s.input, s.output);
    const waiting = p.enter(new AbortController().signal);
    await tick();
    s.input.write('\n');
    expect(await waiting).toBe('enter');
    // a line typed before the wait counts
    s.input.write('\n');
    await tick();
    expect(await p.enter(new AbortController().signal)).toBe('enter');
    // an already-aborted wait, and one aborted while waiting, leave no waiter to swallow the next answer
    const gone = new AbortController(); gone.abort();
    expect(await p.enter(gone.signal)).toBe('aborted');
    const ac = new AbortController();
    const aborting = p.enter(ac.signal);
    await tick();
    ac.abort();
    expect(await aborting).toBe('aborted');
    s.input.write('n\n');
    expect(await p.confirm('Next?', true)).toBe(false);
    const closing = p.enter(new AbortController().signal);
    await tick();
    s.input.end();
    expect(await closing).toBe('closed');
    expect(await p.enter(new AbortController().signal)).toBe('closed');
  });
});

describe('openInBrowser', () => {
  it('opens nothing for a plain-http non-loopback URL, or where the platform has no opener', () => {
    expect(openInBrowser('http://example.com/device', 'linux')).toBe(false);
    expect(openInBrowser('not a url', 'darwin')).toBe(false);
    expect(openInBrowser('https://app.example.test/device', 'plan9')).toBe(false);
  });
});
