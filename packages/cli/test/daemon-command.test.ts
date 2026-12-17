import { describe, expect, it } from 'bun:test';
import { existsSync } from 'node:fs';
import { daemonMain } from '../src/commands/daemon';

// `governagents daemon` on macOS and Linux (7.2.2, 7.5.1): the arguments it refuses, and the managed (`--system`) daemon
// refusing to start without /etc/governagents/daemon.json. Starts no daemon and opens no socket.

async function run(args: string[]) {
  const write = process.stderr.write.bind(process.stderr);
  const lines: string[] = [];
  process.stderr.write = ((chunk: string | Uint8Array) => { lines.push(String(chunk)); return true; }) as typeof process.stderr.write;
  try { return { code: await daemonMain(args), err: lines.join('') }; } finally { process.stderr.write = write; }
}

describe.skipIf(process.platform === 'win32')('governagents daemon (macOS and Linux)', () => {
  it('answers usage for unknown words, repeated flags and flags that do not go together', async () => {
    for (const args of [['--now'], ['--check', '--check'], ['--system', '--system'], ['--service', '--service'], ['--system', '--service'], ['--service', '--check']]) {
      expect({ args, code: (await run(args)).code }).toEqual({ args, code: 'usage' });
    }
  });

  it('refuses --service, the Windows per-user service, outside Windows', async () => {
    const r = await run(['--service']);
    expect(r.code).toBe(1);
    expect(r.err).toContain('--service is the Windows per-user service');
  });

  it.skipIf(existsSync('/etc/governagents/daemon.json'))('refuses --system without the managed daemon config, before opening any socket', async () => {
    for (const args of [['--system'], ['--system', '--check']]) {
      const r = await run(args);
      expect(r.code).toBe(1);
      expect(r.err).toContain('--system needs /etc/governagents/daemon.json');
    }
  });
});
