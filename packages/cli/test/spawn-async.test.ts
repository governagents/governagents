/**
 * `spawnWithoutBlocking` (test/helpers/spawn-async.ts), on any host. The Windows job's installer suite
 * (install-ps1.test.ts) serves the release with `Bun.serve` in the test process and runs install.ps1 against it; with
 * `spawnSync` the server could not answer until the installer's download timed out, which is how that suite came to
 * take most of the Windows job's 45 minutes. These checks pin the difference with a Bun child instead of PowerShell.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { spawnWithoutBlocking } from './helpers/spawn-async';

const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response('served') });
afterAll(() => { server.stop(true); });
const url = `http://127.0.0.1:${server.port}/`;
/** A child that fetches from this process's server and gives up after `ms`. */
const fetcher = (ms: number) => ['-e', `fetch(${JSON.stringify(url)}, { signal: AbortSignal.timeout(${ms}) }).then(async (r) => { process.stdout.write(await r.text()); }, () => { process.stderr.write('no answer'); process.exit(3); })`];

describe('spawnWithoutBlocking', () => {
  it('lets this process\'s own server answer the child, where spawnSync starves it', async () => {
    const r = await spawnWithoutBlocking(process.execPath, fetcher(10_000), { env: process.env, timeoutMs: 30_000 });
    expect({ status: r.status, stdout: r.stdout, timedOut: r.timedOut }).toEqual({ status: 0, stdout: 'served', timedOut: false });
    const blocked = spawnSync(process.execPath, fetcher(1_000), { encoding: 'utf8', env: process.env, timeout: 30_000 });
    expect({ status: blocked.status, stderr: blocked.stderr }).toEqual({ status: 3, stderr: 'no answer' });
  }, 60_000);

  it('gives the exit code, stdout, stderr and the input, as spawnSync does', async () => {
    const r = await spawnWithoutBlocking(process.execPath, ['-e', 'process.stdin.on("data", (d) => process.stdout.write(String(d).toUpperCase())); process.stdin.on("end", () => { process.stderr.write("err"); process.exit(4); })'], { env: process.env, timeoutMs: 30_000, input: 'abc' });
    expect(r).toEqual({ status: 4, signal: null, stdout: 'ABC', stderr: 'err', timedOut: false });
  }, 60_000);

  it('kills a child still running at the timeout: status null, timedOut', async () => {
    const started = performance.now();
    const r = await spawnWithoutBlocking(process.execPath, ['-e', 'setTimeout(() => {}, 60_000)'], { env: process.env, timeoutMs: 500 });
    expect({ status: r.status, timedOut: r.timedOut }).toEqual({ status: null, timedOut: true });
    expect(performance.now() - started).toBeLessThan(20_000);
  }, 60_000);

  it('a program that does not start is an error with status null, never a hang', async () => {
    const r = await spawnWithoutBlocking('swayantra-no-such-program-for-spawn-async', [], { env: process.env, timeoutMs: 30_000 });
    expect(r.status).toBeNull();
    expect(r.error).toBeInstanceOf(Error);
    expect(r.timedOut).toBe(false);
  }, 60_000);
});
