/** The proxy's earlier names keep working: the configuration file and the environment variables. */
import { afterAll, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { loadProxyConfig, proxyConfigFile } from '../src/config';

const dirs: string[] = [];
const dir = () => { const d = mkdtempSync(path.join(tmpdir(), 'proxy-names-')); dirs.push(d); return d; };
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

describe('names', () => {
  it('reads governagents-proxy.json, and swayantra-proxy.json beside it only when that is the one there', () => {
    const d = dir(); const now = path.join(d, 'governagents-proxy.json'); const earlier = path.join(d, 'swayantra-proxy.json');
    expect(proxyConfigFile(now)).toBe(now);
    writeFileSync(earlier, '{}');
    expect(proxyConfigFile(now)).toBe(earlier);
    writeFileSync(now, '{}');
    expect(proxyConfigFile(now)).toBe(now);
    expect(proxyConfigFile(path.join(d, 'mine.json'))).toBe(path.join(d, 'mine.json'));
  });

  it('reads both variable prefixes, and the new one wins', () => {
    const file = path.join(dir(), 'governagents-proxy.json'); writeFileSync(file, '{"token":"from-file"}');
    expect(loadProxyConfig(file, {}).token).toBe('from-file');
    expect(loadProxyConfig(file, { SWAYANTRA_PROXY_TOKEN: 'earlier' }).token).toBe('earlier');
    expect(loadProxyConfig(file, { SWAYANTRA_PROXY_TOKEN: 'earlier', GOVERNAGENTS_PROXY_TOKEN: 'now' }).token).toBe('now');
    expect(loadProxyConfig(file, { SWAYANTRA_PROXY_RELOAD_TOKEN: 'earlier' }).reloadToken).toBe('earlier');
  });
});
