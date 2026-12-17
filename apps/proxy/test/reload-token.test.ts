/**
 * `POST /policies/reload` takes an optional `reloadToken` from the config file
 * (or `GOVERNAGENTS_PROXY_RELOAD_TOKEN`). When set, the reload needs it as a bearer token and answers 401 without it; when
 * not set, the reload works as before and logs a warning. No network, no database.
 */
import { afterEach, describe, expect, it, spyOn } from 'bun:test';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { loadProxyConfig } from '../src/config';
import { createProxy } from '../src/server';

function configWith(extra: Record<string, unknown>, env: NodeJS.ProcessEnv = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'sy-proxy-reload-'));
  writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify({ token: 'calls-token', policies: [{ slug: 'baseline', pack: 'allow-all-baseline', mode: 'enforce' }], evidence: { file: './evidence.jsonl', keyId: 'test' }, ...extra }));
  return loadProxyConfig(path.join(dir, 'proxy.json'), env);
}
const reload = (proxy: ReturnType<typeof createProxy>, authorization?: string) =>
  proxy.app.request('/policies/reload', { method: 'POST', headers: authorization ? { authorization } : {} });

describe('the optional reload token on /policies/reload', () => {
  let warn: ReturnType<typeof spyOn> | null = null;
  afterEach(() => { warn?.mockRestore(); warn = null; });

  it('without a token the reload works as before and logs a warning', async () => {
    warn = spyOn(console, 'warn').mockImplementation(() => {});
    const config = configWith({});
    expect(config.reloadToken).toBeNull();
    const res = await reload(createProxy(config));
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ok: true });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toContain('reloadToken');
  });

  it('an empty token counts as not set', () => {
    expect(configWith({ reloadToken: '' }).reloadToken).toBeNull();
    expect(configWith({}, { GOVERNAGENTS_PROXY_RELOAD_TOKEN: '' }).reloadToken).toBeNull();
  });

  it('with a token the reload needs it: none or a wrong one answers 401, the right one 200, and nothing is logged', async () => {
    warn = spyOn(console, 'warn').mockImplementation(() => {});
    const proxy = createProxy(configWith({ reloadToken: 'reload-secret' }));
    const none = await reload(proxy);
    expect(none.status).toBe(401);
    expect(await none.json()).toMatchObject({ ok: false, error: 'reload-token-required' });
    expect((await reload(proxy, 'Bearer wrong')).status).toBe(401);
    expect((await reload(proxy, 'Bearer calls-token')).status).toBe(401);
    expect((await reload(proxy, 'Bearer reload-secret-and-more')).status).toBe(401);
    const ok = await reload(proxy, 'Bearer reload-secret');
    expect(ok.status).toBe(200);
    expect(await ok.json()).toMatchObject({ ok: true });
    expect(warn).not.toHaveBeenCalled();
  });

  it('GOVERNAGENTS_PROXY_RELOAD_TOKEN overrides the file', async () => {
    const config = configWith({ reloadToken: 'from-file' }, { GOVERNAGENTS_PROXY_RELOAD_TOKEN: 'from-env' });
    expect(config.reloadToken).toBe('from-env');
    const proxy = createProxy(config);
    expect((await reload(proxy, 'Bearer from-file')).status).toBe(401);
    expect((await reload(proxy, 'Bearer from-env')).status).toBe(200);
  });

  it('the other routes are unchanged by the reload token', async () => {
    const proxy = createProxy(configWith({ reloadToken: 'reload-secret' }));
    expect((await proxy.app.request('/healthz')).status).toBe(200);
    expect((await proxy.app.request('/policies')).status).toBe(200);
  });
});
