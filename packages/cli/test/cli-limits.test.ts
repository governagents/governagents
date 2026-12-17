/**
 * The CLI helpers' body and reply sizes are the operator's
 * `operatingLimits.cli*`, sent in `GET /cli/me` (`limits.cli`) and kept in `<state dir>/limits.json`.
 *
 * Per setting: the default is today's value (5 MiB body; 8 MiB http and llm replies; 4 MiB rules sync and copy
 * replies); a value from the control plane overrides it; an unreadable file, an unreadable value or a missing one gives
 * the default, never an error. The http helper refuses a body past its value, naming the setting; the copy client reads
 * a reply as large as its value allows (a real local server). `governagents scan`'s summary send keeps the values from
 * the same `/cli/me` answer. Every file this test writes is under a temporary directory: a state directory that is not
 * an absolute path of this platform (a Windows profile path on macOS) is never written, so nothing lands in the
 * checkout (the first port committed such a file by accident).
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateAgentKeypair, mintSwyToken } from '@governagents/agent-identity';
import { noRefreshLock } from '../src/api/client';
import { parseCliMe } from '../src/api/cli-me';
import { CLI_LIMITS_FILE, CLI_REPLY_LIMIT_DEFAULTS, cliReplyLimitsFrom, cliReplyLimitsFromCliMe, loadCliLimits, privateFilesCliLimitsFs, saveCliLimits, type CliReplyLimits } from '../src/cli-limits';
import { copyClient, CopyApiError } from '../src/copy/client';
import type { CredentialStore, StoredCliLogin } from '../src/credentials/store';
import { httpMain, type HttpMainDeps } from '../src/helpers/http';
import type { HookConfig } from '../src/hook/config';
import { sendScanSummary } from '../src/scan/send';
import type { ScanSummary } from '../src/scan/summary';

const MiB = 1024 * 1024;
const TODAY: CliReplyLimits = { httpRequestMaxBytes: 5 * MiB, httpReplyMaxBytes: 8 * MiB, llmReplyMaxBytes: 8 * MiB, rulesSyncReplyMaxBytes: 4 * MiB, copyReplyMaxBytes: 4 * MiB };
const RAISED: CliReplyLimits = { httpRequestMaxBytes: 16 * MiB, httpReplyMaxBytes: 32 * MiB, llmReplyMaxBytes: 24 * MiB, rulesSyncReplyMaxBytes: 12 * MiB, copyReplyMaxBytes: 10 * MiB };
const dirs: string[] = [];
const tempDir = () => { const d = mkdtempSync(path.join(os.tmpdir(), 'swy-limits-')); dirs.push(d); return d; };
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const me = (limits?: unknown) => ({ user: { id: 'u1', email: 'dev@example.test' }, tenant: { slug: 'acme', name: 'Acme' }, apiBase: 'https://control.example.com/t/acme/api/v1', mfaEnrolled: true, agents: [], ...(limits === undefined ? {} : { limits }) });

describe('CLI body and reply sizes: default, override, unreadable', () => {
  it('default: today\'s values, with no file, no state dir, or a control plane that sends none', () => {
    expect(CLI_REPLY_LIMIT_DEFAULTS).toEqual(TODAY);
    expect(loadCliLimits(undefined)).toEqual(TODAY);
    expect(loadCliLimits(tempDir())).toEqual(TODAY);
    expect(cliReplyLimitsFromCliMe(undefined)).toEqual(TODAY);
    expect(parseCliMe(me())!.cliLimits).toEqual(TODAY);
  });

  it('override: /cli/me\'s limits.cli, kept in limits.json (0600) and read back by the helpers', () => {
    expect(parseCliMe(me({ standingKeys: {}, cli: RAISED }))!.cliLimits).toEqual(RAISED);
    const dir = tempDir();
    expect(saveCliLimits(dir, RAISED)).toBe(true);
    const file = path.join(dir, CLI_LIMITS_FILE);
    expect(JSON.parse(readFileSync(file, 'utf8'))).toMatchObject({ v: 1, cli: RAISED });
    if (process.platform !== 'win32') expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(loadCliLimits(dir)).toEqual(RAISED);
    // One key at a time.
    for (const key of Object.keys(TODAY) as Array<keyof CliReplyLimits>) expect(cliReplyLimitsFrom({ [key]: RAISED[key] })).toEqual({ ...TODAY, [key]: RAISED[key] });
  });

  it('unreadable: a corrupt file, a bad value or a failed write gives today\'s value and never throws', () => {
    const dir = tempDir();
    writeFileSync(path.join(dir, CLI_LIMITS_FILE), '{not json');
    expect(loadCliLimits(dir)).toEqual(TODAY);
    writeFileSync(path.join(dir, CLI_LIMITS_FILE), JSON.stringify({ v: 1, cli: { ...RAISED, copyReplyMaxBytes: 'lots', llmReplyMaxBytes: -1, httpReplyMaxBytes: 1.5 } }));
    expect(loadCliLimits(dir)).toEqual({ ...RAISED, copyReplyMaxBytes: TODAY.copyReplyMaxBytes, llmReplyMaxBytes: TODAY.llmReplyMaxBytes, httpReplyMaxBytes: TODAY.httpReplyMaxBytes });
    expect(parseCliMe(me({ cli: 'nonsense' }))!.cliLimits).toEqual(TODAY);
    expect(saveCliLimits(dir, RAISED, { read: () => null, write: () => { throw new Error('read-only file system'); } })).toBe(false);
    expect(loadCliLimits(dir, { read: () => { throw new Error('EACCES'); }, write: () => {} })).toEqual(TODAY);
  });
});

describe('the helpers follow the sizes', () => {
  const kp = generateAgentKeypair();
  const config: HookConfig = { source: 'user', path: '/fake/config', origin: 'https://control.example.com', tenant: 'acme', agentId: 'agent-http', keyPath: '/fake/key', pinnedHost: 'control.example.com', bundlePublicKeys: [], caFile: null, osUser: 'dev' };
  const httpDeps = (body: Uint8Array, limits?: CliReplyLimits) => {
    const err: string[] = [];
    let asked: number | undefined;
    let sent = 0;
    const deps: HttpMainDeps = {
      nonce: () => mintSwyToken('lease'),
      loadConfig: () => ({ ok: true, config }),
      readKey: () => ({ ok: true, pem: kp.privateKeyPem }),
      readBody: async (_input, max) => { asked = max; return body; },
      stdout: () => {},
      stderr: (m) => { err.push(m); },
      fetch: async () => { sent += 1; return { status: 200, headers: new Headers(), text: async () => JSON.stringify({ response: { status: 200, body: 'ok', bodyEncoding: 'utf8', truncated: false } }) }; },
      ...(limits ? { limits: () => limits } : {}),
    };
    return { deps, err, asked: () => asked, sent: () => sent };
  };

  it('governagents http: the default refuses a body past 5 MiB, naming the setting; a raised value sends it', async () => {
    const body = new Uint8Array(6 * MiB);
    const atDefault = httpDeps(body);
    expect(await httpMain(['POST', 'https://api.example.com/x', '--data', '@body.bin'], atDefault.deps)).toBe(1);
    expect(atDefault.asked()).toBe(5 * MiB);
    expect(atDefault.err.join('\n')).toContain('operatingLimits.cliHttpRequestMaxBytes');
    expect(atDefault.sent()).toBe(0);
    const raised = httpDeps(body, RAISED);
    expect(await httpMain(['POST', 'https://api.example.com/x', '--data', '@body.bin'], raised.deps)).toBe(0);
    expect(raised.asked()).toBe(16 * MiB);
    expect(raised.sent()).toBe(1);
  });

  it('governagents copy: a 5 MiB reply is cut at the 4 MiB default and read whole at a raised value (local server)', async () => {
    const big = JSON.stringify({ ok: true, pad: 'x'.repeat(5 * MiB) });
    const server = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: () => new Response(big, { headers: { 'content-type': 'application/json' } }) });
    try {
      const local: HookConfig = { ...config, origin: `http://127.0.0.1:${server.port}`, proxy: null };
      const deps = { loadConfig: () => ({ ok: true as const, config: local }), readKey: () => ({ ok: true as const, pem: kp.privateKeyPem }) };
      const atDefault = await copyClient(deps, null);
      let error: unknown = null;
      try { await atDefault.request('GET', '', undefined); } catch (e) { error = e; }
      expect(error).toBeInstanceOf(CopyApiError);
      const raised = await copyClient({ ...deps, limits: () => RAISED }, null);
      expect((await raised.request('GET', '', undefined)).body.ok).toBe(true);
    } finally { server.stop(true); }
  });
});

describe('where the file is kept', () => {
  it('a state directory that is not an absolute path here is never written or read (nothing lands in the working directory)', () => {
    const windowsProfile = 'C:\\Users\\Jane Doe\\.governagents';
    if (process.platform !== 'win32') {
      expect(saveCliLimits(windowsProfile, RAISED)).toBe(false);
      expect(saveCliLimits('relative/.governagents', RAISED)).toBe(false);
      expect(existsSync(path.join(process.cwd(), `${windowsProfile}${path.sep}${CLI_LIMITS_FILE}`))).toBe(false);
      expect(existsSync(path.join(process.cwd(), `${windowsProfile}\\${CLI_LIMITS_FILE}`))).toBe(false);
      expect(existsSync(path.join(process.cwd(), 'relative'))).toBe(false);
      expect(loadCliLimits(windowsProfile)).toEqual(TODAY);
    }
  });

  it('on Windows, init writes it through the private files (the profile path joined the Windows way)', () => {
    const files = new Map<string, string>();
    const dirsMade: string[] = [];
    const privateFs = privateFilesCliLimitsFs({
      path: path.win32,
      readText: (file) => files.get(file) ?? null,
      ensureDir: (dir) => { dirsMade.push(dir); return null; },
      atomicReplace: (file, data) => { files.set(file, String(data)); return true; },
    });
    const state = 'C:\\Users\\Jane Doe\\.governagents';
    expect(saveCliLimits(state, RAISED, privateFs)).toBe(true);
    expect([...files.keys()]).toEqual([`${state}\\${CLI_LIMITS_FILE}`]);
    expect(dirsMade).toEqual([state]);
    expect(loadCliLimits(state, privateFs)).toEqual(RAISED);
    // A directory the private files refuse, or a failed replace: false, never a throw.
    expect(saveCliLimits(state, RAISED, privateFilesCliLimitsFs({ path: path.win32, readText: () => null, ensureDir: () => 'not private', atomicReplace: () => true }))).toBe(false);
    expect(saveCliLimits(state, RAISED, privateFilesCliLimitsFs({ path: path.win32, readText: () => null, ensureDir: () => null, atomicReplace: () => false }))).toBe(false);
  });

  it('governagents scan keeps the values from the /cli/me answer its summary send reads', async () => {
    const login: StoredCliLogin = { version: 1, accessToken: 'swyc_test_access_not_real', refreshToken: 'swyc_test_refresh_not_real', accessExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@example.test' }, apiBase: 'https://app.example.test', savedAt: new Date().toISOString() };
    const store: CredentialStore = { backend: 'file', isolation: 'none', read: async () => login, write: async () => {}, delete: async () => true };
    const state = tempDir();
    const config: HookConfig = { source: 'user', path: path.join(state, 'config.json'), origin: 'https://app.example.test', tenant: 'acme', agentId: 'agent-1', keyPath: path.join(state, 'agent.pem'), pinnedHost: 'app.example.test', bundlePublicKeys: [], caFile: null, osUser: 'dev', stateDir: state };
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if ((init?.method ?? 'GET') === 'GET' && url.endsWith('/cli/me')) return json(200, { ...me({ cli: { copyReplyMaxBytes: 10 * MiB } }), apiBase: 'https://app.example.test', agents: [{ id: 'agent-1', slug: 'a', runtime: 'claude-code', status: 'active', machine: { id: 'mch-1', hostname: 'devbox' }, lastHeartbeatAt: null, lastSeenAt: null }] });
      return json(201, { scan: { id: 'scn-1' } });
    }) as typeof fetch;
    const target = { state: 'ready' as const, workspace: 'acme', store, login, config };
    const saved: Array<{ dir: string | undefined; limits: CliReplyLimits }> = [];
    const sent = await sendScanSummary(target, {} as ScanSummary, { fetchImpl, lock: noRefreshLock, saveLimits: (dir, limits) => { saved.push({ dir, limits }); return true; } });
    expect(sent.state).toBe('sent');
    expect(saved).toEqual([{ dir: state, limits: { ...TODAY, copyReplyMaxBytes: 10 * MiB } }]);
    // The default writer keeps them in the state directory, where the helpers read them.
    expect((await sendScanSummary(target, {} as ScanSummary, { fetchImpl, lock: noRefreshLock })).state).toBe('sent');
    expect(loadCliLimits(state)).toEqual({ ...TODAY, copyReplyMaxBytes: 10 * MiB });
  });
});
