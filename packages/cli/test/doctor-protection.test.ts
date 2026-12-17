import { afterEach, describe, expect, it } from 'bun:test';
import { writeFileSync, mkdirSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import * as path from 'node:path';
import { verifySignedRequest } from '@governagents/agent-identity';
import { collectProtectionReports, protectionText, uploadProtectionSnapshot } from '../src/doctor/protection';
import { createDoctorContext, type DoctorOptions } from '../src/doctor/context';
import { doctorMain, parseDoctorArgs } from '../src/commands/doctor';
import { testMachine, noRuntime, type TestMachine } from './writers/helpers';
import type { DoctorCheck } from '../src/doctor/types';
import type { HookRequestInit } from '../src/hook/http-client';

let m: TestMachine | undefined;
afterEach(() => { m?.cleanup(); m = undefined; });
function fixture() {
  m = testMachine();
  const options: DoctorOptions = {
    home: m.home, cwd: m.project, projectDir: m.project, env: { PATH: '/usr/bin:/bin' },
    account: { name: 'dev', uid: process.getuid!(), home: m.home },
    systemRoot: path.join(m.root, 'system'),
    systemPath: (p) => path.join(m!.root, 'system', p), exec: noRuntime,
    now: () => Date.parse('2026-11-01T12:00:00.000Z'),
    lastHookEvent: async () => ({ state: 'never' }),
  };
  return { m, options };
}
const checks: DoctorCheck[] = [{ id: 'hook-config', title: 'fixture', network: 'none', step: 'M1', run: async () => [{ runtime: 'copilot-vscode', status: 'ok', message: '/private/secret-name API_KEY=never-upload' }] }];

describe('doctor protection reporting', () => {
  it('preserves old args and accepts only explicit new flags', () => {
    expect(parseDoctorArgs([])).toEqual({ json: false, dir: null, url: null });
    expect(parseDoctorArgs(['--protection', '--upload-protection'])).toMatchObject({ protection: true, upload: true });
    expect(parseDoctorArgs(['--upload-protection', '--upload-protection'])).toBeNull();
  });
  it('does not upload by default and excludes messages and paths from the snapshot', async () => {
    const { options } = fixture();
    const out: string[] = [];
    let uploads = 0;
    expect(await doctorMain(['--json'], { options, checks, out: (s) => out.push(s), upload: async () => { uploads++; } })).toBe(0);
    const result = JSON.parse(out[0]!);
    expect(result.doctor).toBe(1);
    expect(result.protectionReports).toHaveLength(1);
    expect(JSON.stringify(result.protectionReports)).not.toContain('never-upload');
    expect(JSON.stringify(result.protectionReports)).not.toContain('/private/');
    expect(uploads).toBe(0);
    expect(result.protectionReports[0]).toMatchObject({ verification: 'untested', snapshot: { runtimeVersion: null, surface: 'unknown', installMode: 'unknown' } });
  });
  it('requires explicit upload and reports failure with nonzero exit', async () => {
    const { options } = fixture();
    const errors: string[] = [];
    let uploads = 0;
    let output = '';
    expect(await doctorMain(['--json', '--upload-protection'], { options, checks, out: (s) => { output = s; }, err: (s) => errors.push(s), upload: async () => { uploads++; throw new Error('test refusal'); } })).toBe(1);
    expect(uploads).toBe(1);
    expect(errors.join(' ')).toContain('test refusal');
    expect(errors.join(' ')).not.toContain('snapshot uploaded');
    expect(JSON.parse(output)).toMatchObject({ ok: false, counts: { fail: 1 } });
  });
  it('treats ambiguous or absent coverage as unknown, never enforced', async () => {
    const { options } = fixture();
    const reports = await collectProtectionReports(createDoctorContext(options), [{ check: 'broker-side-doors', runtime: 'copilot-vscode', status: 'ok', message: 'not checked' }]);
    expect(reports[0]?.snapshot?.checks['credential-restrictions']).toBe('unknown');
    expect(reports[0]?.snapshot?.checks['managed-config']).toBe('unknown');
    expect(protectionText([])).toContain('coverage is unknown');
  });
  it('signs the minimized snapshot only to configured origin, with no redirects or environment proxy', async () => {
    const { m: machine, options } = fixture();
    const key = generateKeyPairSync('ed25519');
    const state = path.join(machine.home, '.governagents');
    mkdirSync(path.join(state, 'keys'), { recursive: true, mode: 0o700 });
    const keyPath = path.join(state, 'keys', 'agent.pem');
    writeFileSync(keyPath, key.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    writeFileSync(path.join(state, 'config.json'), JSON.stringify({ version: 1, url: 'https://control.example.test', tenant: 'acme', agentId: 'agt-protection-test', keyPath, pinnedHost: 'control.example.test' }), { mode: 0o600 });
    const ctx = createDoctorContext({ ...options, url: 'https://unrelated.example.test' });
    const snapshot = (await collectProtectionReports(ctx, [{ check: 'hook-config', status: 'ok', runtime: 'copilot-vscode', message: 'test' }]))[0]!.snapshot!;
    let request: { url: string; init: HookRequestInit } | undefined;
    await uploadProtectionSnapshot(ctx, snapshot, async (url, init) => { request = { url, init }; return { status: 200, headers: new Headers(), text: async () => '{"recorded":true}' }; });
    expect(request!.url).toBe('https://control.example.test/t/acme/agent/protection-report');
    expect(request!.init.redirect).toBe('manual');
    expect(request!.init.tls?.rejectUnauthorized).toBe(true);
    expect(JSON.parse(request!.init.body!)).toEqual(snapshot);
    const headers = new Headers(request!.init.headers);
    const verified = verifySignedRequest({ header: (name) => headers.get(name) ?? undefined, method: 'POST', path: '/t/acme/agent/protection-report', body: request!.init.body!, publicKey: key.publicKey.export({ format: 'jwk' }).x! });
    expect(verified.ok).toBe(true);
    for (const status of [302, 401, 413, 500]) {
      await expect(uploadProtectionSnapshot(ctx, snapshot, async () => ({ status, headers: new Headers(), text: async () => '{}' }))).rejects.toThrow(`HTTP ${status}`);
    }
    await expect(uploadProtectionSnapshot(ctx, snapshot, async () => ({ status: 200, headers: new Headers(), text: async () => '{}' }))).rejects.toThrow('acknowledgement');
  });
});
