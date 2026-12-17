/**
 * Authenticode signing on a real Windows host: the PowerShell scripts of the release chain
 * run here for real, against a test certificate made on this runner, on a copy of the compiled windows-x64 exe.
 * Windows only, behind the fail-not-skip guard (`windows-guard.ts`): the CI job `windows` runs it with
 * EXPECT_WINDOWS_SUITES=1 and counts its marker (`sign-windows-W.2a.ran`). It needs what a GitHub-hosted
 * windows-latest runner has: PowerShell 7, signtool from the Windows SDK, an elevated shell (to trust the test
 * root in Cert:\LocalMachine\Root) and the network (the RFC 3161 timestamp authority in release-config.json).
 *
 *   - Untrusted: sign-windows.ps1 signs, then fails at `signtool verify /pa /tw`, and Get-AuthenticodeSignature
 *     reports UnknownError, not Valid (a self-signed signature whose root is not trusted).
 *   - Trusted: sign-windows.ps1 passes; smoke-windows.ps1 passes (Valid, the pinned test subject, a tampered copy
 *     refused, --version and the deny recipe) and writes a test record; `authenticode.mjs check` refuses it for
 *     publishing; and the same smoke in production mode, pinned to the test subject, writes no record.
 *
 * The exe is SWAYANTRA_SPAWN_TEST_RELEASE_BINARY (the job's compiled `governagents-bun-windows-x64.exe`). Every
 * certificate it makes is removed again. 
 */
import { afterAll, beforeAll, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { describeWindows } from './windows-guard';
import { PKG } from './helpers/hook';

const REPO = path.resolve(PKG, '..', '..');
const RELEASE = path.join(REPO, 'scripts', 'release');
const VERSION = (JSON.parse(readFileSync(path.join(PKG, 'package.json'), 'utf8')) as { version: string }).version;

describeWindows('sign-windows', () => {
  const work = mkdtempSync(path.join(tmpdir(), 'sy-sign-windows-'));
  const thumbprints: string[] = [];
  let tsa = '';

  const pwsh = (script: string, args: string[], env: Record<string, string> = {}) => {
    const r = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-File', path.join(RELEASE, script), ...args], { cwd: REPO, encoding: 'utf8', env: { ...process.env, ...env }, timeout: 300_000 });
    return { code: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
  };
  const status = (file: string) => spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', `(Get-AuthenticodeSignature -LiteralPath '${file.replace(/'/g, "''")}').Status.ToString()`], { encoding: 'utf8' }).stdout.trim();
  const certificate = (trust: boolean): Record<string, string> => {
    const r = pwsh('test-certificate-windows.ps1', trust ? ['-TrustRoot'] : []);
    expect(r.code).toBe(0);
    const env = Object.fromEntries(r.out.split(/\r?\n/).filter((l) => /^AUTHENTICODE_[A-Z0-9_]+=/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
    thumbprints.push(env.AUTHENTICODE_CERT_SHA1!);
    return { ...env, AUTHENTICODE_TIMESTAMP_URL: tsa };
  };
  const freshExe = (name: string) => {
    const source = process.env.SWAYANTRA_SPAWN_TEST_RELEASE_BINARY;
    if (!source || !existsSync(source)) throw new Error('SWAYANTRA_SPAWN_TEST_RELEASE_BINARY must name the compiled windows-x64 exe (the CI job windows sets it)');
    const exe = path.join(work, name, 'governagents.exe');
    mkdirSync(path.dirname(exe), { recursive: true });
    copyFileSync(source, exe);
    return exe;
  };

  beforeAll(() => {
    tsa = spawnSync('node', [path.join(RELEASE, 'config.mjs'), 'get', 'windows.timestampUrl'], { encoding: 'utf8' }).stdout.trim();
    expect(tsa).toMatch(/^https?:\/\//);
  });
  afterAll(() => {
    for (const t of thumbprints.filter(Boolean)) pwsh('test-certificate-windows.ps1', ['-Remove', t]);
  });

  it('an untrusted test root: signtool verify /pa fails after signing, and Get-AuthenticodeSignature is UnknownError, not Valid', () => {
    const env = certificate(false);
    const exe = freshExe('untrusted');
    const r = pwsh('sign-windows.ps1', ['-BinaryPath', exe, '-Mode', 'test'], env);
    expect(r.code).not.toBe(0);
    expect(r.out).toContain('signtool verify /pa /tw exited');
    expect(status(exe)).toBe('UnknownError');
  }, 300_000);

  it('a trusted test root: signs, smokes and records a test signature, which publishing refuses; production refuses the test pin', () => {
    const env = certificate(true);
    expect(env.AUTHENTICODE_PUBLISHER_SUBJECT).toBe('CN="Govern Agents Authenticode TEST (dry run, never a release)"');
    const exe = freshExe('trusted');
    const signed = pwsh('sign-windows.ps1', ['-BinaryPath', exe, '-Mode', 'test'], env);
    expect({ code: signed.code, out: signed.code === 0 ? '' : signed.out }).toEqual({ code: 0, out: '' });
    expect(status(exe)).toBe('Valid');
    const record = path.join(path.dirname(exe), 'authenticode.json');
    const smoke = pwsh('smoke-windows.ps1', ['-BinaryPath', exe, '-Version', VERSION, '-Mode', 'test', '-RecordPath', record], env);
    expect({ code: smoke.code, out: smoke.code === 0 ? '' : smoke.out }).toEqual({ code: 0, out: '' });
    expect(smoke.out).toContain('HashMismatch');
    const rec = JSON.parse(readFileSync(record, 'utf8').replace(/^﻿/, '')) as { mode: string; sha256: string; subject: string };
    expect(rec.mode).toBe('test');
    expect(readFileSync(path.join(path.dirname(exe), 'SHA256SUMS'), 'utf8')).toBe(`${rec.sha256}  governagents.exe\n`);
    const check = spawnSync('node', [path.join(RELEASE, 'authenticode.mjs'), 'check', '--binary', exe, '--record', record, '--version', VERSION], { encoding: 'utf8' });
    expect(check.status).toBe(1);
    expect(check.stderr).toContain('not a production one');
    const prodRecord = path.join(path.dirname(exe), 'production.json');
    const prod = pwsh('smoke-windows.ps1', ['-BinaryPath', exe, '-Version', VERSION, '-Mode', 'production', '-RecordPath', prodRecord], env);
    expect(prod.code).not.toBe(0);
    expect(prod.out).toContain("the pinned publisher subject is the dry run's test subject");
    expect(existsSync(prodRecord)).toBe(false);
  }, 600_000);
});
