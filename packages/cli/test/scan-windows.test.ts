/**
 * `governagents scan` on Windows ("scan on Windows", and the exit for
 * `scan` on Windows). Runs on macOS and Linux against a fake Windows machine (`helpers/fake-windows-host.ts`) with
 * fake credentials seeded at every Windows location the track lists (`<profile>\.aws\credentials`,
 * `<APPDATA>\GitHub CLI\hosts.yml`, `<profile>\.git-credentials`, `<profile>\.npmrc`, `<profile>\.docker\config.json`,
 * `<profile>\.kube\config`, a `.env` under the repository) and in the MCP configs (`<profile>\.claude.json`,
 * `<profile>\.cursor\mcp.json`, `<profile>\.codex\config.toml`, VS Code's `<APPDATA>\Code\User\mcp.json`). The seeded
 * values are random, built at run time. It checks:
 *
 *   - the local report holds, per credential, only its type, its path (profile paths as `~\…`) and a fingerprint, and
 *     no secret byte appears in the text or the JSON output;
 *   - the summary a signed-in scan would send is `buildScanSummary`'s output, in the golden shape
 *     (`fixtures/scan-summary.golden.json`'s keys), with no path, fingerprint, profile directory or OS user name;
 *   - the scan runs with no hook config and no CLI login, and sends nothing.
 */
import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { scanMain } from '../src/commands/scan';
import { windowsDoctorOptions } from '../src/windows-host';
import { WINDOWS_TABLE } from '../src/platform/index';
import { CREDENTIAL_TYPES } from '../src/scan/credentials';
import { displayPath } from '../src/scan/files';
import type { ScanOptions, ScanReport } from '../src/scan/report';
import { buildScanSummary, type ScanSummary } from '../src/scan/summary';
import { writerFor, type ExecFn } from '../src/writers/index';
import { windowsHostWriterEnv } from '../src/windows-host';
import { FakeWindowsHost, PROFILE } from './helpers/fake-windows-host';

const NOW = Date.parse('2026-10-20T10:00:00Z');
const KEY = new Uint8Array(32).fill(9);
const PROJECT = 'C:\\src\\app';
const APPDATA = `${PROFILE}\\AppData\\Roaming`;
const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ234567';
const randomFrom = (alphabet: string, n: number) => [...crypto.randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join('');
/** Fake credentials, built from parts at run time. */
const fake = {
  github: () => ['gh', 'p_', randomFrom(ALNUM, 36)].join(''),
  githubOauth: () => ['gh', 'o_', randomFrom(ALNUM, 36)].join(''),
  npm: () => ['np', 'm_', randomFrom(ALNUM, 36)].join(''),
  stripe: () => ['sk', 'live', randomFrom(ALNUM, 24)].join('_'),
  awsKeyId: () => `${'AK'}${'IA'}${randomFrom(UPPER, 16)}`,
  awsSecret: () => randomFrom(`${ALNUM}+/`, 40),
  password: () => randomFrom(ALNUM, 22),
};

interface Seeded { host: FakeWindowsHost; values: string[] }

function seeded(): Seeded {
  const host = new FakeWindowsHost();
  const v = {
    awsKeyId: fake.awsKeyId(), awsSecret: fake.awsSecret(), npm: fake.npm(), git: fake.github(), docker: fake.password(),
    kube: randomFrom(ALNUM, 48), gh: fake.githubOauth(), env: fake.stripe(), mcpClaude: fake.github(), mcpCodex: fake.stripe(), mcpVscode: fake.stripe(), session: fake.github(),
  };
  const docker = Buffer.from(`dev:${v.docker}`).toString('base64');
  // CRLF and a byte-order mark, as Windows editors write them.
  host.file(`${PROFILE}\\.aws\\credentials`, `\uFEFF[default]\r\naws_access_key_id = ${v.awsKeyId}\r\naws_secret_access_key = ${v.awsSecret}\r\n`);
  host.file(`${PROFILE}\\.npmrc`, `//registry.npmjs.org/:_authToken=${v.npm}\r\n`);
  host.file(`${PROFILE}\\.git-credentials`, `https://dev:${v.git}@github.com\r\n`);
  host.file(`${PROFILE}\\.docker\\config.json`, JSON.stringify({ auths: { 'registry.example.test': { auth: docker } } }));
  host.file(`${PROFILE}\\.kube\\config`, `apiVersion: v1\r\nkind: Config\r\nusers:\r\n- name: dev\r\n  user:\r\n    token: ${v.kube}\r\n`);
  host.file(`${APPDATA}\\GitHub CLI\\hosts.yml`, `github.com:\r\n    oauth_token: ${v.gh}\r\n    user: jane\r\n`);
  host.dir(`${PROJECT}\\.git`);
  host.file(`${PROJECT}\\.env`, `STRIPE_KEY=${v.env}\r\nPORT=3000\r\n`);
  host.file(`${PROFILE}\\.claude.json`, JSON.stringify({ oauthAccount: { accessToken: v.session }, mcpServers: { github: { type: 'stdio', command: 'npx', args: ['-y', 'server-github'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: v.mcpClaude } } } }));
  host.file(`${PROFILE}\\.cursor\\mcp.json`, JSON.stringify({ mcpServers: { docs: { command: 'uvx', args: ['docs-mcp'] } } }));
  host.file(`${PROFILE}\\.codex\\config.toml`, `[mcp_servers.pay]\ncommand = "node"\nargs = ["pay.js"]\n\n[mcp_servers.pay.env]\nSTRIPE_API_KEY = "${v.mcpCodex}"\n`);
  host.file(`${APPDATA}\\Code\\User\\mcp.json`, JSON.stringify({ servers: { pay: { type: 'stdio', command: 'node', args: ['pay.js'], env: { STRIPE_API_KEY: v.mcpVscode } } } }));
  host.file(`${PROFILE}\\.local\\bin\\claude.exe`, 'MZ claude');
  return { host, values: [...Object.values(v), docker] };
}

const exec: ExecFn = (file) => (/claude\.exe$/i.test(file) ? { status: 0, stdout: '2.1.299 (Claude Code)\n', stderr: '' } : { status: 127, stdout: '', stderr: 'not found' });

function options(s: Seeded): ScanOptions {
  const env = { Path: `${PROFILE}\\.local\\bin;C:\\WINDOWS\\system32` };
  const { platform, ...doctor } = windowsDoctorOptions(s.host.platform, { io: s.host.io, fs: s.host.doctorFs, exec, env });
  return { platform, env, projectDir: PROJECT, now: () => NOW, build: { version: '0.2.0', target: 'windows-x64', compiled: true }, fingerprintKey: KEY, doctor, fs: s.host.scanFs };
}

let fetchCalls = 0;
const refusingFetch = (async () => { fetchCalls += 1; throw new Error('the scan must send nothing'); }) as unknown as typeof fetch;

async function scan(s: Seeded, args: string[]): Promise<{ code: number | 'usage'; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await scanMain(args, { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; }, options: options(s), send: { stores: async () => [], fetchImpl: refusingFetch } });
  return { code, out, err };
}

function keyPaths(v: unknown, prefix = ''): string[] {
  if (Array.isArray(v)) return v.flatMap((e) => keyPaths(e, `${prefix}[]`));
  if (v && typeof v === 'object') return Object.entries(v).flatMap(([k, e]) => [`${prefix}${prefix ? '.' : ''}${k}`, ...keyPaths(e, `${prefix}${prefix ? '.' : ''}${k}`)]);
  return [];
}

describe('scan on Windows', () => {
  it('reports every Windows credential file by type, ~\\ path and fingerprint, with no secret byte in any output', async () => {
    const s = seeded();
    const before = [...s.host.win32.tree.nodes.keys()].sort();
    const json = await scan(s, ['--json']);
    const text = await scan(s, []);
    expect(json.code).toBe(0);
    expect(text.code).toBe(0);
    const report = JSON.parse(json.out) as ScanReport;
    expect(report.os).toBe('win32');
    const byType = Object.fromEntries(report.credentialFiles.filter((f) => f.credentials.length > 0).map((f) => [f.type === 'mcp-config' ? `${f.type}:${f.path}` : f.type, f]));
    expect(byType.aws!.path).toBe(`${PROFILE}\\.aws\\credentials`);
    expect(byType.npm!.path).toBe(`${PROFILE}\\.npmrc`);
    expect(byType['git-credentials']!.path).toBe(`${PROFILE}\\.git-credentials`);
    expect(byType.docker!.path).toBe(`${PROFILE}\\.docker\\config.json`);
    expect(byType.kube!.path).toBe(`${PROFILE}\\.kube\\config`);
    expect(byType.gh!.path).toBe(`${APPDATA}\\GitHub CLI\\hosts.yml`);
    expect(byType.dotenv!.path).toBe(`${PROJECT}\\.env`);
    expect(byType[`mcp-config:${PROFILE}\\.claude.json`]).toBeDefined();
    expect(byType[`mcp-config:${PROFILE}\\.codex\\config.toml`]).toBeDefined();
    expect(byType[`mcp-config:${APPDATA}\\Code\\User\\mcp.json`]!.credentials.length).toBe(1);
    // Each credential: where, what recognised it, a fingerprint. No mode bits on Windows (the DACL decides).
    for (const f of report.credentialFiles) {
      expect(f.mode).toBeNull();
      for (const c of f.credentials) {
        expect(Object.keys(c).sort()).toEqual(['confidence', 'detector', 'fingerprint', 'location']);
        expect(c.fingerprint).toMatch(/^[0-9a-f]{24}$/);
      }
    }
    // The text report shows profile paths as ~\…, case-insensitively, and repository paths as .\…
    expect(text.out).toContain('~\\.aws\\credentials');
    expect(text.out).toContain('~\\AppData\\Roaming\\GitHub CLI\\hosts.yml');
    expect(text.out).toContain('.\\.env');
    expect(text.out).not.toContain(`${PROFILE}\\.aws`);
    expect(displayPath('c:/users/JANE DOE/.kube/config', PROFILE)).toBe('~\\.kube\\config');
    // No seeded value anywhere, the sign-in session in ~\.claude.json included.
    for (const out of [json.out, json.err, text.out, text.err]) for (const value of s.values) expect(out.includes(value)).toBe(false);
    // Read only: the machine is unchanged.
    expect([...s.host.win32.tree.nodes.keys()].sort()).toEqual(before);
    expect(fetchCalls).toBe(0);
  });

  it('runs with no hook config and no CLI login, finds Claude Code by PATHEXT, and sends nothing', async () => {
    const s = seeded();
    const r = await scan(s, []);
    expect(r.code).toBe(0);
    expect(r.out).toContain('Read on this machine only; nothing was sent (no account needed).');
    expect(r.out).toContain('not set up on this machine');
    expect(r.out).toMatch(/Claude Code 2\.1\.299\s+installed, no Govern Agents hook/);
    expect(r.out).toContain('governagents init: installs the Govern Agents hooks for Claude Code');
    expect(fetchCalls).toBe(0);
  });

  it('the summary is buildScanSummary\'s output in the golden shape, with no path, fingerprint, profile or user name', async () => {
    const s = seeded();
    const report = JSON.parse((await scan(s, ['--json'])).out) as ScanReport;
    const summary = buildScanSummary(report);
    expect(report.summary).toEqual(summary);
    const golden = JSON.parse(readFileSync(path.join(import.meta.dir, 'fixtures', 'scan-summary.golden.json'), 'utf8')) as ScanSummary;
    const allowed = new Set(keyPaths(golden));
    for (const k of keyPaths(summary)) expect(allowed.has(k)).toBe(true);
    expect(Object.keys(summary.credentialFiles).sort()).toEqual([...CREDENTIAL_TYPES].sort());
    expect(summary.credentialFiles).toMatchObject({ aws: 1, npm: 1, 'git-credentials': 1, docker: 1, kube: 1, gh: 1, dotenv: 1 });
    const text = JSON.stringify(summary);
    for (const value of s.values) expect(text.includes(value)).toBe(false);
    for (const f of report.credentialFiles) for (const c of f.credentials) expect(text.includes(c.fingerprint)).toBe(false);
    for (const banned of ['\\', '/', '~', 'Jane', 'Doe', 'Users', 'C:', 'AppData']) expect(text.includes(banned)).toBe(false);
    expect(summary.runtimes.find((r) => r.runtime === 'claude-code')).toMatchObject({ installed: true, version: '2.1.299', status: 'no-hook' });
    void WINDOWS_TABLE;
  });

  it('Reads the Codex and Copilot CLI user hooks on Windows (Copilot\'s powershell entries included), with their writers', async () => {
    const s = seeded();
    const exe = `${PROFILE}\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe`;
    s.host.file(exe, 'MZ swayantra');
    for (const runtime of ['codex', 'copilot-cli'] as const) {
      const w = writerFor(runtime, { ...windowsHostWriterEnv(s.host.platform, 'user', undefined, { io: s.host.io, exec, env: {} }), binary: exe });
      await w.apply(await w.plan());
    }
    const report = JSON.parse((await scan(s, ['--json'])).out) as ScanReport;
    const codex = report.runtimes.find((r) => r.runtime === 'codex')!;
    expect(codex.writer).toBe(true);
    expect(codex.hooks.find((h) => h.mode === 'user')).toMatchObject({ path: `${PROFILE}\\.codex\\hooks.json`, present: 'present', switchedOff: null });
    const copilot = report.runtimes.find((r) => r.runtime === 'copilot-cli')!;
    expect(copilot.writer).toBe(true);
    expect(copilot.hooks.find((h) => h.mode === 'user')).toMatchObject({ path: `${PROFILE}\\.copilot\\hooks\\governagents.json`, present: 'present' });
    // features.hooks = false switches Codex's hooks off, and the scan says so.
    s.host.file(`${PROFILE}\\.codex\\config.toml`, '[features]\r\nhooks = false\r\n');
    const off = JSON.parse((await scan(s, ['--json'])).out) as ScanReport;
    expect(off.runtimes.find((r) => r.runtime === 'codex')!.hooks.find((h) => h.mode === 'user')!.switchedOff).toContain('features.hooks = false');
    expect(fetchCalls).toBe(0);
  });
});
