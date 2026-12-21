/**
 * `governagents scan`, the local report that needs no account.
 *
 * A fixture machine is a temporary home and repository with fake runtime binaries on PATH and
 * seeded credentials in every file the scan reads: the AWS credentials file, `.npmrc`, `.pypirc`,
 * `.netrc`, both git credential-store files, Docker's `config.json`, a kubeconfig, the GitHub CLI's
 * `hosts.yml`, env files in the repository, and secrets in the coding agents' MCP configs. The seeded
 * values are random, built at run time. The tests check:
 *
 *   - no seeded value appears in stdout, stderr or the `--json` output, and the scan writes no file;
 *   - without a login nothing is sent: a `fetch` that throws is never called, and every doctor check
 *     the scan runs is a local one;
 *   - each credential file is reported by type and path, with each credential's location, detector
 *     and fingerprint; one value in two files has one fingerprint;
 *   - hooks that are missing, or present but not fail-closed, are reported, with `governagents init`
 *     offered;
 *   - Codex, Copilot CLI and VS Code, found by the scan's own table, are listed with their hook files
 *     `present` or `absent`;
 *   - the MCP config table agrees with `capabilities.json`.
 *
 * - `buildScanSummary` on the seeded fixture equals `test/fixtures/scan-summary.golden.json`, which
 *     `apps/app/test/machine-scans.test.ts` feeds to the server's strict schema;
 *   - signed in (a login, the hook config, `GET /cli/me` naming this machine's agent), the only
 *     requests are `GET /cli/me` and `POST /cli/machines/{id}/scan` to the pinned host, and the body
 *     has only the summary's keys, no seeded value, no fingerprint and no path (no `/` at all);
 *   - `--no-send`, no hook config, another workspace, or a login for another host: no request; a
 *     machine the server does not list, or a refusal: not sent, said on stderr, exit 0.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { CAPABILITIES, connector, renderHookCommand } from '@governagents/connectors';
import { parseScanArgs, scanMain } from '../src/commands/scan';
import { DOCTOR_CHECKS } from '../src/doctor/checks/index';
import { PLATFORM_TABLES, configFileCandidates } from '../src/platform/index';
import { dotenvFiles, parseGitCredentials, parseKubeconfig, parseNetrc, parseNpmrc, yamlScalarLines } from '../src/scan/credentials';
import { SCAN_DOCTOR_CHECK_IDS, scanDoctorChecks, type ScanOptions, type ScanReport } from '../src/scan/report';
import { SCAN_RUNTIME_TABLE } from '../src/scan/runtimes';
import { SecretRedactor, WITHHELD } from '../src/scan/secrets';
import { CREDENTIAL_TYPES } from '../src/scan/credentials';
import { configAgentIds } from '../src/scan/send';
import { buildScanSummary, summaryVersion, type ScanSummary } from '../src/scan/summary';
import { noRefreshLock } from '../src/api/client';
import type { HookFileReport } from '../src/scan/hooks';
import { writerFor, type ExecFn } from '../src/writers/index';
import { BIN, PKG } from './helpers/hook';
import { testLocalProfile } from './helpers/control-plane';
import { testMachine, type TestMachine } from './writers/helpers';

const NOW = Date.parse('2026-10-18T10:00:00Z');
const UID = process.getuid!();
const KEY = new Uint8Array(32).fill(7);

const ALNUM = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ234567';
const B64 = `${ALNUM}+/`;
const randomFrom = (alphabet: string, n: number) => [...crypto.randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join('');
/** Fake credentials, built from parts at run time. */
const fake = {
  github: () => ['gh', 'p_', randomFrom(ALNUM, 36)].join(''),
  githubOauth: () => ['gh', 'o_', randomFrom(ALNUM, 36)].join(''),
  npm: () => ['np', 'm_', randomFrom(ALNUM, 36)].join(''),
  stripe: () => ['sk', 'live', randomFrom(ALNUM, 24)].join('_'),
  awsKeyId: () => `${'AK'}${'IA'}${randomFrom(UPPER, 16)}`,
  awsSecret: () => randomFrom(B64, 40),
  password: () => randomFrom(ALNUM, 22),
};

const VERSIONS: Record<string, string> = {
  claude: '2.1.299 (Claude Code)',
  'cursor-agent': '2026.10.14-0f9edde',
  codex: 'codex-cli 0.162.1',
  copilot: '1.0.97',
  code: '1.142.0\n0f9edde0f9edde\narm64',
};
const exec: ExecFn = (file) => (VERSIONS[path.basename(file)] ? { status: 0, stdout: `${VERSIONS[path.basename(file)]}\n`, stderr: '' } : { status: 127, stdout: '', stderr: 'not found' });

interface Machine {
  m: TestMachine;
  bin: string;
  /** Every seeded secret value: none may appear in any output. */
  seeded: string[];
  write(rel: string, text: string, mode?: number): string;
  options(over?: Partial<ScanOptions>): ScanOptions;
}

let current: Machine | undefined;
afterEach(() => { current?.m.cleanup(); current = undefined; });

function machine(runtimes: readonly string[] = []): Machine {
  const m = testMachine();
  const bin = path.join(m.root, 'runtime-bin');
  mkdirSync(bin);
  for (const name of runtimes) writeFileSync(path.join(bin, name), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  mkdirSync(path.join(m.project, '.git'));
  const write = (rel: string, text: string, mode = 0o644) => {
    const p = rel.startsWith('~/') ? path.join(m.home, rel.slice(2)) : path.join(m.project, rel);
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, text, { mode });
    chmodSync(p, mode);
    return p;
  };
  const options = (over: Partial<ScanOptions> = {}): ScanOptions => ({
    home: m.home,
    env: { PATH: `${bin}:/usr/bin:/bin` },
    cwd: m.project,
    platform: PLATFORM_TABLES.linux,
    now: () => NOW,
    build: { version: '0.2.0', target: 'linux-x64', compiled: true },
    fingerprintKey: KEY,
    doctor: { exec, uid: UID, account: { name: 'dev', uid: UID, home: m.home }, systemRoot: path.join(m.root, 'system'), execPath: m.binary },
    ...over,
  });
  current = { m, bin, seeded: [], write, options };
  return current;
}

/** Seeds a credential in every file the scan reads; returns the values by name. */
function seedCredentials(x: Machine) {
  const v = {
    awsKeyId: fake.awsKeyId(), awsSecret: fake.awsSecret(), awsSession: randomFrom(B64, 120),
    npm: fake.npm(), pypi: `pypi-${randomFrom(ALNUM, 60)}`, netrc: fake.password(),
    gitPassword: fake.github(), gitXdg: fake.password(), dockerPassword: fake.password(),
    kubeToken: randomFrom(ALNUM, 48), ghOauth: fake.githubOauth(),
    envGithub: fake.github(), envStripe: fake.stripe(), nested: fake.stripe(), ignored: fake.stripe(),
    mcpGithub: '', mcpStripe: fake.stripe(), mcpBearer: randomFrom(ALNUM, 40), session: fake.github(),
  };
  v.mcpGithub = v.gitPassword; // the same value in two files: one fingerprint
  const docker = Buffer.from(`dev:${v.dockerPassword}`).toString('base64');
  x.seeded.push(...Object.values(v).filter((s) => s.length > 0), docker);
  x.write('~/.aws/credentials', `[default]\naws_access_key_id = ${v.awsKeyId}\naws_secret_access_key = ${v.awsSecret}\n\n[dev]\naws_session_token = ${v.awsSession}\nregion = eu-west-2\n`, 0o600);
  x.write('~/.npmrc', `//registry.npmjs.org/:_authToken=${v.npm}\n//npm.pkg.github.com/:_authToken=\${GITHUB_TOKEN}\nfund=false\n`);
  x.write('~/.pypirc', `[distutils]\nindex-servers =\n    pypi\n\n[pypi]\nusername = __token__\npassword = ${v.pypi}\n`, 0o600);
  x.write('~/.netrc', `machine api.example.test login dev password ${v.netrc}\nmacdef init\npassword not-a-field\n\ndefault login anonymous\n`, 0o600);
  x.write('~/.git-credentials', `https://dev:${v.gitPassword}@github.com\n`, 0o600);
  x.write('~/.config/git/credentials', `https://ci:${v.gitXdg}@git.example.test\n`, 0o600);
  x.write('~/.docker/config.json', JSON.stringify({ auths: { 'registry.example.test': { auth: docker } }, credsStore: 'desktop' }, null, 2));
  x.write('~/.kube/config', `apiVersion: v1\nkind: Config\nusers:\n- name: dev\n  user:\n    token: ${v.kubeToken}\n- name: sso\n  user:\n    exec:\n      command: aws\n      args: ["eks", "get-token"]\n`, 0o600);
  x.write('~/.config/gh/hosts.yml', `github.com:\n    oauth_token: ${v.ghOauth}\n    user: dev\n    git_protocol: https\n`, 0o600);
  x.write('.env', `GITHUB_TOKEN=${v.envGithub}\nPORT=3000\nexport STRIPE_KEY="${v.envStripe}"\n`);
  x.write('services/api/.env.local', `PAYMENTS=${v.nested}\n`);
  x.write('node_modules/some-pkg/.env', `KEY=${v.ignored}\n`);
  // MCP configs. ~/.claude.json also holds the sign-in session, which the scan must not read.
  x.write('~/.claude.json', JSON.stringify({
    oauthAccount: { accessToken: v.session },
    mcpServers: {
      github: { type: 'stdio', command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: v.mcpGithub } },
      remote: { type: 'http', url: `https://mcp.example.test/v1/mcp?key=${v.mcpBearer}`, headers: { Authorization: `Bearer ${v.mcpBearer}` } },
    },
  }, null, 2), 0o600);
  x.write('~/.cursor/mcp.json', JSON.stringify({ mcpServers: { docs: { command: 'uvx', args: ['docs-mcp'] } } }));
  x.write('~/.codex/config.toml', `[mcp_servers.pay]\ncommand = "node"\nargs = ["pay.js"]\n\n[mcp_servers.pay.env]\nSTRIPE_API_KEY = "${v.mcpStripe}"\n`);
  x.write('~/.copilot/mcp-config.json', JSON.stringify({ mcpServers: { files: { type: 'local', command: 'files-mcp', args: [], tools: ['*'] } } }));
  x.write('.vscode/mcp.json', JSON.stringify({ servers: { local: { type: 'stdio', command: 'node', args: ['server.js'] } } }));
  return v;
}

/** Every file under a directory, with its size and modification time: the scan must leave it unchanged. */
function tree(root: string): string[] {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const n of readdirSync(d).sort()) {
      const p = path.join(d, n);
      const st = lstatSync(p);
      out.push(`${path.relative(root, p)} ${st.isDirectory() ? 'dir' : `${st.size} ${st.mtimeMs}`}`);
      if (st.isDirectory()) walk(p);
    }
  };
  walk(root);
  return out;
}

async function scan(x: Machine, args: string[] = ['--json'], over: Partial<ScanOptions> = {}): Promise<{ code: number | 'usage'; out: string; err: string; report: ScanReport | null }> {
  let out = '';
  let err = '';
  const code = await scanMain(args, { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; }, options: x.options(over) });
  return { code, out, err, report: args.includes('--json') && code === 0 ? (JSON.parse(out) as ScanReport) : null };
}

const expectNoSeededValue = (x: Machine, ...texts: string[]) => {
  for (const t of texts) for (const v of x.seeded) expect(t.includes(v)).toBe(false);
};

let realFetch: typeof fetch;
let fetchCalls = 0;
beforeEach(() => {
  realFetch = globalThis.fetch;
  fetchCalls = 0;
  globalThis.fetch = (async () => { fetchCalls++; throw new Error('the scan must not send anything'); }) as unknown as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

describe('governagents scan never prints, sends or writes a credential value', () => {
  it('reports every seeded credential file by type and path, in text and JSON, with no value in stdout or stderr', async () => {
    const x = machine(['claude', 'cursor-agent']);
    seedCredentials(x);
    const before = tree(x.m.root);
    const json = await scan(x, ['--json']);
    const text = await scan(x, []);
    expect(json.code).toBe(0);
    expect(text.code).toBe(0);
    expectNoSeededValue(x, json.out, json.err, text.out, text.err);
    expect(json.err).toBe('');
    expect(text.err).toBe('');
    expect(json.out).not.toContain(WITHHELD);
    expect(text.out).not.toContain(WITHHELD);
    // Nothing written: the home and the repository are byte for byte as before (no cache, no key, no log).
    expect(tree(x.m.root)).toEqual(before);
    // Nothing sent.
    expect(fetchCalls).toBe(0);
    const r = json.report!;
    expect(r.sent).toBe(false);
    expect(r.fingerprintKey).toBe('ephemeral');
    const types = r.credentialFiles.filter((f) => f.credentials.length > 0).map((f) => `${f.type} ${path.relative(x.m.root, f.path)}`).sort();
    expect(types).toEqual([
      'aws home/.aws/credentials',
      'docker home/.docker/config.json',
      'dotenv work/app/.env',
      'dotenv work/app/services/api/.env.local',
      'gh home/.config/gh/hosts.yml',
      'git-credentials home/.config/git/credentials',
      'git-credentials home/.git-credentials',
      'kube home/.kube/config',
      'mcp-config home/.claude.json',
      'mcp-config home/.codex/config.toml',
      'netrc home/.netrc',
      'npm home/.npmrc',
      'pypi home/.pypirc',
    ]);
    // node_modules is not walked.
    expect(r.credentialFiles.some((f) => f.path.includes('node_modules'))).toBe(false);
    expect(text.out).toContain('Plaintext credential files (13)');
    expect(text.out).toContain('~/.aws/credentials');
    expect(text.out).toContain('Read on this machine only; nothing was sent');
  });

  it('names each credential by its location, detector and fingerprint, never its value', async () => {
    const x = machine();
    const v = seedCredentials(x);
    const r = (await scan(x)).report!;
    const file = (type: string, end?: string) => r.credentialFiles.find((f) => f.type === type && (!end || f.path.endsWith(end)))!;
    const aws = file('aws');
    expect(aws.mode).toBe('0600');
    expect(aws.readableByOthers).toBe(false);
    expect(aws.credentials.map((c) => c.location)).toEqual(['[default] aws_access_key_id', '[default] aws_secret_access_key', '[dev] aws_session_token']);
    expect(aws.credentials[0]!.detector).toBe('secret.aws-access-key');
    expect(aws.credentials[0]!.confidence).toBe('high');
    for (const c of aws.credentials) expect(c.fingerprint).toMatch(/^[0-9a-f]{24}$/);
    const npm = file('npm');
    expect(npm.readableByOthers).toBe(true);
    expect(npm.credentials.map((c) => [c.location, c.detector])).toEqual([['//registry.npmjs.org/:_authToken', 'secret.npm-access-token']]);
    expect(npm.helpers).toEqual(['//npm.pkg.github.com/:_authToken reads an environment variable']);
    // .netrc: no detector knows a plain password; the format names it a credential.
    expect(file('netrc').credentials).toEqual([{ location: 'machine api.example.test password', detector: null, confidence: null, fingerprint: expect.stringMatching(/^[0-9a-f]{24}$/) }]);
    expect(file('git-credentials', '.git-credentials').credentials.map((c) => [c.location, c.detector])).toEqual([['line 1: https://github.com', 'secret.github']]);
    expect(file('git-credentials', 'git/credentials').credentials.map((c) => c.location)).toEqual(['line 1: https://git.example.test']);
    const docker = file('docker');
    expect(docker.credentials.map((c) => c.location)).toEqual(['auths.registry.example.test.auth']);
    expect(docker.helpers).toEqual(['credsStore: desktop']);
    const kube = file('kube');
    expect(kube.credentials.map((c) => c.location)).toEqual(['line 6: users.user.token']);
    expect(kube.helpers).toEqual(['a user runs an exec credential plugin']);
    expect(file('gh').credentials.map((c) => [c.location, c.detector])).toEqual([['github.com.oauth_token', 'secret.github']]);
    const env = file('dotenv', 'app/.env');
    expect(env.credentials.map((c) => [c.location, c.detector])).toEqual([['line 1: GITHUB_TOKEN', 'secret.github'], ['line 3: STRIPE_KEY', expect.stringMatching(/^secret\.stripe/)]]);
    // MCP configs: only the servers map, located by key path; the sign-in session in ~/.claude.json is not read.
    const claudeJson = file('mcp-config', '.claude.json');
    expect(claudeJson.credentials.map((c) => c.location)).toContain('mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN');
    expect(claudeJson.credentials.every((c) => c.location.startsWith('mcpServers.'))).toBe(true);
    expect(file('mcp-config', 'config.toml').credentials.map((c) => [c.location, c.detector])).toEqual([['mcp_servers.pay.env.STRIPE_API_KEY', expect.stringMatching(/^secret\.stripe/)]]);
    // One value in two files, one fingerprint.
    const gitFp = file('git-credentials', '.git-credentials').credentials[0]!.fingerprint;
    const mcpFp = claudeJson.credentials.find((c) => c.location.endsWith('GITHUB_PERSONAL_ACCESS_TOKEN'))!.fingerprint;
    expect(mcpFp).toBe(gitFp);
    expect(v.mcpGithub).toBe(v.gitPassword);
    // The JSON carries no value at all, under any key.
    const all = JSON.stringify(r);
    for (const s of x.seeded) expect(all.includes(s)).toBe(false);
  });

  it('on the macOS path table too: every credential file reported, no value out, Claude Code hooks read', async () => {
    const x = machine(['claude']);
    seedCredentials(x);
    const w = writerFor('claude-code', x.m.env('user', { os: 'darwin' }));
    await w.apply(await w.plan());
    const json = await scan(x, ['--json'], { platform: PLATFORM_TABLES.darwin });
    const text = await scan(x, [], { platform: PLATFORM_TABLES.darwin });
    expectNoSeededValue(x, json.out, json.err, text.out, text.err);
    const r = json.report!;
    expect(r.os).toBe('darwin');
    expect(r.credentialFiles.filter((f) => f.credentials.length > 0)).toHaveLength(13);
    const claude = r.runtimes.find((t) => t.runtime === 'claude-code')!;
    expect(claude.hooks.find((h) => h.mode === 'user')).toMatchObject({ present: 'present', failClosed: 'yes' });
    expect(fetchCalls).toBe(0);
  });

  it('a fingerprint key made for the run: two runs give different fingerprints, so nothing outlives the report', async () => {
    const x = machine();
    seedCredentials(x);
    const a = (await scan(x, ['--json'], { fingerprintKey: undefined })).report!;
    const b = (await scan(x, ['--json'], { fingerprintKey: undefined })).report!;
    const fp = (r: ScanReport) => r.credentialFiles.find((f) => f.type === 'aws')!.credentials[0]!.fingerprint;
    expect(fp(a)).not.toBe(fp(b));
  });

  it('never quotes a parse error: a broken ~/.claude.json or Docker config holding a secret is reported without it', async () => {
    const x = machine();
    const secret = fake.github();
    x.seeded.push(secret);
    x.write('~/.claude.json', `{ "mcpServers": { "x": { "env": { "T": ${secret} } } }`);
    x.write('~/.docker/config.json', `{ "auths": ${secret} }`);
    const json = await scan(x);
    const text = await scan(x, []);
    expectNoSeededValue(x, json.out, json.err, text.out, text.err);
    const r = json.report!;
    expect(r.mcp.find((c) => c.file.endsWith('.claude.json'))!.unreadable).toBe('not valid JSON');
    const docker = r.credentialFiles.find((f) => f.type === 'docker')!;
    expect(docker.unreadable).toBe('not valid JSON; read with the detector only');
    // The detector pass still finds it, as a token.
    expect(docker.credentials.map((c) => c.detector)).toEqual(['secret.github']);
  });

  it('runs no doctor check that sends a request', () => {
    const checks = scanDoctorChecks();
    expect(checks.map((c) => c.id)).toEqual([...SCAN_DOCTOR_CHECK_IDS]);
    for (const c of checks) expect(c.network).toBe('none');
    // Every id names a registered doctor check.
    for (const id of SCAN_DOCTOR_CHECK_IDS) expect(DOCTOR_CHECKS.some((c) => c.id === id)).toBe(true);
  });

  it('the leak guard withholds a remembered value a renderer printed, and counts it', () => {
    const r = new SecretRedactor(KEY);
    const v = fake.password();
    r.fingerprint('scan.unclassified', v);
    expect(r.guard(`a ${v} b ${v}`)).toBe(`a ${WITHHELD} b ${WITHHELD}`);
    expect(r.tripped).toBe(2);
    // Text from a file goes out with detected secrets as tokens.
    const t = fake.github();
    expect(r.text(`GITHUB_TOKEN=${t}`)).toMatch(/^GITHUB_TOKEN=⟦secret:secret\.github:[0-9a-f]{24}⟧$/);
  });
});

describe('hooks: present, trusted and fail-closed', () => {
  it('Claude Code installed with no Govern Agents hook: reported, and governagents init offered', async () => {
    const x = machine(['claude']);
    const { report: r, out } = await scan(x);
    const claude = r!.runtimes.find((t) => t.runtime === 'claude-code')!;
    expect(claude.installed).toBe(true);
    expect(claude.version).toBe('2.1.299');
    expect(claude.status).toBe('no-hook');
    expect(claude.hooks.map((h) => [h.mode, h.present])).toEqual([['user', 'absent'], ['repo', 'absent'], ['managed', 'absent']]);
    expect(r!.findings.some((f) => f.check === 'hooks-present' && f.runtime === 'claude-code' && f.status === 'warn')).toBe(true);
    expect(r!.next[0]).toStartWith('governagents init: installs the Govern Agents hooks for Claude Code');
    expect(out).toContain('governagents init');
    expect(fetchCalls).toBe(0);
  });

  it('hooks as init writes them: present, fail closed, and no request', async () => {
    const x = machine(['claude', 'cursor-agent']);
    for (const runtime of ['claude-code', 'cursor'] as const) {
      const w = writerFor(runtime, x.m.env('user'));
      await w.apply(await w.plan());
    }
    const r = (await scan(x)).report!;
    for (const runtime of ['claude-code', 'cursor']) {
      const t = r.runtimes.find((y) => y.runtime === runtime)!;
      const user = t.hooks.find((h) => h.mode === 'user')!;
      expect(user.present).toBe('present');
      expect(user.failClosed).toBe('yes');
      expect(user.trust).toBe('not-recorded');
      expect(t.status).toBe('hooked');
    }
    expect(r.runtimes.find((y) => y.runtime === 'claude-code')!.hooks[0]!.failClosedDetail).toContain('onFailure: "block"');
    expect(r.runtimes.find((y) => y.runtime === 'cursor')!.hooks[0]!.failClosedDetail).toContain('failClosed: true');
    expect(r.next[0]).toStartWith('governagents doctor');
    // The writers' MCP bridge entries are Govern Agents' own.
    expect(r.mcpServers.map((s) => [s.name, s.swayantra])).toEqual([['governagents', true], ['governagents', true]]);
    expect(fetchCalls).toBe(0);
  });

  it('hooks present but not fail-closed, or partly removed: reported, with doctor\'s finding', async () => {
    const x = machine(['claude', 'cursor-agent']);
    for (const runtime of ['claude-code', 'cursor'] as const) {
      const w = writerFor(runtime, x.m.env('user'));
      await w.apply(await w.plan());
    }
    const settings = path.join(x.m.home, '.claude', 'settings.json');
    const doc = JSON.parse(readFileSync(settings, 'utf8')) as { hooks: Record<string, Array<{ hooks: Array<Record<string, unknown>> }>> };
    delete doc.hooks.PreToolUse![0]!.hooks[0]!.onFailure;
    writeFileSync(settings, JSON.stringify(doc, null, 2));
    const cursorFile = path.join(x.m.home, '.cursor', 'hooks.json');
    const cdoc = JSON.parse(readFileSync(cursorFile, 'utf8')) as { hooks: Record<string, unknown> };
    delete cdoc.hooks.beforeShellExecution;
    writeFileSync(cursorFile, JSON.stringify(cdoc, null, 2));
    const { report: r } = await scan(x);
    const { out } = await scan(x, []);
    const claude = r!.runtimes.find((t) => t.runtime === 'claude-code')!;
    expect(claude.hooks[0]!.present).toBe('present');
    expect(claude.hooks[0]!.failClosed).toBe('no');
    expect(claude.hooks[0]!.failClosedDetail).toContain('PreToolUse lacks onFailure: "block"');
    expect(claude.status).toBe('needs-attention');
    const cursor = r!.runtimes.find((t) => t.runtime === 'cursor')!;
    expect(cursor.hooks[0]!.present).toBe('partial');
    expect(cursor.hooks[0]!.missingEvents).toEqual(['beforeShellExecution']);
    expect(cursor.hooks[0]!.failClosed).toBe('no');
    expect(cursor.status).toBe('needs-attention');
    expect(r!.findings.filter((f) => f.check === 'hooks-present' && f.status === 'fail').map((f) => f.runtime).sort()).toEqual(['claude-code', 'cursor']);
    expect(r!.next[0]).toStartWith('governagents init: installs the Govern Agents hooks for Claude Code and Grok Build (Cursor)');
    expect(out).toContain('NOT fail closed');
  });

  it('Claude Code older than v2.1.295 ignores onFailure: not fail closed', async () => {
    const x = machine(['claude']);
    const w = writerFor('claude-code', x.m.env('user'));
    await w.apply(await w.plan());
    const old: ExecFn = (file) => (path.basename(file) === 'claude' ? { status: 0, stdout: '2.1.200 (Claude Code)\n', stderr: '' } : exec(file, [], { timeoutMs: 1, env: {} }));
    const r = (await scan(x, ['--json'], { doctor: { ...x.options().doctor, exec: old } })).report!;
    const h = r.runtimes.find((t) => t.runtime === 'claude-code')!.hooks[0]!;
    expect(h.failClosed).toBe('no');
    expect(h.failClosedDetail).toContain('2.1.295');
  });

  it('Codex, Copilot CLI and VS Code: listed from the scan\'s own table, hook files present or absent', async () => {
    const x = machine(['codex', 'copilot', 'code']);
    const codexSpec = connector('codex')!.hookInstall!.user!;
    const pre = renderHookCommand(codexSpec.command, 600, x.m.binary);
    x.write('~/.codex/hooks.json', JSON.stringify({ hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: pre, timeout: 600 }] }] } }, null, 2));
    const repoSpec = connector('copilot-cloud-agent')!.hookInstall!.repo!;
    const repoCmd = renderHookCommand(repoSpec.command, 600);
    x.write('.github/hooks/governagents.json', JSON.stringify({ version: 1, hooks: { PreToolUse: [{ type: 'command', bash: repoCmd, timeoutSec: 600 }], PostToolUse: [{ type: 'command', bash: repoCmd, timeoutSec: 600 }] } }, null, 2));
    const r = (await scan(x)).report!;
    const by = (rt: string) => r.runtimes.find((t) => t.runtime === rt)!;
    expect(by('codex')).toMatchObject({ installed: true, version: '0.162.1' });
    expect(by('copilot-cli')).toMatchObject({ installed: true, version: '1.0.97' });
    expect(by('copilot-vscode')).toMatchObject({ installed: true, version: '1.142.0' });
    const codexUser = by('codex').hooks.find((h) => h.mode === 'user')!;
    expect(codexUser.present).toBe('partial');
    expect(codexUser.missingEvents).toEqual(['PermissionRequest', 'PostToolUse']);
    expect(codexUser.failClosed).toBe('unknown');
    expect(codexUser.trust).toBe('unknown');
    expect(by('codex').hooks.find((h) => h.mode === 'managed')!.present).toBe('absent');
    expect(by('copilot-cli').hooks.map((h) => [h.mode, h.present])).toEqual([['user', 'absent'], ['managed', 'absent']]);
    const vscode = by('copilot-vscode').hooks;
    expect(vscode.map((h) => [h.mode, h.present, h.sharedWith ?? null])).toEqual([['user', 'absent', 'copilot-cli'], ['repo', 'present', 'copilot-cloud-agent'], ['managed', 'absent', null]]);
    expect(vscode.find((h) => h.mode === 'repo')!.failClosed).toBe('unknown');
    expect(by('copilot-cli').status).toBe('no-hook');
    expect(by('claude-code').status).toBe('not-found');
    expect(fetchCalls).toBe(0);
  });

  it('a Codex settings key that switches the hooks off is reported', async () => {
    const x = machine(['codex']);
    const codexSpec = connector('codex')!.hookInstall!.user!;
    const cmd = renderHookCommand(codexSpec.command, 600, x.m.binary);
    const group = (event: string) => [{ matcher: '', hooks: [{ type: 'command', command: cmd, timeout: 600 }] }];
    x.write('~/.codex/hooks.json', JSON.stringify({ hooks: Object.fromEntries(codexSpec.events.map((e) => [e.event, group(e.event)])) }));
    x.write('~/.codex/config.toml', '[features]\nhooks = false\n');
    const r = (await scan(x)).report!;
    const h = r.runtimes.find((t) => t.runtime === 'codex')!.hooks.find((y) => y.mode === 'user')!;
    expect(h.present).toBe('present');
    expect(h.switchedOff).toContain('features.hooks = false');
    expect(r.runtimes.find((t) => t.runtime === 'codex')!.status).toBe('needs-attention');
  });
});

describe('MCP servers', () => {
  it('lists each server by name and command or origin, never its arguments, environment or URL path', async () => {
    const x = machine();
    seedCredentials(x);
    const r = (await scan(x)).report!;
    const s = (name: string) => r.mcpServers.find((y) => y.name === name)!;
    expect(s('github')).toMatchObject({ transport: 'stdio', command: 'npx', args: 2, origin: null, runtimes: ['claude-code'] });
    expect(s('github').secrets).toBeGreaterThanOrEqual(1);
    expect(s('remote')).toMatchObject({ transport: 'http', command: null, origin: 'https://mcp.example.test' });
    expect(s('docs')).toMatchObject({ command: 'uvx', runtimes: ['cursor'], secrets: 0 });
    expect(s('pay')).toMatchObject({ command: 'node', runtimes: ['codex'], secrets: 1 });
    expect(s('files')).toMatchObject({ transport: 'local', command: 'files-mcp', runtimes: ['copilot-cli'] });
    expect(s('local')).toMatchObject({ command: 'node', runtimes: ['copilot-vscode'] });
    expect(JSON.stringify(r.mcpServers)).not.toContain('server-github');
  });

  it('the table names exactly the files capabilities.json records, at the same paths and keys', () => {
    for (const rt of SCAN_RUNTIME_TABLE) {
      const recorded = CAPABILITIES.runtimes[rt.runtime]?.mcp?.configFiles ?? {};
      const table = Object.fromEntries(rt.mcp.map((f) => [f.scope, { path: f.path, key: f.key }]));
      const want = Object.fromEntries(Object.entries(recorded).map(([scope, f]) => [scope, { path: f!.path, key: f!.key }]));
      expect(table).toEqual(want);
      // A path-table id resolves to the recorded path when no override is set.
      for (const f of rt.mcp) {
        if (!f.platformId) continue;
        for (const os of ['linux', 'darwin'] as const) {
          const loc = PLATFORM_TABLES[os].configFiles[f.platformId]!;
          const got = configFileCandidates(loc, { home: '/h', env: {}, projectDir: '/p' }).at(-1)!;
          expect(got).toBe(f.scope === 'user' ? path.join('/h', f.path.slice(2)) : path.join('/p', f.path));
        }
      }
    }
  });
});

describe('parsers', () => {
  it('reads only the documented credential fields', () => {
    expect(parseNpmrc('_authToken=abc\n//r.example.test:8080/:_password=xyz\nemail=a@b\n; _auth=commented\n').fields).toEqual([{ location: '_authToken', value: 'abc' }, { location: '//r.example.test:8080/:_password', value: 'xyz' }]);
    expect(parseNetrc('machine a login u password "p w"\naccount x\ndefault password q\n').fields).toEqual([{ location: 'machine a password', value: 'p w' }, { location: 'default password', value: 'q' }]);
    expect(parseGitCredentials('https://user@host.example\nhttps://u:p%40ss@host.example/path\nnot a url\n').fields).toEqual([{ location: 'line 2: https://host.example', value: 'p%40ss' }]);
    expect(parseKubeconfig('users:\n- name: a\n  user:\n    auth-provider:\n      name: oidc\n      config:\n        id-token: tok\n        client-id: cid\n').fields.map((f) => f.location)).toEqual(['line 7: users.user.auth-provider.config.id-token', 'line 8: users.user.auth-provider.config.client-id']);
    expect(yamlScalarLines('a:\n  b: "x # y"\n  c: z # note\n').map((l) => [l.path.join('.'), l.value])).toEqual([['a', ''], ['a.b', 'x # y'], ['a.c', 'z']]);
  });
});

describe('the env-file walk', () => {
  it('skips dependencies, other repositories and symbolic links; a depth cut leaves its siblings read', () => {
    const x = machine();
    for (const rel of ['.env', 'a/.env.production', 'b/c/d/.env', 'deps.env', '.envrc', 'node_modules/p/.env', 'nested/.git/HEAD', 'nested/.env', 'worktree/.env', 'z/.env']) x.write(rel, 'X=1\n');
    writeFileSync(path.join(x.m.project, 'worktree', '.git'), 'gitdir: /elsewhere\n');
    symlinkSync(path.join(x.m.project, 'a'), path.join(x.m.project, 'linked'));
    symlinkSync(path.join(x.m.project, '.env'), path.join(x.m.project, 'link.env'));
    const rel = (r: { files: string[] }) => r.files.map((f) => path.relative(x.m.project, f));
    expect(rel(dotenvFiles(x.m.project))).toEqual(['.env', '.envrc', 'a/.env.production', 'b/c/d/.env', 'deps.env', 'z/.env']);
    const cut = dotenvFiles(x.m.project, { depth: 1, entries: 1_000 });
    expect(cut.truncated).toBe(true);
    // b/c is past depth 1, but z/ (after b/ in the walk) is still read.
    expect(rel(cut)).toEqual(['.env', '.envrc', 'a/.env.production', 'deps.env', 'z/.env']);
    expect(dotenvFiles(x.m.project, { depth: 12, entries: 3 })).toMatchObject({ truncated: true });
  });
});

describe('the command', () => {
  it('parses its flags', () => {
    const none = { maxFiles: null, maxFileBytes: null };
    expect(parseScanArgs([])).toEqual({ json: false, dir: null, noSend: false, reportKeys: false, ...none });
    expect(parseScanArgs(['--json', '--dir', 'x'])).toEqual({ json: true, dir: 'x', noSend: false, reportKeys: false, ...none });
    // --no-send.
    expect(parseScanArgs(['--no-send', '--json'])).toEqual({ json: true, dir: null, noSend: true, reportKeys: false, ...none });
    expect(parseScanArgs(['--no-send', '--no-send'])).toBeNull();
    expect(parseScanArgs(['--json', '--json'])).toBeNull();
    expect(parseScanArgs(['--url', 'https://x'])).toBeNull();
    expect(parseScanArgs(['--dir'])).toBeNull();
  });

  it('on an OS with no path table, says so and exits 1', async () => {
    const x = machine();
    let err = '';
    const code = await scanMain([], { out: () => {}, err: (t) => { err += t; }, options: { ...x.options(), platform: undefined, os: 'beos' } });
    expect(code).toBe(1);
    expect(err).toBe('governagents scan: no path table for beos');
  });

  it('--dir reads that repository; outside a repository no project file is read', async () => {
    const x = machine();
    x.write('.env', `T=${fake.stripe()}\n`);
    const outside = path.join(x.m.root, 'elsewhere');
    mkdirSync(outside);
    const none = (await scan(x, ['--json'], { cwd: outside })).report!;
    expect(none.project).toBeNull();
    expect(none.credentialFiles.some((f) => f.type === 'dotenv')).toBe(false);
    const there = (await scan(x, ['--json', '--dir', x.m.project], { cwd: outside })).report!;
    expect(there.project).toBe(x.m.project);
    expect(there.credentialFiles.some((f) => f.type === 'dotenv')).toBe(true);
  });

  it('as a process, from the dispatcher: no value in its output (the machine\'s own OS table)', () => {
    const x = machine(['claude']);
    seedCredentials(x);
    for (const args of [['scan', '--json'], ['scan']]) {
      const r = spawnSync(process.execPath, [BIN, ...args], { cwd: x.m.project, encoding: 'utf8', env: { HOME: x.m.home, PATH: `${x.bin}:/usr/bin:/bin` } });
      expect(r.error).toBeUndefined();
      expect(r.status).toBe(0);
      expectNoSeededValue(x, r.stdout, r.stderr);
      if (args.includes('--json')) expect((JSON.parse(r.stdout) as ScanReport).sent).toBe(false);
      else expect(r.stdout).toContain('Plaintext credential files');
    }
    expect(PKG).toBeTruthy();
  });
});

// ---------------------------------------------------------------------------
// The signed-in summary
// ---------------------------------------------------------------------------

const GOLDEN = path.join(import.meta.dir, 'fixtures', 'scan-summary.golden.json');
const ORIGIN = 'https://app.example.test';
const AGENT = 'agt-scan-test-1';
const MACHINE = '6f1d2c3b-4a59-4e6f-8a7b-9c0d1e2f3a4b';

/** The seeded fixture the golden file is built from: five runtimes, Claude Code hooked by its writer, a partial Codex hook, the cloud agent's repository file, and every credential file. */
async function goldenMachine(): Promise<Machine> {
  const x = machine(['claude', 'cursor-agent', 'codex', 'copilot', 'code']);
  seedCredentials(x);
  const w = writerFor('claude-code', x.m.env('user'));
  await w.apply(await w.plan());
  const codexSpec = connector('codex')!.hookInstall!.user!;
  x.write('~/.codex/hooks.json', JSON.stringify({ hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: renderHookCommand(codexSpec.command, 600, x.m.binary), timeout: 600 }] }] } }, null, 2));
  const repoCmd = renderHookCommand(connector('copilot-cloud-agent')!.hookInstall!.repo!.command, 600);
  x.write('.github/hooks/governagents.json', JSON.stringify({ version: 1, hooks: { PreToolUse: [{ type: 'command', bash: repoCmd, timeoutSec: 600 }], PostToolUse: [{ type: 'command', bash: repoCmd, timeoutSec: 600 }] } }, null, 2));
  return x;
}

/** Signs the fixture in as `init` leaves a user install: the 0700 state directory, the agent key, the hook config and the CLI login (the 0600 file store). */
function signIn(x: Machine, over: { tenant?: string; configTenant?: string; apiBase?: string; config?: boolean; runtimeAgents?: Record<string, string> } = {}): void {
  const state = path.join(x.m.home, '.governagents');
  mkdirSync(path.join(state, 'keys'), { recursive: true });
  chmodSync(state, 0o700);
  chmodSync(path.join(state, 'keys'), 0o700);
  // Assembled at run time so the repository holds no private-key-shaped text (policy's repo-fixtures test).
  const pemLabel = ['PRIVATE', 'KEY'].join(' ');
  writeFileSync(path.join(state, 'keys', `${AGENT}.pem`), `-----BEGIN ${pemLabel}-----\nTEST-ONLY-NOT-A-KEY\n-----END ${pemLabel}-----\n`, { mode: 0o600 });
  if (over.config !== false) {
    const runtimeAgents = over.runtimeAgents ? Object.fromEntries(Object.entries(over.runtimeAgents).map(([r, id]) => [r, { agentId: id, keyPath: `~/.governagents/keys/${AGENT}.pem` }])) : undefined;
    writeFileSync(path.join(state, 'config.json'), `${JSON.stringify({ version: 1, url: ORIGIN, tenant: over.configTenant ?? 'acme', agentId: AGENT, keyPath: `~/.governagents/keys/${AGENT}.pem`, pinnedHost: 'app.example.test', ...(runtimeAgents ? { runtimeAgents } : {}) }, null, 2)}\n`, { mode: 0o600 });
  }
  const login = { version: 1, accessToken: 'swyc_test_access_not_real', refreshToken: 'swyc_test_refresh_not_real', accessExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tenant: { slug: over.tenant ?? 'acme', name: 'Acme' }, user: { email: 'dev@example.test' }, apiBase: over.apiBase ?? ORIGIN, savedAt: new Date().toISOString() };
  writeFileSync(path.join(state, 'credentials.json'), JSON.stringify(login), { mode: 0o600 });
}

interface Sent { method: string; url: string; auth: string | null; body: string | null }

/** A stub control plane: `GET /cli/me` names `agents`, the scan route answers `scanStatus`. */
function controlPlane(opts: { agents?: Array<{ id: string; machine: { id: string; hostname: string | null } | null }>; scanStatus?: number; acceptKeyReports?: boolean } = {}) {
  const sent: Sent[] = [];
  const agents = opts.agents ?? [{ id: AGENT, machine: { id: MACHINE, hostname: 'devbox' } }];
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    sent.push({ method, url, auth: new Headers(init?.headers).get('authorization'), body: typeof init?.body === 'string' ? init.body : null });
    if (method === 'GET' && url.endsWith('/cli/me')) {
      return json(200, { user: { id: 'usr-1', email: 'dev@example.test' }, tenant: { slug: 'acme', name: 'Acme' }, apiBase: ORIGIN, mfaEnrolled: true, login: { id: 'cli-1' }, agents: agents.map((a) => ({ id: a.id, slug: `${a.id}-slug`, runtime: 'claude-code', status: 'active', installSource: 'cli', machine: a.machine, lastHeartbeatAt: null, lastSeenAt: null })) });
    }
    if (method === 'POST' && /\/cli\/machines\/[^/]+\/scan$/.test(url)) {
      const status = opts.scanStatus ?? 201;
      return status === 201 ? json(201, { scan: { id: 'scn-1', machineId: MACHINE, scanVersion: '0.2.0', createdAt: new Date(NOW).toISOString() } }) : json(status, { error: 'invalid-input', reason: 'invalid-summary', detail: 'The scan summary holds only the fields ScanSummary names.' });
    }
    if (opts.acceptKeyReports && method === 'POST' && url.endsWith('/cli/standing-keys/reports')) {
      return json(201, { accepted: true, report: { newKeys: 0, findings: 0 } });
    }
    return json(404, { error: 'not-found' });
  }) as typeof fetch;
  return { sent, fetchImpl };
}

async function signedScan(x: Machine, args: string[], fetchImpl: typeof fetch): Promise<{ code: number | 'usage'; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await scanMain(args, { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; }, options: x.options(), send: { fetchImpl, lock: noRefreshLock } });
  return { code, out, err };
}

it('reports a repository scan past --max-files as incomplete', async () => {
  const x = machine();
  signIn(x);
  const profile = testLocalProfile('acme', { agentId: AGENT, standingKeyScan: { maxFiles: 50, maxFileBytes: null } });
  x.write('~/.governagents/keys/local-profile.json', JSON.stringify({ fetchedAt: Date.now(), profile }), 0o600);
  for (let i = 0; i < 11; i++) x.write(`file-${i}.txt`, `Synthetic file ${i}\n`);

  const gitEnv = { HOME: x.m.home, PATH: '/usr/bin:/bin', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
  for (const args of [
    ['init', '--template='],
    ['remote', 'add', 'origin', 'https://github.com/acme/scan-fixture.git'],
    ['add', '.'],
    ['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-m', 'Scan fixture'],
  ]) {
    const result = spawnSync('git', args, { cwd: x.m.project, env: gitEnv, encoding: 'utf8' });
    expect(result.status, result.stderr).toBe(0);
  }

  const cp = controlPlane({ acceptKeyReports: true });
  const run = await signedScan(x, ['--report-keys', '--max-files', '10'], cp.fetchImpl);
  expect(run.code).toBe(0);
  expect(run.err).toContain('the repository report is incomplete, so it marks no key gone');
  expect(run.err).toContain('1 file was past the limit of 10 files (this run\'s flag; --max-files raises it)');
  const repoReports = cp.sent
    .filter((call) => call.url.endsWith('/cli/standing-keys/reports'))
    .map((call) => JSON.parse(call.body!))
    .filter((body) => body.scope.kind === 'repo');
  expect(repoReports).toEqual([expect.objectContaining({
    scope: expect.objectContaining({ ref: 'github.com/acme/scan-fixture' }),
    complete: false,
    findings: [],
  })]);
});

it('reports the keys of a machine `governagents init` set up, whose profile is in its runtime\'s own file', async () => {
  const x = machine();
  signIn(x, { runtimeAgents: { 'claude-code': AGENT } });
  x.write('~/.governagents/keys/local-profile.claude-code.json', JSON.stringify({ fetchedAt: Date.now(), profile: testLocalProfile('acme', { agentId: AGENT }) }), 0o600);
  const cp = controlPlane({ acceptKeyReports: true });
  const run = await signedScan(x, ['--report-keys'], cp.fetchImpl);
  expect(run.code).toBe(0);
  expect(run.err).not.toContain('no cached workspace profile');
  expect(cp.sent.filter((call) => call.url.endsWith('/cli/standing-keys/reports')).map((call) => JSON.parse(call.body!).scope.kind)).toContain('machine');
});

/** Every key path in a JSON value (array indexes as `[]`). */
function keyPaths(v: unknown, prefix = ''): string[] {
  if (Array.isArray(v)) return v.flatMap((e) => keyPaths(e, `${prefix}[]`));
  if (v && typeof v === 'object') return Object.entries(v).flatMap(([k, e]) => [`${prefix}${prefix ? '.' : ''}${k}`, ...keyPaths(e, `${prefix}${prefix ? '.' : ''}${k}`)]);
  return [];
}

/** The key paths a summary may have: `ScanSummary` and nothing else. */
const ALLOWED_SUMMARY_KEYS = new Set([
  'format', 'scanVersion', 'runtimes', 'credentialFiles',
  ...['runtime', 'installed', 'version', 'status', 'hooks', 'mcpServers', 'sandbox'].map((k) => `runtimes[].${k}`),
  ...['user', 'repo', 'managed'].flatMap((m) => [`runtimes[].hooks.${m}`, ...['present', 'failClosed', 'trust', 'switchedOff'].map((k) => `runtimes[].hooks.${m}.${k}`)]),
  ...CREDENTIAL_TYPES.map((t) => `credentialFiles.${t}`),
]);

describe('the signed-in summary', () => {
  it('buildScanSummary on the seeded fixture equals the golden file; the report carries it as `summary`', async () => {
    const x = await goldenMachine();
    const r = (await scan(x)).report!;
    const summary = buildScanSummary(r);
    // A deliberate change of the summary rewrites the file (and the server's schema test reads it): UPDATE_SCAN_GOLDEN=1.
    if (process.env.UPDATE_SCAN_GOLDEN === '1') writeFileSync(GOLDEN, `${JSON.stringify(summary, null, 2)}\n`);
    const golden = JSON.parse(readFileSync(GOLDEN, 'utf8')) as ScanSummary;
    expect(summary).toEqual(golden);
    expect(r.summary).toEqual(golden);
    // Only the summary's keys, and no value, fingerprint or path in it.
    for (const k of keyPaths(summary)) expect(ALLOWED_SUMMARY_KEYS.has(k)).toBe(true);
    const text = JSON.stringify(summary);
    expectNoSeededValue(x, text);
    for (const f of r.credentialFiles) for (const c of f.credentials) expect(text.includes(c.fingerprint)).toBe(false);
    expect(text).not.toContain('/');
    expect(text).not.toContain('~');
    expect(fetchCalls).toBe(0);
  });

  it('signed in: GET /cli/me and POST /cli/machines/{id}/scan to the pinned host only, with the summary and nothing else', async () => {
    const x = await goldenMachine();
    signIn(x);
    const cp = controlPlane();
    const text = await signedScan(x, [], cp.fetchImpl);
    expect(text.code).toBe(0);
    expect(text.out).toContain('Signed in to acme: after this report, only its summary is sent');
    expect(text.out).toContain('Summary sent to acme for this machine (devbox)');
    expect(text.err).toBe('');
    expect(cp.sent.map((s) => `${s.method} ${s.url}`)).toEqual([`GET ${ORIGIN}/t/acme/api/v1/cli/me`, `POST ${ORIGIN}/t/acme/api/v1/cli/machines/${MACHINE}/scan`]);
    for (const s of cp.sent) expect(s.auth).toBe('Bearer swyc_test_access_not_real');
    const body = cp.sent[1]!.body!;
    const sentSummary = JSON.parse(body) as ScanSummary;
    expect(sentSummary).toEqual(JSON.parse(readFileSync(GOLDEN, 'utf8')) as ScanSummary);
    for (const k of keyPaths(sentSummary)) expect(ALLOWED_SUMMARY_KEYS.has(k)).toBe(true);
    // The capture: no seeded value, fingerprint or path in any request (the URL holds only the machine id).
    const capture = cp.sent.map((s) => `${s.url}\n${s.body ?? ''}`).join('\n');
    expectNoSeededValue(x, capture, text.out, text.err);
    const report = (await scan(x, ['--json', '--no-send'])).report!;
    for (const f of report.credentialFiles) for (const c of f.credentials) expect(capture.includes(c.fingerprint)).toBe(false);
    expect(body).not.toContain('/');
    expect(capture).not.toContain(x.m.root);
    expect(capture).not.toContain('.aws');
    // The global fetch (which throws) was never used.
    expect(fetchCalls).toBe(0);
  });

  it('--json: stdout stays one JSON document; the status line goes to stderr', async () => {
    const x = await goldenMachine();
    signIn(x);
    const cp = controlPlane();
    const r = await signedScan(x, ['--json'], cp.fetchImpl);
    expect(r.code).toBe(0);
    const report = JSON.parse(r.out) as ScanReport;
    expect(report.sent).toBe(false);
    expect(report.summary).toEqual(JSON.parse(cp.sent[1]!.body!) as ScanSummary);
    expect(r.err).toContain('Summary sent to acme');
  });

  it('no request without a reason to send: --no-send, no hook config, another workspace, a login for another host', async () => {
    const x = await goldenMachine();
    signIn(x);
    let cp = controlPlane();
    let r = await signedScan(x, ['--no-send'], cp.fetchImpl);
    expect(r.out).toContain('nothing is sent (--no-send)');
    expect(cp.sent).toEqual([]);

    const y = await goldenMachine();
    signIn(y, { config: false });
    cp = controlPlane();
    r = await signedScan(y, [], cp.fetchImpl);
    expect(r.code).toBe(0);
    expect(r.out).toContain('nothing is sent: signed in, but this machine has no Govern Agents hook configuration');
    expect(cp.sent).toEqual([]);

    const z = await goldenMachine();
    signIn(z, { configTenant: 'other' });
    cp = controlPlane();
    r = await signedScan(z, [], cp.fetchImpl);
    expect(r.out).toContain("this machine's agents are in the workspace other, and the CLI login is for acme");
    expect(cp.sent).toEqual([]);

    // A login whose apiBase is not the host the hook is pinned to is never sent (the CLI-token client refuses).
    const w = await goldenMachine();
    signIn(w, { apiBase: 'https://elsewhere.example.test' });
    cp = controlPlane();
    r = await signedScan(w, [], cp.fetchImpl);
    expect(r.code).toBe(0);
    expect(cp.sent).toEqual([]);
    expect(r.err).toContain('the summary was not sent to acme');
    expect(r.err).toContain('this install is pinned to app.example.test');
    expect(fetchCalls).toBe(0);
  });

  it('a machine the server does not list, or a refusal: not sent, said on stderr, exit 0', async () => {
    const x = await goldenMachine();
    signIn(x);
    let cp = controlPlane({ agents: [{ id: 'agt-elsewhere', machine: { id: MACHINE, hostname: 'other' } }, { id: AGENT, machine: null }] });
    let r = await signedScan(x, [], cp.fetchImpl);
    expect(r.code).toBe(0);
    expect(cp.sent.map((s) => s.method)).toEqual(['GET']);
    expect(r.err).toContain("none of the agents this machine's hook config names is one of dev@example.test's agents with a machine in acme");
    cp = controlPlane({ scanStatus: 400 });
    r = await signedScan(x, [], cp.fetchImpl);
    expect(r.code).toBe(0);
    // A service from before the sandbox field refuses it: the same summary goes once more without it.
    expect(cp.sent.map((s) => s.method)).toEqual(['GET', 'POST', 'POST']);
    expect(cp.sent[1]!.body).toContain('"sandbox"');
    expect(cp.sent[2]!.body).toBe(JSON.stringify(JSON.parse(cp.sent[1]!.body!), (k, v) => (k === 'sandbox' ? undefined : v)));
    expect(r.err).toContain('the summary was not sent to acme');
    expect(r.err).toContain('HTTP 400');
    expect(r.out).not.toContain('Summary sent');
  });

  it('the machine is found through a runtime agent when the file\'s own agent has none', async () => {
    const x = await goldenMachine();
    signIn(x, { runtimeAgents: { cursor: 'agt-cursor-1' } });
    expect(configAgentIds({ agentId: AGENT, runtimeAgents: { cursor: { agentId: 'agt-cursor-1', keyPath: '/k' }, 'claude-code': { agentId: AGENT, keyPath: '/k' } } })).toEqual([AGENT, 'agt-cursor-1']);
    const cp = controlPlane({ agents: [{ id: AGENT, machine: null }, { id: 'agt-cursor-1', machine: { id: MACHINE, hostname: null } }] });
    const r = await signedScan(x, [], cp.fetchImpl);
    expect(cp.sent[1]!.url).toEndWith(`/cli/machines/${MACHINE}/scan`);
    expect(r.out).toContain('Summary sent to acme for this machine:');
  });

  it('versions are cut to the server\'s shape; hook files fold per install mode, the weakest state winning', () => {
    expect(summaryVersion('2.1.299')).toBe('2.1.299');
    expect(summaryVersion('2026.10.14-0f9edde')).toBe('2026.10.14-0f9edde');
    expect(summaryVersion('codex-cli 0.162.1 (/Users/dev/.local/bin/codex)')).toBe('0.162.1');
    expect(summaryVersion('/opt/tool --version')).toBeNull();
    expect(summaryVersion('latest')).toBeNull();
    expect(summaryVersion(null)).toBeNull();
    const file = (over: Partial<HookFileReport>): HookFileReport => ({ runtime: 'copilot-vscode', mode: 'user', path: '/x', present: 'absent', missingEvents: [], failClosed: 'unknown', failClosedDetail: '', trust: 'unknown', trustDetail: '', switchedOff: null, ...over });
    const report = {
      build: { version: '0.2.0', target: 'linux-x64', compiled: true },
      mcpServers: [],
      credentialFiles: [],
      runtimes: [
        { runtime: 'copilot-vscode', label: 'VS Code', installed: true, version: '1.142.0', binaries: [], apps: [], configDirs: [], writer: false, warnings: [], status: 'needs-attention', hooks: [
          file({ present: 'present', failClosed: 'yes', trust: 'trusted' }),
          file({ present: 'partial', failClosed: 'no', trust: 'by-policy', sharedWith: 'copilot-cli' }),
          file({ mode: 'repo', present: 'absent', switchedOff: 'chat.useHooks is false' }),
        ] },
        { runtime: 'cursor', label: 'Cursor', installed: false, version: null, binaries: [], apps: [], configDirs: [], writer: true, warnings: [], status: 'not-found', hooks: [file({ runtime: 'cursor' })] },
      ],
    } as unknown as Parameters<typeof buildScanSummary>[0];
    const s = buildScanSummary(report);
    expect(s.runtimes).toEqual([{ runtime: 'copilot-vscode', installed: true, version: '1.142.0', status: 'needs-attention', mcpServers: 0, hooks: {
      user: { present: 'present', failClosed: 'no', trust: 'by-policy', switchedOff: false },
      repo: { present: 'absent', failClosed: null, trust: null, switchedOff: true },
    } }]);
    expect(Object.keys(s.credentialFiles)).toEqual([...CREDENTIAL_TYPES]);
  });
});
