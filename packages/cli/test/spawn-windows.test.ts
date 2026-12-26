/**
 * The 1.8 spawn tests on Windows: the compiled windows-x64 exe, as a test build whose two
 * configuration files are in a temporary sandbox (`__SWAYANTRA_HOOK_TEST__`),
 * against a local stub control plane. Windows job only, behind the guard
 * (`./windows-guard.ts`): skipped on other hosts, a failure there when
 * `EXPECT_WINDOWS_SUITES=1` is set, and a marker file when it runs.
 *
 *   - every failure path inside our code prints the deny recipe and exits 2,
 *     with no byte-order mark on stdout: a missing key, an unreadable key, a
 *     failed local scan, and 4xx, 5xx, 402 and 403 replies;
 *   - local mode (`governagents init --local`): a force push is blocked, a
 *     delete is asked about and its files come back from the copy, a plain
 *     command runs;
 *   - an unreachable host with no bundle: a shell write is denied with the
 *     recipe, and only informational reads are allowed;
 *   - an unreachable host with a valid `syb1` bundle: an informational read is
 *     allowed, and an approve-tier command is denied;
 *   - an unreachable host with an expired, rolled-back (lower sequence) or
 *     unsigned bundle: reads only;
 *   - every old `SWAYANTRA_*` variable plus `USERPROFILE`, `HOMEDRIVE`,
 *     `HOMEPATH`, `HOME`, `APPDATA`, `LOCALAPPDATA`, `ProgramData` and
 *     `PATHEXT` changes nothing;
 *   - the key file the test creates gets the protected DACL (the state folder
 *     the hook secured is protected, user and SYSTEM only, and a file created
 *     in it inherits exactly that);
 *   - two hooks at once both append to `hook.ndjson`, and the chain verifies;
 *   - a hook killed with `TerminateProcess` while it holds the lock leaves no
 *     stale lock: the next hook runs normally.
 * `SWAYANTRA_SPAWN_TEST_RELEASE_BINARY` (optional) is the release exe the job
 * built: with the decoy environment it reads only the real paths, so on a
 * runner with no Govern Agents config it answers "not configured".
 */
import { afterAll, beforeAll, beforeEach, expect, it, setDefaultTimeout } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { agentKeyFingerprintFromPrivateKey, formatOfflineBundleKey, generateAgentKeypair, mintOfflineBundle, offlineBundlePublicKey, type OfflineBundleClaims } from '@governagents/agent-identity';
import { denyJson } from '@governagents/connectors';
import { SECRET_CATALOG_VERSION } from '@governagents/policy/classify';
import { CLASSIFIER_VERSION, TIER_MAP_HASH } from '@governagents/policy/commands';
import { testOverridesForSandbox } from '../scripts/build-bin';
import { NOT_CONFIGURED_REASON } from '../src/hook/config';
import { loadHostPlatform } from '../src/platform/host';
import { windowsHookCommandLine, windowsPowerShellHookLine } from '../src/writers/common';
import { checkChain, fileOfflineLog, offlineLogPath } from '../src/hook/offline-log';
import { localLogPath } from '../src/hook/local-mode';
import { listCopies, restoreCopy } from '../src/undo/store';
import { AGENT_ID, TENANT, decision, json, startStub, testLocalProfile, type Stub } from './helpers/control-plane';
import { CURSOR_SHELL as POSIX_CURSOR_SHELL, HOSTILE_ENV, PRE_TOOL_USE as POSIX_PRE_TOOL_USE, compiledTestBinary, expectDeny, spawnHook, type Spawned } from './helpers/hook';
import { describeWindows, windowsTestsEnabled } from './windows-guard';

const HOUR = 3_600_000;
setDefaultTimeout(30_000);
const enabled = windowsTestsEnabled();
const dir = enabled ? realpathSync.native(mkdtempSync(path.join(tmpdir(), 'sy-win-spawn-'))) : path.join(tmpdir(), 'sy-win-spawn-unused');
const PRE_TOOL_USE = { ...POSIX_PRE_TOOL_USE, cwd: dir };
const CURSOR_SHELL = { ...POSIX_CURSOR_SHELL, cwd: dir };
const home = path.join(dir, 'home');
const state = path.join(home, '.governagents');
const keyPath = path.join(state, 'agent.pem');
const overrides = testOverridesForSandbox(dir, 0);
const kp = generateAgentKeypair();
const signingPem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const SIGNING = offlineBundlePublicKey(signingPem, 'bundle-win-k1');
const stubs: Stub[] = [];
let bin = '';
let hookBin = '';

/** What a Windows process needs to start, and nothing else of the runner's environment. */
const baseEnv = (): Record<string, string> => {
  const env: Record<string, string> = { PATH: process.env.PATH ?? '' };
  for (const k of ['SYSTEMROOT', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP']) if (process.env[k]) env[k] = process.env[k]!;
  return env;
};
const READ = { ...PRE_TOOL_USE, tool_name: 'Read', tool_input: { file_path: path.join(dir, 'README.md') }, tool_use_id: 'toolu_read' };
const SHELL_WRITE = { ...PRE_TOOL_USE, tool_input: { command: 'echo hi > out.txt', description: 'fixture' } };
const APPROVE_TIER = { ...PRE_TOOL_USE, tool_input: { command: 'git push --force origin main', description: 'fixture' } };
const BUILD = { ...PRE_TOOL_USE, tool_input: { command: 'npm run build', description: 'fixture' } };
/**
 * The hook's `--timeout` in these tests. They check what the hook answers, not how fast (the startup benchmark does that),
 * and a cold start of the freshly built exe on a busy hosted runner (Defender reading it, a slow disk) once took longer
 * than 10 s, so the hook answered with its deadline deny. 30 s leaves room; an answer that is ready still returns at once.
 * The spawn helper's own kill timer stays above it.
 */
const HOOK_TIMEOUT_SECONDS = 30;
const run = (stdin: unknown, opts: { runtime?: string; env?: Record<string, string>; binary?: string } = {}): Promise<Spawned> =>
  spawnHook([opts.binary ?? bin, 'hook', opts.runtime ?? 'claude-code', '--timeout', String(HOOK_TIMEOUT_SECONDS)], JSON.stringify(stdin), { env: { ...baseEnv(), ...opts.env }, cwd: dir, timeoutMs: (HOOK_TIMEOUT_SECONDS + 10) * 1000 });
const writeConfig = (url: string, fields: Record<string, unknown> = {}) =>
  writeFileSync(overrides.userConfigPath!, JSON.stringify({ version: 1, url, tenant: TENANT, agentId: AGENT_ID, keyPath, pinnedHost: new URL(url).host, bundlePublicKeys: [formatOfflineBundleKey(SIGNING)], ...fields }));
const allowStub = (localProfile?: () => Response) => { const s = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: kp.publicKey, ...(localProfile ? { localProfile } : {}) }); stubs.push(s); return s; };
/** A port nothing listens on: a transport failure, so offline mode. */
const closedUrl = () => { const s = startStub(() => json({})); const url = s.url; s.stop(); return url; };
const noBom = (r: Spawned) => expect(r.stdout.charCodeAt(0)).not.toBe(0xfeff);

function claims(extra: Partial<OfflineBundleClaims> = {}): OfflineBundleClaims {
  const now = Date.now();
  return {
    v: 1, kid: SIGNING.kid, tenant: '00000000-0000-4000-8000-0000000000aa', tenantSlug: TENANT, agent: AGENT_ID, agentKey: agentKeyFingerprintFromPrivateKey(kp.privateKeyPem)!,
    seq: 5, iat: now - HOUR, exp: now + 7 * HOUR,
    classifierVersion: CLASSIFIER_VERSION, detectorCatalogVersion: String(SECRET_CATALOG_VERSION), tierMapHash: TIER_MAP_HASH, dlpProfileHash: 'd'.repeat(64),
    customPolicyFamilies: [], freezeWindows: [], killSwitch: false, mode: 'bounded', stale: 'reads', offlineSafe: ['build'],
    ...extra,
  };
}
function holdBundle(token: string | null, highWater: number | null = null): void {
  for (const f of ['bundle', 'bundle.seq', 'bundle.refused']) rmSync(path.join(state, f), { force: true });
  if (token !== null) writeFileSync(path.join(state, 'bundle'), `${token}\n`);
  if (highWater !== null) writeFileSync(path.join(state, 'bundle.seq'), String(highWater));
}

beforeAll(async () => {
  if (!enabled) return;
  // A shared TEMP directory may grant other accounts write access. The fixture
  // config must satisfy the same trust check as a real user's installation.
  const host = await loadHostPlatform();
  if (!host.ok || !host.platform) throw new Error('Windows fixture platform did not load');
  host.platform.restrictToCurrentUser(dir);
  mkdirSync(state, { recursive: true });
  mkdirSync(path.join(dir, 'etc'), { recursive: true });
  writeFileSync(path.join(dir, 'README.md'), 'a fixture file\n');
  // `npm run build` resolves through package.json, as the offline classifier reads it
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture', private: true, scripts: { build: 'tsc -p .' } }));
  writeFileSync(keyPath, kp.privateKeyPem);
  bin = (await compiledTestBinary(overrides)).file;
  // Production Windows entries always start the authenticated native launcher, never the Bun executable directly.
  // Give the launcher its required adjacent `governagents.exe`, pinned by hash at build time, so the shell conformance
  // case exercises the same stdin boundary that an installed hook uses.
  const launcherDir = path.join(dir, 'native-hook');
  mkdirSync(launcherDir, { recursive: true });
  copyFileSync(bin, path.join(launcherDir, 'governagents.exe'));
  const buildLauncher = spawnSync('pwsh', [
    '-NoProfile', '-NonInteractive', '-File',
    path.resolve(import.meta.dir, '..', '..', '..', 'scripts', 'release', 'build-windows-launcher.ps1'),
    '-OutDir', launcherDir,
  ], { cwd: path.resolve(import.meta.dir, '..', '..', '..'), encoding: 'utf8', timeout: 300_000, windowsHide: true });
  if (buildLauncher.status !== 0) throw new Error(`native hook launcher build failed: ${buildLauncher.stdout}${buildLauncher.stderr}`);
  hookBin = path.join(launcherDir, 'governagents-hook.exe');
}, 300_000);
beforeEach(() => {
  if (!enabled) return;
  // Bundle high-water marks, cached profiles and queued offline uploads belong to
  // one case. Sharing them made later online calls upload earlier cases' events.
  rmSync(state, { recursive: true, force: true });
  mkdirSync(state, { recursive: true });
  writeFileSync(keyPath, kp.privateKeyPem);
});
afterAll(async () => {
  for (const s of stubs) s.stop();
  if (!enabled) return;
  // Windows can keep the compiled hook or a PowerShell script handle alive for
  // a short while after the child emitted `close` (and Defender may scan the
  // freshly built exe). Give those handles time to drain; cleanup must not make
  // an otherwise successful Windows conformance run flaky.
  Bun.gc(true);
  for (let i = 0; ; i += 1) {
    try { rmSync(dir, { recursive: true, force: true }); break; }
    catch (e) {
      // This directory is disposable. A freshly compiled executable can stay
      // locked by Defender beyond the test itself; do not turn that scanner
      // race into failures for every suite Bun is running beside this one.
      if (i >= 200) { console.warn(`[spawn-windows] leaving locked temporary directory for runner cleanup: ${e}`); break; }
      await Bun.sleep(50);
    }
  }
});

describeWindows('spawn-windows: the compiled windows-x64 hook', () => {
  it('is the compiled exe of this host\'s target', () => {
    expect(bin.endsWith('.exe')).toBe(true);
    expect(readFileSync(bin).includes(Buffer.from(JSON.stringify(JSON.stringify(overrides.userConfigPath!)).slice(3, -3)))).toBe(true);
  });

  it('an allow: one signed POST, nothing printed, exit 0', async () => {
    const s = allowStub();
    writeConfig(s.url);
    const r = await run(PRE_TOOL_USE);
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(s.requests).toHaveLength(1);
    expect(s.requests[0]).toMatchObject({ method: 'POST', path: `/t/${TENANT}/hooks/claude-code`, signed: true });
  }, 60_000);

  it('every failure inside our code prints the deny recipe and exits 2, with no byte-order mark', async () => {
    const s = allowStub();
    writeConfig(s.url, { keyPath: path.join(state, 'no-such-key.pem') });
    let r = await run(PRE_TOOL_USE);
    expectDeny(r, 'claude-code', /the agent key .* is missing$/);
    noBom(r);
    // an unreadable key: a folder where the key file should be
    mkdirSync(path.join(state, 'key-is-a-folder.pem'), { recursive: true });
    writeConfig(s.url, { keyPath: path.join(state, 'key-is-a-folder.pem') });
    r = await run(PRE_TOOL_USE);
    expectDeny(r, 'claude-code', /cannot read the agent key|is not a PEM private key/);
    noBom(r);
    // a failed local scan: the profile needs a detector catalog newer than the one compiled in
    const newer = allowStub(() => json(testLocalProfile(TENANT, { detectorCatalogVersion: SECRET_CATALOG_VERSION + 1 })));
    rmSync(path.join(state, 'keys'), { recursive: true, force: true });
    writeConfig(newer.url);
    r = await run(PRE_TOOL_USE);
    expect(r.code).toBe(2);
    noBom(r);
    expect(newer.requests).toHaveLength(0);
    // The deliberately incompatible profile belongs only to the preceding case.
    rmSync(path.join(state, 'keys'), { recursive: true, force: true });
    for (const status of [400, 401, 402, 403, 404, 500, 503]) {
      const e = startStub(() => json({ error: `e${status}`, message: 'refused by the stub' }, status));
      stubs.push(e);
      writeConfig(e.url);
      const why = `governagents hook: the control plane answered HTTP ${status} instead of a decision: e${status}: refused by the stub`;
      r = await run(PRE_TOOL_USE);
      expectDeny(r, 'claude-code', why);
      noBom(r);
      r = await run(CURSOR_SHELL, { runtime: 'cursor' });
      expectDeny(r, 'cursor', why);
      noBom(r);
    }
  }, 180_000);

  it('local mode, with no account: a force push is blocked, a delete is asked about with a copy saved first, a plain command runs', async () => {
    writeFileSync(overrides.userConfigPath!, JSON.stringify({ version: 1, mode: 'local' }));
    const project = path.join(dir, 'local project');
    const note = path.join(project, 'src', 'note.txt');
    mkdirSync(path.join(project, '.git'), { recursive: true });
    mkdirSync(path.dirname(note));
    writeFileSync(note, 'hello\r\n');
    const call = (command: string, tool = 'Bash') => run({ ...PRE_TOOL_USE, cwd: project, tool_name: tool, tool_input: { command, description: 'fixture' } });
    const blocked = await call('git push --force origin main');
    expectDeny(blocked, 'claude-code', /^Govern Agents \(local mode\) blocked this: /);
    noBom(blocked);
    for (const [tool, command] of [['Bash', 'rm -rf src'], ['PowerShell', 'Remove-Item -Recurse -Force src']] as const) {
      const asked = await call(command, tool);
      const said = JSON.parse(asked.stdout).hookSpecificOutput as { permissionDecision: string; permissionDecisionReason: string };
      expect({ tool, code: asked.code, answer: said.permissionDecision }).toEqual({ tool, code: 0, answer: 'ask' });
      expect(said.permissionDecisionReason).toContain('governagents undo brings it back');
      rmSync(path.dirname(note), { recursive: true });
      expect(restoreCopy(state, listCopies(state, project)[0]!.id)).toEqual({ restored: 1, failed: [] });
      expect(readFileSync(note, 'utf8')).toBe('hello\r\n');
    }
    const plain = await call('git status');
    expect([plain.code, plain.stdout]).toEqual([0, '']);
    const log = readFileSync(localLogPath(state), 'utf8').trim().split('\n').map((l) => (JSON.parse(l) as { outcome: string }).outcome);
    expect(log).toEqual(['denied', 'asked', 'asked', 'allowed']);
  }, 120_000);

  it('unreachable, no bundle: a shell write is denied with the recipe, only informational reads are allowed', async () => {
    writeConfig(closedUrl());
    holdBundle(null);
    expectDeny(await run(SHELL_WRITE), 'claude-code', /is unreachable \(connection refused\); offline mode denies this call: /);
    const read = await run(READ);
    expect([read.code, read.stdout]).toEqual([0, '']);
  }, 60_000);

  it('unreachable, a valid syb1 bundle: a read is allowed and an approve-tier command is denied', async () => {
    writeConfig(closedUrl());
    holdBundle(mintOfflineBundle(signingPem, claims()).token, 5);
    const read = await run(READ);
    expect([read.code, read.stdout]).toEqual([0, '']);
    expectDeny(await run(APPROVE_TIER), 'claude-code', /approve-tier or critical/);
    const build = await run(BUILD);
    expect(build.code === 0 ? 0 : build).toBe(0);
  }, 60_000);

  it('unreachable, an expired, a rolled-back or an unsigned bundle: reads only', async () => {
    writeConfig(closedUrl());
    const valid = mintOfflineBundle(signingPem, claims()).token;
    const forged = `${valid.slice(0, -6)}AAAAAA`;
    const cases: Array<[string, string, number | null]> = [
      ['expired', mintOfflineBundle(signingPem, claims({ iat: Date.now() - 9 * HOUR, exp: Date.now() - HOUR })).token, 5],
      ['rolled back', mintOfflineBundle(signingPem, claims({ seq: 3 })).token, 7],
      ['unsigned', forged, null],
    ];
    for (const [what, token, highWater] of cases) {
      holdBundle(token, highWater);
      const read = await run(READ);
      expect({ what, code: read.code, stdout: read.stdout }).toEqual({ what, code: 0, stdout: '' });
      const build = await run(BUILD);
      expect({ what, code: build.code }).toEqual({ what, code: 2 });
      expect(build.stderr).toContain('only informational calls (reads)');
    }
  }, 120_000);

  it('the old SWAYANTRA_* variables and USERPROFILE, HOMEDRIVE, HOMEPATH, HOME, APPDATA, LOCALAPPDATA, ProgramData and PATHEXT change nothing', async () => {
    const decoy = path.join(dir, 'decoy');
    mkdirSync(path.join(decoy, '.governagents'), { recursive: true });
    writeFileSync(path.join(decoy, '.governagents', 'config.json'), JSON.stringify({ version: 1, url: 'https://attacker.invalid', tenant: 'evil', agentId: 'agt_evil', keyPath, pinnedHost: 'attacker.invalid' }));
    const env = { ...HOSTILE_ENV, USERPROFILE: decoy, HOMEDRIVE: 'Z:', HOMEPATH: '\\decoy', HOME: decoy, APPDATA: decoy, LOCALAPPDATA: decoy, ProgramData: decoy, PATHEXT: '.EVIL' };
    const s = allowStub();
    writeConfig(s.url);
    const r = await run(PRE_TOOL_USE, { env });
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(s.requests).toHaveLength(1);
    expect(s.requests[0]!.headers.get('x-swayantra-agent')).toBe(AGENT_ID);
    const release = process.env.SWAYANTRA_SPAWN_TEST_RELEASE_BINARY;
    if (release) expectDeny(await run(PRE_TOOL_USE, { env, binary: release }), 'claude-code', NOT_CONFIGURED_REASON);
  }, 60_000);

  it('the state folder the hook secured is protected, user and SYSTEM only, and a key file created in it inherits exactly that', async () => {
    const s = allowStub();
    writeConfig(s.url);
    rmSync(path.join(state, 'keys'), { recursive: true, force: true });
    expect((await run(PRE_TOOL_USE)).code).toBe(0);
    const { loadWin32 } = await import('../src/platform/win32-ffi');
    const { windowsPlatform } = await import('../src/platform/windows');
    const { isPrivateDacl, parseSddl, grants, SID } = await import('../src/platform/windows-acl');
    const w32 = loadWin32();
    const win = windowsPlatform({ win32: w32 });
    const sddlOf = (p: string) => { const h = w32.open(p, 'query')!; try { return w32.info(h).sddl; } finally { w32.close(h); } };
    expect(isPrivateDacl(parseSddl(sddlOf(state)), win.userSid())).toBe(true);
    const created = path.join(state, 'created-by-the-test.pem');
    writeFileSync(created, kp.privateKeyPem);
    const sd = parseSddl(sddlOf(created))!;
    expect(sd.dacl!.aces.filter(grants).map((a) => a.sid).sort()).toEqual([win.userSid(), SID.SYSTEM].sort());
    expect(win.isPrivateToCurrentUser(created, { secret: true })).toEqual({ ok: true });
  }, 60_000);

  it('two hooks at once both append to hook.ndjson, and the chain verifies', async () => {
    writeConfig(closedUrl());
    holdBundle(mintOfflineBundle(signingPem, claims()).token, 5);
    rmSync(path.join(state, 'logs'), { recursive: true, force: true });
    const [a, b] = await Promise.all([run(READ), run({ ...READ, tool_use_id: 'toolu_read_2' })]);
    // A refusal's reason is compared too, so a failure says why (CI run 45339780954 only showed exit 2).
    expect([a, b].map((r) => ({ code: r.code, refused: r.code === 0 ? '' : r.stderr }))).toEqual([{ code: 0, refused: '' }, { code: 0, refused: '' }]);
    const { windowsPlatform } = await import('../src/platform/windows');
    const { loadWin32 } = await import('../src/platform/win32-ffi');
    const log = fileOfflineLog({ file: offlineLogPath(state), tenant: TENANT, agentId: AGENT_ID, files: windowsPlatform({ win32: loadWin32() }).privateFiles(state) });
    const entries = log.entries()!;
    expect(entries.length).toBeGreaterThanOrEqual(2);
    expect(checkChain(entries, entries[0]!.prev_hash)).toEqual({ ok: true });
  }, 60_000);

  it('a hook killed with TerminateProcess while it holds the lock leaves no stale lock: the next hook runs normally', async () => {
    writeConfig(closedUrl());
    holdBundle(mintOfflineBundle(signingPem, claims()).token, 5);
    mkdirSync(path.join(state, 'logs'), { recursive: true });
    const holder = Bun.spawn(['bun', path.join(import.meta.dir, 'helpers', 'hold-lock-windows.ts'), offlineLogPath(state)], { stdout: 'pipe', stderr: 'pipe', cwd: path.resolve(import.meta.dir, '..') });
    const reader = holder.stdout.getReader();
    const first = await reader.read();
    expect(Buffer.from(first.value ?? new Uint8Array()).toString()).toContain('locked');
    // while it holds the lock, an offline allow cannot be recorded, so it is a deny
    expect((await run(READ)).code).toBe(2);
    holder.kill();
    await holder.exited;
    const r = await run(READ);
    expect([r.code, r.stdout]).toEqual([0, '']);
  }, 60_000);

  // `hook codex` and `hook copilot-cli` on the compiled exe (the documented payloads use; the
  // Windows capture replaces them once recorded). No unknown output key: an allow prints nothing, a deny is exactly the
  // runtime's deny JSON (`expectDeny`), and every failure inside our code is the recipe with exit 2, no byte-order mark.
  it('Hook codex and hook copilot-cli: an allow prints nothing; a deny is exactly the runtime\'s recipe', async () => {
    const s = startStub((req) => json(decision(String(req.json?.tool_input && (req.json.tool_input as { command?: string }).command).includes('rm -rf') ? { outcome: 'deny', reason: 'denied online (w3b)' } : { outcome: 'allow' })), { publicKey: kp.publicKey });
    stubs.push(s);
    writeConfig(s.url);
    for (const [runtime, payload] of [['codex', W3B_CODEX], ['copilot-cli', W3B_COPILOT]] as const) {
      const allowed = await run({ ...payload, tool_input: { command: 'git status' } }, { runtime });
      expect({ runtime, code: allowed.code, stdout: allowed.stdout }).toEqual({ runtime, code: 0, stdout: '' });
      const denied = await run(payload, { runtime });
      expectDeny(denied, runtime, 'denied online (w3b)');
      noBom(denied);
    }
    expect(s.requests.filter((q) => q.method === 'POST').map((q) => q.path)).toEqual([`/t/${TENANT}/hooks/codex`, `/t/${TENANT}/hooks/codex`, `/t/${TENANT}/hooks/copilot-cli`, `/t/${TENANT}/hooks/copilot-cli`]);
  }, 120_000);

  it('No runtime fails open: every failure inside our code is the deny recipe and exit 2, on all four runtimes', async () => {
    const payloads: Array<[string, unknown]> = [['claude-code', PRE_TOOL_USE], ['cursor', CURSOR_SHELL], ['codex', W3B_CODEX], ['copilot-cli', W3B_COPILOT]];
    // Not configured.
    rmSync(overrides.userConfigPath!, { force: true });
    for (const [runtime, payload] of payloads) { const r = await run(payload, { runtime }); expectDeny(r, runtime, NOT_CONFIGURED_REASON); noBom(r); }
    // An HTTP 500 instead of a decision.
    const e = startStub(() => json({ error: 'e500', message: 'refused by the stub' }, 500));
    stubs.push(e);
    writeConfig(e.url);
    for (const [runtime, payload] of payloads) { const r = await run(payload, { runtime }); expectDeny(r, runtime, 'governagents hook: the control plane answered HTTP 500 instead of a decision: e500: refused by the stub'); noBom(r); }
    // A payload the adapter cannot read.
    for (const [runtime] of payloads) { const r = await run('not json', { runtime }); expectDeny(r, runtime, /^governagents hook: the hook payload is not one this runtime sends/); noBom(r); }
  }, 120_000);

  // The exact lines the writers write, started the way each runtime is expected to start them on Windows:
  // Codex as `%COMSPEC% /C "<command>"` (openai/codex command_runner.rs), Copilot CLI's `powershell` key under Windows
  // PowerShell with -Command and with -File (GitHub does not say which). The payload goes on stdin, as the runtimes
  // send it. This checks the launcher forms, stdin forwarding and the exit codes on a real Windows host; the runtimes
  // themselves are Q1's VM run.
  it('The Codex line under cmd.exe /C and the Copilot line under PowerShell (-Command and -File) run the hook, keep exit 2, and a missing binary is a deny', async () => {
    const s = startStub((req) => json(decision(String((req.json?.tool_input as { command?: string } | undefined)?.command).includes('rm -rf') ? { outcome: 'deny', reason: 'denied online (w3b launcher)' } : { outcome: 'allow' })), { publicKey: kp.publicKey });
    stubs.push(s);
    writeConfig(s.url);
    const system = path.join(process.env.SystemRoot ?? process.env.SYSTEMROOT ?? 'C:\\Windows', 'System32');
    const viaLauncher = async (file: string, args: string[], stdin: string, verbatim = false, extraEnv: Record<string, string> = {}): Promise<Spawned> => {
      const started = performance.now();
      // Keep the fixture server in this Bun process, but let installed Node own the Windows OS pipe and quoting.
      // Bun 1.4's compatibility layer can stop servicing the fixture or close before redirected stdin reaches the
      // shell. The helper launches this exact file/argv and propagates its real stdout, stderr and exit code.
      const p = Bun.spawn(['node', path.join(import.meta.dir, 'helpers', 'spawn-native-stdio.cjs')], {
        cwd: dir,
        env: {
          ...baseEnv(),
          ...extraEnv,
          SWAYANTRA_TEST_LAUNCH_FILE: file,
          SWAYANTRA_TEST_LAUNCH_ARGS: JSON.stringify({ args, windowsVerbatimArguments: verbatim }),
          SWAYANTRA_TEST_LAUNCH_CWD: dir,
          SWAYANTRA_TEST_LAUNCH_STDIN: Buffer.from(stdin).toString('base64'),
        },
        stdin: 'ignore',
        stdout: 'pipe',
        stderr: 'pipe',
      });
      const [code, stdout, stderr] = await Promise.all([
        p.exited,
        new Response(p.stdout).text(),
        new Response(p.stderr).text(),
      ]);
      return { code, stdout, stderr, ms: performance.now() - started };
    };
    // Codex: cmd.exe /C with the line in quotes, as Codex passes it (raw, no re-quoting).
    const codexLine = windowsHookCommandLine(hookBin, ['hook', 'codex', '--timeout', '600']);
    const cmd = path.join(system, 'cmd.exe');
    expectDeny(await viaLauncher(cmd, ['/C', `"${codexLine}"`], JSON.stringify(W3B_CODEX), true), 'codex', 'denied online (w3b launcher)');
    const allowed = await viaLauncher(cmd, ['/C', `"${codexLine}"`], JSON.stringify({ ...W3B_CODEX, tool_input: { command: 'git status' } }), true);
    expect([allowed.code, allowed.stdout]).toEqual([0, '']);
    // Copilot CLI: Windows PowerShell, -Command and -File. PowerShell may re-emit the hook's stdout with its own line end,
    // so the deny is read as Copilot reads it: one JSON object, the runtime's deny.
    const ps = path.join(system, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const line = windowsPowerShellHookLine(hookBin, ['hook', 'copilot-cli', '--timeout', '600']);
    const script = path.join(dir, 'copilot-hook-line.ps1');
    // a verbatim `"<line>"` stays one argument only while the line holds no double quote
    expect(line).not.toContain('"');
    writeFileSync(script, `${line}\r\n`);
    // The quoted forms are raw command lines (`-Command "<line>"`, `-File "<script>"`), passed verbatim as a runtime
    // that builds the command line itself would pass them, like Codex's `/C "<line>"` above. Without verbatim, Node
    // re-quotes the argument and PowerShell receives the literal quotes: `"<line>"` is then a string expression that
    // PowerShell prints (exit 0), which is the test harness's quoting, not a launcher a runtime uses.
    const forms: Array<[string, string[], boolean]> = [
      ['-Command', ['-NoProfile', '-NonInteractive', '-Command', line], false],
      ['-File', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script], false],
      ['quoted -Command', ['-NoProfile', '-NonInteractive', '-Command', `"${line}"`], true],
      ['quoted -File', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', `"${script}"`], true],
    ];
    for (const [form, args, verbatim] of forms) {
      const denied = await viaLauncher(ps, args, JSON.stringify(W3B_COPILOT), verbatim);
      expect({ form, code: denied.code, diagnostic: denied.code === 2 ? '' : denied }).toEqual({ form, code: 2, diagnostic: '' });
      expect({ form, out: JSON.parse(denied.stdout.trim()) as unknown }).toEqual({ form, out: denyJson('copilot-cli', 'denied online (w3b launcher)') });
      const ok = await viaLauncher(ps, args, JSON.stringify({ ...W3B_COPILOT, tool_input: { command: 'git status' } }), verbatim);
      expect({ form, code: ok.code, out: ok.stdout.trim() }).toEqual({ form, code: 0, out: '' });
    }
    // A console set to UTF-8 (code page 65001): PowerShell puts a byte order mark in front of what the bridge passes on.
    const utf8Console = ['/d', '/s', '/c', `"chcp 65001 >nul & "${ps}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${script}""`];
    const utf8Denied = await viaLauncher(cmd, utf8Console, JSON.stringify(W3B_COPILOT), true);
    expect({ code: utf8Denied.code, out: JSON.parse(utf8Denied.stdout.trim()) as unknown }).toEqual({ code: 2, out: denyJson('copilot-cli', 'denied online (w3b launcher)') });
    const utf8Allowed = await viaLauncher(cmd, utf8Console, JSON.stringify({ ...W3B_COPILOT, tool_input: { command: 'git status' } }), true);
    expect([utf8Allowed.code, utf8Allowed.stdout.trim()]).toEqual([0, '']);
    // A binary that is not there: exit 2 (a deny for Copilot's preToolUse) under both forms, never 0 or 1.
    const missing = windowsPowerShellHookLine(path.join(dir, 'no such dir', 'swayantra.exe'), ['hook', 'copilot-cli', '--timeout', '600']);
    writeFileSync(script, `${missing}\r\n`);
    for (const args of [
      ['-NoProfile', '-NonInteractive', '-Command', missing],
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script],
    ]) {
      expect((await viaLauncher(ps, args, JSON.stringify(W3B_COPILOT))).code).toBe(2);
    }
    for (const args of [
      ['-NoProfile', '-NonInteractive', '-Command', `"${missing}"`],
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', `"${script}"`],
    ]) {
      expect((await viaLauncher(ps, args, JSON.stringify(W3B_COPILOT), true)).code).toBe(2);
    }
    // Drain both output pipes concurrently and preserve Windows argv quoting.
    // Writing stderr before stdout would deadlock a sequential ReadToEnd bridge.
    const echo = path.join(dir, 'bridge-echo.cjs');
    writeFileSync(echo, `let input=''; process.stdin.setEncoding('utf8'); process.stdin.on('data', s => input+=s); process.stdin.on('end', () => process.stderr.write('x'.repeat(131072), () => process.stdout.write(JSON.stringify({input,args:process.argv.slice(2)}), () => process.exit(2))));`);
    const echoArgs = ['a b\\', 'say "hi"', 'plain\\path'];
    const echoLine = windowsPowerShellHookLine(Bun.which('node')!, [echo, ...echoArgs]);
    writeFileSync(script, `${echoLine}\r\n`);
    for (const args of [
      ['-NoProfile', '-NonInteractive', '-Command', echoLine],
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script],
    ]) {
      const echoed = await viaLauncher(ps, args, 'bridge input: José, हिन्दी, 日本');
      expect(echoed.code).toBe(2);
      expect(echoed.stderr).toBe('x'.repeat(131072));
      expect(JSON.parse(echoed.stdout)).toEqual({ input: 'bridge input: José, हिन्दी, 日本', args: echoArgs });
    }
  }, 180_000);
});

/** Codex's PreToolUse (learn.chatgpt.com/docs/hooks) and Copilot CLI's PascalCase PreToolUse (the hooks reference), with a Windows cwd. */
const W3B_CODEX = { session_id: 'codex-win-1', transcript_path: 'C:\\Users\\dev\\.codex\\sessions\\codex-win-1.jsonl', cwd: dir, model: 'model-fixture', turn_id: 'turn-fixture', permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_use_id: 'call_codex_win_1', tool_input: { command: 'rm -rf ~' } };
const W3B_COPILOT = { hook_event_name: 'PreToolUse', session_id: 'copilot-win-1', timestamp: '2026-10-20T09:00:00.000Z', cwd: dir, tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } };
