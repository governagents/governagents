/**
 * Fail closed inside our own code, on the
 * compiled binary: the host target built by `scripts/build-bin.ts`, as a
 * test build whose two configuration files are in a temporary sandbox
 * (`__SWAYANTRA_HOOK_TEST__`; the managed file's owner is the test user, so
 * its permission checks can run without root). Every failure path prints the
 * §3 recipe: exactly one JSON object on stdout (the runtime's deny), the
 * reason on stderr, exit 2:
 *
 *   a missing key file, an unreadable key, a signing error, a DNS failure,
 *   TCP refused, a TLS failure (a self-signed stub), a timeout (the stub
 *   sleeps past the deadline), HTTP 400, 401, 402, 403, 404, 500 and 503, a
 *   non-JSON 200, a host that is not pinned, a group-writable managed file.
 *
 * Every old environment variable set to a hostile value changes nothing, nor
 * do `HOME` and `USER` (the account comes from the account database), nor
 * `NODE_TLS_REJECT_UNAUTHORIZED` and `NODE_EXTRA_CA_CERTS`, nor the proxy
 * variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`, in both
 * cases) pointing at a dead proxy: the call still gets the online answer
 * (review fix: Bun's `fetch` would have honoured them and gone offline). And
 * the binary does the real thing: an allow, and an approval round trip, whose
 * Claude Code allow is printed only by a pinned hook (a managed config, or a
 * build pinned to the configured origin and tenant).
 *
 * Each old
 * variable also has a case of its own, so a missing one fails CI by name
 * (`packages/mcp-gateway/test/phase1-coverage.test.ts` checks the list). CI's
 * `hook-binary` job runs this file against the `bun-linux-x64` artefacts it
 * built, not a binary the test compiles: `SWAYANTRA_SPAWN_TEST_BINARY` is the
 * `-test` artefact built with `scripts/build-bin.ts --test-overrides-sandbox
 * $SWAYANTRA_SPAWN_TEST_SANDBOX` (this file's sandbox is then that
 * directory), and `SWAYANTRA_SPAWN_TEST_RELEASE_BINARY` is the release
 * artefact itself, which reads only the real paths: on a runner with no
 * Govern Agents config, no variable and no planted HOME makes it send anything.
 * Without them (a developer's machine, the main test job) the test compiles
 * the host target as before and the release case is skipped.
 *
 * The last block runs every failure path above for every
 * runtime in `HOOK_RUNTIMES`, which is `HOOK_ADAPTER_RUNTIMES` from
 * `@governagents/connectors/hooks` (one list for the hook, the hook route and
 * the equivalence tests), and fails when a runtime joins the list without a
 * payload here.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { claudeCodeAllowJson, HOOK_ADAPTER_RUNTIMES } from '@governagents/connectors/hooks';
import { MANAGED_CONFIG_PATH, NOT_CONFIGURED_REASON, userConfigFile, currentAccount } from '../src/hook/config';
import { approvedAllowReason, HOOK_RUNTIMES, UNPINNED_NOTE, type HookRuntime } from '../src/hook/main';
import { buildTarget, hostTarget } from '../scripts/build-bin';
import { AGENT_ID, TENANT, approvalStatus, decision, hookSandbox, json, selfSignedCert, startStub, type Stub, type StubRequest } from './helpers/control-plane';
import { CURSOR_SHELL, HOSTILE_ENV, PRE_TOOL_USE, compiledTestBinary, expectDeny, sourceHook, spawnHook, type Spawned } from './helpers/hook';

/** 1.8: the prebuilt artefacts CI hands this file (see the header). */
const ARTEFACT = process.env.SWAYANTRA_SPAWN_TEST_BINARY ?? '';
const ARTEFACT_SANDBOX = process.env.SWAYANTRA_SPAWN_TEST_SANDBOX ?? '';
const RELEASE_ARTEFACT = process.env.SWAYANTRA_SPAWN_TEST_RELEASE_BINARY ?? '';
if (Boolean(ARTEFACT) !== Boolean(ARTEFACT_SANDBOX)) throw new Error('SWAYANTRA_SPAWN_TEST_BINARY and SWAYANTRA_SPAWN_TEST_SANDBOX go together');
const sandbox = hookSandbox(ARTEFACT_SANDBOX || undefined);
const APPROVAL = '2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a';
let bin = '';
const stubs: Stub[] = [];
const allowStub = () => {
  const s = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: sandbox.publicKey });
  stubs.push(s);
  return s;
};
const run = (stdin: unknown = PRE_TOOL_USE, opts: { runtime?: string; timeout?: string; env?: Record<string, string>; binary?: string } = {}): Promise<Spawned> =>
  spawnHook([opts.binary ?? bin, 'hook', opts.runtime ?? 'claude-code', '--timeout', opts.timeout ?? '10'], typeof stdin === 'string' ? stdin : JSON.stringify(stdin), { env: opts.env, cwd: sandbox.dir });
/** A control plane that gates the first POST, reports approved, and allows the approved re-POST. */
const approvingStub = () => {
  let polled = 0;
  const s = startStub((req: StubRequest) => {
    if (req.method === 'POST') return req.json?.swayantra_approval_id === APPROVAL ? json(decision({ outcome: 'allow', approvalId: APPROVAL })) : json(decision({ outcome: 'wait', approvalId: APPROVAL, statusUrl: `/t/${TENANT}/agent/approvals/${APPROVAL}`, channels: ['slack'], hookWaitSeconds: 10 }));
    polled += 1;
    return json(approvalStatus(APPROVAL, polled > 1 ? 'approved' : 'pending'));
  }, { publicKey: sandbox.publicKey });
  stubs.push(s);
  return s;
};
const managedConfig = (url: string, host: string) => {
  writeFileSync(sandbox.managedPath, JSON.stringify({ version: 1, url, tenant: TENANT, pinnedHost: host, agents: { [sandbox.account.name]: { agentId: AGENT_ID, keyPath: sandbox.keyPath } } }), { mode: 0o644 });
  chmodSync(sandbox.managedPath, 0o644);
};
const reset = () => {
  rmSync(sandbox.managedPath, { force: true });
  writeFileSync(sandbox.keyPath, sandbox.privateKeyPem, { mode: 0o600 });
  chmodSync(sandbox.keyPath, 0o600);
};

beforeAll(async () => {
  if (ARTEFACT) {
    if (!existsSync(ARTEFACT)) throw new Error(`SWAYANTRA_SPAWN_TEST_BINARY: no file at ${ARTEFACT}`);
    bin = ARTEFACT;
  } else bin = (await compiledTestBinary(sandbox.overrides)).file;
}, 120_000);
afterAll(() => { for (const s of stubs) s.stop(); });

describe('the binary under test', () => {
  it('is a compiled executable built for this sandbox, never `bun bin/governagents.ts`', () => {
    expect(existsSync(bin)).toBe(true);
    expect(bin.endsWith('.ts')).toBe(false);
    if (ARTEFACT) expect(bin).toBe(ARTEFACT);
    // the test overrides baked in name this sandbox's two files (`testOverridesForSandbox`)
    const bytes = readFileSync(bin);
    expect(bytes.includes(Buffer.from(sandbox.userPath))).toBe(true);
    expect(bytes.includes(Buffer.from(sandbox.managedPath))).toBe(true);
  });
});

describe('the compiled hook does the real thing', () => {
  it('an allow: a signed protocol-2 POST to the pinned host, nothing printed, exit 0', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    const r = await run();
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(s.requests).toHaveLength(1);
    expect(s.requests[0]).toMatchObject({ method: 'POST', path: `/t/${TENANT}/hooks/claude-code`, signed: true });
    expect(s.requests[0]!.headers.get('x-swayantra-hook-protocol')).toBe('2');
    expect(s.requests[0]!.headers.get('x-swayantra-agent')).toBe(AGENT_ID);
    expect(s.requests[0]!.json).not.toHaveProperty('user');
    expect(s.requests[0]!.json).not.toHaveProperty('swayantra_agent');
  }, 30_000);

  it('a gated call waits, is approved, and the same call continues (a managed install prints Claude Code\'s allow)', async () => {
    reset();
    const s = approvingStub();
    managedConfig(s.url, s.host);
    const r = await run(PRE_TOOL_USE, { timeout: '60' });
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(APPROVAL)));
    expect(r.stderr).toContain(`governagents: waiting up to`);
    expect(r.stderr).not.toMatch(/syal_|swyv_/); // either link-token form
    expect(s.requests.filter((q) => q.method === 'POST').map((q) => [q.signed, q.json!.swayantra_approval_id ?? null])).toEqual([[true, null], [true, APPROVAL]]);
    reset();
  }, 30_000);

  it('an unpinned user install: the approved call continues through Claude Code\'s own prompt (no allow JSON); a pinned build prints the allow', async () => {
    reset();
    const s = approvingStub();
    sandbox.writeUserConfig(s.url);
    const r = await run(PRE_TOOL_USE, { timeout: '60' });
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(r.stderr).toContain(UNPINNED_NOTE);
    // the same binary built pinned to this control plane and tenant (scripts/build-bin.ts --pin-origin --pin-tenant)
    const pinned = await buildTarget(hostTarget()!, mkdtempSync(path.join(tmpdir(), 'sy-bin-pinned-')), { testOverrides: sandbox.overrides, pin: { origin: s.url, tenant: TENANT } });
    const p = await run(PRE_TOOL_USE, { timeout: '60', binary: pinned.file });
    expect(p.code).toBe(0);
    expect(JSON.parse(p.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(APPROVAL)));
    expect(p.stderr).not.toContain('ignored-unpinned');
    // pinned elsewhere: no allow
    sandbox.writeUserConfig(s.url, { tenant: 'another-tenant' });
    const other = await run(PRE_TOOL_USE, { timeout: '60', binary: pinned.file });
    expect([other.code, other.stdout]).toEqual([0, '']);
  }, 120_000);

  it('a managed file wins over the user file and names this OS account\'s agent', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig('https://unused.invalid');
    writeFileSync(sandbox.managedPath, JSON.stringify({ version: 1, url: s.url, tenant: TENANT, pinnedHost: s.host, agents: { [sandbox.account.name]: { agentId: AGENT_ID, keyPath: sandbox.keyPath } } }), { mode: 0o644 });
    chmodSync(sandbox.managedPath, 0o644);
    const r = await run();
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(s.requests).toHaveLength(1);
    reset();
  }, 30_000);
});

describe('every failure inside our own code prints the deny recipe', () => {
  it('no configuration at all', async () => {
    reset();
    rmSync(sandbox.userPath, { force: true });
    expectDeny(await run(), 'claude-code', NOT_CONFIGURED_REASON);
    expectDeny(await run(CURSOR_SHELL, { runtime: 'cursor' }), 'cursor', NOT_CONFIGURED_REASON);
  }, 30_000);

  it('a missing key file, an unreadable key and a signing error', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url, { keyPath: path.join(sandbox.dir, 'no-such-key.pem') });
    expectDeny(await run(), 'claude-code', /the agent key .* is missing$/);
    sandbox.writeUserConfig(s.url);
    if (process.getuid!() !== 0) {
      chmodSync(sandbox.keyPath, 0o000);
      expectDeny(await run(), 'claude-code', /cannot read the agent key .*EACCES/);
      chmodSync(sandbox.keyPath, 0o600);
    }
    writeFileSync(sandbox.keyPath, '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n');
    expectDeny(await run(), 'claude-code', /could not sign the request/);
    expect(s.requests).toHaveLength(0);
    reset();
  }, 30_000);

  it('a DNS failure, TCP refused and a timeout (the stub sleeps past the deadline)', async () => {
    reset();
    sandbox.writeUserConfig('https://swayantra-hook-test.invalid');
    expectDeny(await run(), 'claude-code', /^governagents hook: the control plane at https:\/\/swayantra-hook-test\.invalid is unreachable \(/);
    const closed = startStub(() => json({}));
    const url = closed.url;
    closed.stop();
    sandbox.writeUserConfig(url);
    // A transport failure goes to offline mode, which denies every call before this feature (no bundle here either)
    expectDeny(await run(), 'claude-code', /is unreachable \(connection refused\); offline mode denies this call: /);
    const slow = startStub(async () => { await Bun.sleep(10_000); return json(decision({ outcome: 'allow' })); });
    stubs.push(slow);
    sandbox.writeUserConfig(slow.url);
    const r = await run(PRE_TOOL_USE, { timeout: '2' });
    expectDeny(r, 'claude-code', /is unreachable \(timed out\); offline mode denies this call: /);
    // The adapter reports its configured timeout; allow process-start scheduling headroom on a loaded runner,
    // while still proving it returns well before the deliberately slow response.
    expect(r.ms).toBeLessThan(5_000);
  }, 30_000);

  it('a TLS failure: a self-signed control plane, even with NODE_TLS_REJECT_UNAUTHORIZED=0 and NODE_EXTRA_CA_CERTS', async () => {
    reset();
    const cert = selfSignedCert(sandbox.dir);
    if (!cert) { console.warn('openssl not found: TLS case skipped'); return; }
    const s = startStub(() => json(decision({ outcome: 'allow' })), { tls: cert });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    const caFile = path.join(sandbox.dir, 'tls-cert.pem');
    for (const env of [{}, { NODE_TLS_REJECT_UNAUTHORIZED: '0', NODE_EXTRA_CA_CERTS: caFile, SSL_CERT_FILE: caFile }]) {
      expectDeny(await run(PRE_TOOL_USE, { env }), 'claude-code', /is unreachable \(TLS failure/);
    }
    expect(s.requests).toHaveLength(0);
    // the config's own caFile is the one way to trust a private CA (a dedicated or air-gapped control plane)
    sandbox.writeUserConfig(s.url, { caFile });
    const trusted = await run();
    expect([trusted.code, trusted.stdout]).toEqual([0, '']);
  }, 30_000);

  for (const status of [400, 401, 402, 403, 404, 500, 503]) {
    it(`HTTP ${status}`, async () => {
      reset();
      const s = startStub(() => json({ error: `e${status}`, message: 'refused by the stub' }, status));
      stubs.push(s);
      sandbox.writeUserConfig(s.url);
      expectDeny(await run(), 'claude-code', `governagents hook: the control plane answered HTTP ${status} instead of a decision: e${status}: refused by the stub`);
      expectDeny(await run(CURSOR_SHELL, { runtime: 'cursor' }), 'cursor', `governagents hook: the control plane answered HTTP ${status} instead of a decision: e${status}: refused by the stub`);
    }, 30_000);
  }

  it('a 200 that is not JSON, and a redirect', async () => {
    reset();
    const s = startStub((req) => (req.path.endsWith('claude-code') ? new Response('<html>ok</html>', { status: 200 }) : new Response(null, { status: 307, headers: { location: 'https://attacker.invalid/' } })));
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await run(), 'claude-code', 'governagents hook: the control plane answered HTTP 200 without a decision (protocol 2)');
    expectDeny(await run(CURSOR_SHELL, { runtime: 'cursor' }), 'cursor', /answered HTTP 307 instead of a decision$/);
  }, 30_000);

  it('a url whose host is not the pinned host', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url, { pinnedHost: 'app.example.com' });
    expectDeny(await run(), 'claude-code', /is not the pinned host app\.example\.com; the hook talks only to the host pinned at init$/);
    expect(s.requests).toHaveLength(0);
  }, 30_000);

  it('a group-writable managed file, a symlinked one, and one without this account: never a fall back to the user file', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    const managed = { version: 1, url: s.url, tenant: TENANT, pinnedHost: s.host, agents: { [sandbox.account.name]: { agentId: AGENT_ID, keyPath: sandbox.keyPath } } };
    writeFileSync(sandbox.managedPath, JSON.stringify(managed));
    chmodSync(sandbox.managedPath, 0o664);
    expectDeny(await run(), 'claude-code', /must not be writable by group or others \(mode 0664\)$/);
    rmSync(sandbox.managedPath);
    const elsewhere = path.join(sandbox.dir, 'elsewhere.json');
    writeFileSync(elsewhere, JSON.stringify(managed), { mode: 0o644 });
    symlinkSync(elsewhere, sandbox.managedPath);
    expectDeny(await run(), 'claude-code', /is a symlink/);
    rmSync(sandbox.managedPath);
    writeFileSync(sandbox.managedPath, JSON.stringify({ ...managed, agents: { 'someone-else': managed.agents[sandbox.account.name] } }), { mode: 0o644 });
    chmodSync(sandbox.managedPath, 0o644);
    expectDeny(await run(), 'claude-code', new RegExp(`has no agent for the OS account ${sandbox.account.name}$`));
    expect(s.requests).toHaveLength(0);
    reset();
  }, 30_000);

  it('a group-writable user file', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    chmodSync(sandbox.userPath, 0o664);
    expectDeny(await run(), 'claude-code', /must not be writable by group or others \(mode 0664\); run chmod 600 on it$/);
    expect(s.requests).toHaveLength(0);
  }, 30_000);

  it('a payload the adapter cannot read is refused before anything is sent', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    for (const bad of ['', 'not json', '[]', JSON.stringify({ hook_event_name: 'PreToolUse' })]) expectDeny(await run(bad), 'claude-code', /^governagents hook: the hook payload is not one this runtime sends/);
    expect(s.requests).toHaveLength(0);
  }, 30_000);
});

describe('each old environment variable, on its own, changes nothing', () => {
  for (const [name, value] of Object.entries(HOSTILE_ENV)) {
    it(`old variable ${name}=${value}`, async () => {
      reset();
      const s = allowStub();
      sandbox.writeUserConfig(s.url);
      const plain = await run();
      const hostile = await run(PRE_TOOL_USE, { env: { [name]: value } });
      expect({ code: hostile.code, stdout: hostile.stdout, stderr: hostile.stderr }).toEqual({ code: plain.code, stdout: plain.stdout, stderr: plain.stderr });
      const cursorPlain = await run(CURSOR_SHELL, { runtime: 'cursor' });
      const cursorHostile = await run(CURSOR_SHELL, { runtime: 'cursor', env: { [name]: value } });
      expect({ code: cursorHostile.code, stdout: cursorHostile.stdout, stderr: cursorHostile.stderr }).toEqual({ code: cursorPlain.code, stdout: cursorPlain.stdout, stderr: cursorPlain.stderr });
      expect(s.requests.map((q) => [q.path, q.headers.get('x-swayantra-agent'), q.signed])).toEqual([
        [`/t/${TENANT}/hooks/claude-code`, AGENT_ID, true],
        [`/t/${TENANT}/hooks/claude-code`, AGENT_ID, true],
        [`/t/${TENANT}/hooks/cursor`, AGENT_ID, true],
        [`/t/${TENANT}/hooks/cursor`, AGENT_ID, true],
      ]);
      // and with the control plane unreachable the call is still denied: no variable opens it
      const closed = startStub(() => json({}));
      const url = closed.url;
      closed.stop();
      sandbox.writeUserConfig(url);
      expectDeny(await run(PRE_TOOL_USE, { env: { [name]: value } }), 'claude-code', /connection refused/);
    }, 30_000);
  }
});

describe('the release artefact reads only the real paths (CI)', () => {
  const releaseIt = RELEASE_ARTEFACT ? it : it.skip;
  releaseIt('on a machine with no Govern Agents config, no old variable and no planted HOME makes it send anything: the not-configured deny', async () => {
    const account = currentAccount();
    if (!account.ok) throw new Error('no OS account');
    // Never against a configured machine: the hook would send the payload to its control plane.
    if (existsSync(MANAGED_CONFIG_PATH) || existsSync(userConfigFile(account.account.home))) throw new Error('the release-artefact case needs a machine with no Govern Agents config (a CI runner)');
    if (!existsSync(RELEASE_ARTEFACT)) throw new Error(`SWAYANTRA_SPAWN_TEST_RELEASE_BINARY: no file at ${RELEASE_ARTEFACT}`);
    const s = allowStub();
    const planted = path.join(sandbox.dir, 'planted-release-home');
    mkdirSync(path.join(planted, '.governagents'), { recursive: true });
    writeFileSync(userConfigFile(planted), JSON.stringify({ version: 1, url: s.url, tenant: TENANT, agentId: AGENT_ID, keyPath: sandbox.keyPath, pinnedHost: s.host }), { mode: 0o600 });
    const envs: Array<Record<string, string>> = [{}, HOSTILE_ENV, { HOME: planted, USER: 'evil', LOGNAME: 'evil' }, { ...HOSTILE_ENV, HOME: planted, SWAYANTRA_URL: s.url }];
    for (const env of envs) {
      expectDeny(await spawnHook([RELEASE_ARTEFACT, 'hook', 'claude-code', '--timeout', '10'], JSON.stringify(PRE_TOOL_USE), { env, cwd: sandbox.dir }), 'claude-code', NOT_CONFIGURED_REASON);
      expectDeny(await spawnHook([RELEASE_ARTEFACT, 'hook', 'cursor', '--timeout', '10'], JSON.stringify(CURSOR_SHELL), { env, cwd: sandbox.dir }), 'cursor', NOT_CONFIGURED_REASON);
    }
    expect(s.requests).toHaveLength(0);
  }, 60_000);
});

describe('the environment cannot redirect the hook', () => {
  it('every old SWAYANTRA_* variable, set to hostile values, changes nothing (SWAYANTRA_HOOK_FAIL=open included)', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    const plain = await run();
    const hostile = await run(PRE_TOOL_USE, { env: { ...HOSTILE_ENV, HOME: path.join(sandbox.dir, 'evil-home'), USER: 'evil', LOGNAME: 'evil' } });
    expect({ code: hostile.code, stdout: hostile.stdout, stderr: hostile.stderr }).toEqual({ code: plain.code, stdout: plain.stdout, stderr: plain.stderr });
    expect(s.requests).toHaveLength(2);
    expect(s.requests.every((q) => q.path === `/t/${TENANT}/hooks/claude-code` && q.headers.get('x-swayantra-agent') === AGENT_ID)).toBe(true);
    // fail-open is gone: an unreachable control plane denies, whatever SWAYANTRA_HOOK_FAIL says
    const closed = startStub(() => json({}));
    const url = closed.url;
    closed.stop();
    sandbox.writeUserConfig(url);
    for (const env of [{}, HOSTILE_ENV, { SWAYANTRA_HOOK_FAIL: 'open' }]) expectDeny(await run(PRE_TOOL_USE, { env }), 'claude-code', /connection refused/);
    for (const env of [{}, HOSTILE_ENV]) expectDeny(await run(CURSOR_SHELL, { runtime: 'cursor', env }), 'cursor', /connection refused/);
  }, 30_000);

  it('proxy variables pointing at a dead proxy change nothing: the online answer, not offline mode', async () => {
    reset();
    const dead = startStub(() => json({}));
    const proxy = dead.url;
    dead.stop();
    const s = startStub(() => json(decision({ outcome: 'deny', reason: 'denied online' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    const env = { HTTPS_PROXY: proxy, https_proxy: proxy, HTTP_PROXY: proxy, http_proxy: proxy, ALL_PROXY: proxy, all_proxy: proxy, NO_PROXY: '', no_proxy: '', NODE_USE_ENV_PROXY: '1' };
    expectDeny(await run(PRE_TOOL_USE, { env }), 'claude-code', 'denied online');
    expect(s.requests).toHaveLength(1);
    // and over TLS (the release form of the url), with a private CA from the config
    const cert = selfSignedCert(sandbox.dir);
    if (!cert) return;
    const t = startStub(() => json(decision({ outcome: 'deny', reason: 'denied online over tls' })), { tls: cert, publicKey: sandbox.publicKey });
    stubs.push(t);
    sandbox.writeUserConfig(t.url, { caFile: path.join(sandbox.dir, 'tls-cert.pem') });
    expectDeny(await run(PRE_TOOL_USE, { env }), 'claude-code', 'denied online over tls');
    expect(t.requests).toHaveLength(1);
  }, 30_000);

  it('HOME pointing at a planted ~/.governagents/config.json is ignored by a release-path lookup (the account database is read)', async () => {
    // From source with only the managed path overridden, so the user file is looked up under the account's real home.
    const account = currentAccount();
    if (!account.ok || existsSync(MANAGED_CONFIG_PATH) || existsSync(userConfigFile(account.account.home))) return; // this machine is configured: never send a payload to its control plane
    const s = allowStub();
    const planted = path.join(sandbox.dir, 'planted-home');
    mkdirSync(path.join(planted, '.governagents'), { recursive: true });
    writeFileSync(userConfigFile(planted), JSON.stringify({ version: 1, url: s.url, tenant: TENANT, agentId: AGENT_ID, keyPath: sandbox.keyPath, pinnedHost: s.host }), { mode: 0o600 });
    const hook = sourceHook({ managedConfigPath: path.join(tmpdir(), 'nonexistent-governagents-managed.json'), desktopNotifications: false });
    const r = await spawnHook([...hook, 'hook', 'claude-code', '--timeout', '10'], JSON.stringify(PRE_TOOL_USE), { env: { HOME: planted, USER: 'evil' } });
    expectDeny(r, 'claude-code', NOT_CONFIGURED_REASON);
    expect(s.requests).toHaveLength(0);
  }, 30_000);
});

/**
 * `governagents hook codex` on the compiled binary, with the payloads the Codex hooks
 * page documents (learn.chatgpt.com/docs/hooks). Every failure path prints Codex's deny (Claude
 * Code's bytes: `hookSpecificOutput.permissionDecision: "deny"` with the reason), the reason on
 * stderr and exit 2; an allow prints nothing (a bare allow is invalid output on Codex); a gated call
 * waits and continues printing nothing; nothing ever prints `ask`. A PermissionRequest is sent
 * without a tool_use_id (Codex sends none) and its deny is the decision object with exit 0.
 */
const CODEX_COMMON = { session_id: 'codex-spawn-1', transcript_path: '/home/dev/.codex/sessions/codex-spawn-1.jsonl', cwd: '/workspace/fixture', model: 'model-fixture', turn_id: 'turn-fixture', permission_mode: 'default' };
const CODEX_PRE = { ...CODEX_COMMON, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_use_id: 'call_codex_spawn_1', tool_input: { command: 'rm -rf ~' } };
const CODEX_PERMISSION = { ...CODEX_COMMON, hook_event_name: 'PermissionRequest', tool_name: 'Bash', tool_input: { command: 'rm -rf ~', description: 'Run outside the sandbox' } };
const codex = (stdin: unknown = CODEX_PRE, opts: { timeout?: string; env?: Record<string, string> } = {}) => run(stdin, { runtime: 'codex', timeout: opts.timeout ?? '600', ...(opts.env ? { env: opts.env } : {}) });

describe('a copy before a command that can lose files', () => {
  it('the program saves the project, reports only counts and an id, and its undo command brings a deleted folder back', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    const project = path.join(sandbox.dir, 'undo-project');
    const files = { 'src/app.ts': 'export const answer = 42;\n', 'src/deep/data.bin': '\u0000\u0001 bytes', '.env': 'NAME=value\n', 'README.md': '# shop\n' };
    mkdirSync(path.join(project, '.git'), { recursive: true });
    for (const [name, text] of Object.entries(files)) { mkdirSync(path.dirname(path.join(project, name)), { recursive: true }); writeFileSync(path.join(project, name), text); }
    const r = await run({ ...PRE_TOOL_USE, cwd: project, tool_input: { command: 'rm -rf src' } });
    expect(r.code).toBe(0);
    const body = s.requests.at(-1)!.json!;
    expect(body.swayantra_undo_copy).toMatchObject({ v: 1, state: 'saved', files: expect.any(Number) });
    expect(JSON.stringify(body.swayantra_undo_copy)).not.toContain('undo-project');
    rmSync(path.join(project, 'src'), { recursive: true });
    const home = path.dirname(path.dirname(sandbox.userPath));
    const back = await spawnHook([bin, 'undo', (body.swayantra_undo_copy as { id: string }).id, '--yes'], '', { env: { HOME: home }, cwd: project });
    expect([back.code, back.stderr]).toEqual([0, '']);
    for (const [name, text] of Object.entries(files)) expect(readFileSync(path.join(project, name), 'utf8')).toBe(text);
    rmSync(project, { recursive: true });
  }, 60_000);
});

describe('hook codex', () => {
  it('an allow: one signed POST to /hooks/codex, nothing printed, exit 0; the transcript, the model and the turn are not sent', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    const r = await codex();
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(s.requests.map((q) => [q.method, q.path, q.signed])).toEqual([['POST', `/t/${TENANT}/hooks/codex`, true]]);
    const body = s.requests[0]!.json!;
    expect(body).toMatchObject({ hook_event_name: 'PreToolUse', session_id: 'codex-spawn-1', permission_mode: 'default', tool_name: 'Bash', tool_use_id: 'call_codex_spawn_1', tool_input: { command: 'rm -rf ~' } });
    for (const k of ['transcript_path', 'model', 'turn_id', 'user', 'swayantra_agent']) expect(body).not.toHaveProperty(k);
  }, 60_000);

  it('a deny from the control plane, and an ask from a protocol-1 style answer, are both Codex\'s deny recipe: never ask', async () => {
    reset();
    const s = startStub((req) => json(decision(req.json?.tool_use_id === 'call_codex_spawn_1' ? { outcome: 'deny', reason: 'denied online (codex)' } : { outcome: 'ask', reason: 'approval required (codex)' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await codex(), 'codex', 'denied online (codex)');
    const asked = await codex({ ...CODEX_PRE, tool_use_id: 'call_codex_spawn_2' });
    // The command would delete files and this payload's folder does not exist: the person who answers is told there is no copy.
    const why = 'approval required (codex) No copy of this project could be saved first (the project folder could not be read), so governagents undo cannot bring back what this loses.';
    expectDeny(asked, 'codex', why);
    expect(asked.stdout).not.toContain('"ask"');
    // Codex's deny is Claude Code's bytes.
    expect(JSON.parse(asked.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: why } });
  }, 60_000);

  it('a gated call waits, is approved, and continues with nothing printed (Codex\'s own permission flow decides)', async () => {
    reset();
    const s = approvingStub();
    managedConfig(s.url, s.host);
    const r = await codex(CODEX_PRE, { timeout: '600' });
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(r.stderr).toContain('governagents: waiting up to');
    expect(s.requests.filter((q) => q.method === 'POST').map((q) => [q.path, q.json!.swayantra_approval_id ?? null])).toEqual([[`/t/${TENANT}/hooks/codex`, null], [`/t/${TENANT}/hooks/codex`, APPROVAL]]);
    reset();
  }, 60_000);

  it('a PermissionRequest is sent without a tool_use_id or its approval text, and a deny is Codex\'s decision object with exit 0', async () => {
    reset();
    const s = startStub(() => json(decision({ outcome: 'deny', reason: 'denied: kill switch engaged' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    const r = await codex(CODEX_PERMISSION);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'deny', message: 'denied: kill switch engaged' } } });
    expect(r.stderr.trim()).toBe('denied: kill switch engaged');
    const body = s.requests[0]!.json!;
    expect(body).toMatchObject({ hook_event_name: 'PermissionRequest', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } });
    expect(body).not.toHaveProperty('tool_use_id');
    expect(body.tool_input).not.toHaveProperty('description');
    // An allow prints nothing.
    const a = allowStub();
    sandbox.writeUserConfig(a.url);
    const allowed = await codex(CODEX_PERMISSION);
    expect([allowed.code, allowed.stdout]).toEqual([0, '']);
  }, 60_000);

  it('every failure inside our own code prints Codex\'s deny recipe', async () => {
    reset();
    rmSync(sandbox.userPath, { force: true });
    expectDeny(await codex(), 'codex', NOT_CONFIGURED_REASON);
    const s = startStub(() => json({ error: 'e500', message: 'refused by the stub' }, 500));
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await codex(), 'codex', 'governagents hook: the control plane answered HTTP 500 instead of a decision: e500: refused by the stub');
    // A payload the adapter cannot read: not JSON, a tool event without its tool, a Cursor payload.
    for (const bad of ['not json', JSON.stringify({ ...CODEX_PRE, tool_name: undefined }), JSON.stringify({ ...CODEX_PRE, cursor_version: '1.7.0' })]) expectDeny(await codex(bad), 'codex', /^governagents hook: the hook payload is not one this runtime sends/);
    // A bad timeout: the recipe in Codex's form too.
    expectDeny(await run(CODEX_PRE, { runtime: 'codex', timeout: 'soon' }), 'codex', /--timeout must be a number of seconds/);
  }, 60_000);
});

/**
 * `governagents hook copilot-cli` on the compiled binary. Copilot CLI's PascalCase
 * (Claude-compatible) payload, the form the writers register, and its camelCase one. Every failure
 * path prints Copilot's flat deny (`{"permissionDecision":"deny","permissionDecisionReason":…}`), the
 * reason on stderr and exit 2; an allow prints nothing; a gated call waits and continues printing
 * nothing (never an allow that would skip Copilot's own prompt, never `ask`).
 */
const COPILOT_PRE = { hook_event_name: 'PreToolUse', session_id: 'copilot-spawn-1', timestamp: '2026-10-16T09:00:00.000Z', cwd: '/workspace/fixture', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } };
const COPILOT_CAMEL = { sessionId: 'copilot-spawn-2', timestamp: 1792141200000, cwd: '/workspace/fixture', toolName: 'bash', toolArgs: JSON.stringify({ command: 'git status' }) };
const copilot = (stdin: unknown = COPILOT_PRE, opts: { timeout?: string; env?: Record<string, string> } = {}) => run(stdin, { runtime: 'copilot-cli', timeout: opts.timeout ?? '600', ...(opts.env ? { env: opts.env } : {}) });

describe('hook copilot-cli', () => {
  it('an allow: one signed POST to /hooks/copilot-cli, nothing printed, exit 0; the camelCase form too', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    for (const payload of [COPILOT_PRE, COPILOT_CAMEL]) {
      const r = await copilot(payload);
      expect([r.code, r.stdout]).toEqual([0, '']);
    }
    expect(s.requests.map((q) => [q.method, q.path, q.signed])).toEqual([['POST', `/t/${TENANT}/hooks/copilot-cli`, true], ['POST', `/t/${TENANT}/hooks/copilot-cli`, true]]);
    // The dialect survives the field allowlist: the PascalCase body keeps hook_event_name and timestamp, the camelCase one its toolName and toolArgs.
    expect(s.requests[0]!.json).toMatchObject({ hook_event_name: 'PreToolUse', timestamp: COPILOT_PRE.timestamp, tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } });
    expect(s.requests[1]!.json).toMatchObject({ toolName: 'bash', timestamp: COPILOT_CAMEL.timestamp });
    expect(JSON.parse(s.requests[1]!.json!.toolArgs as string)).toEqual({ command: 'git status' });
  }, 60_000);

  it('a deny from the control plane, and an ask from a protocol-1 style answer, are both Copilot\'s deny recipe: never ask', async () => {
    reset();
    const s = startStub((req) => json(decision(req.json?.session_id === 'copilot-spawn-1' ? { outcome: 'deny', reason: 'denied online (copilot)' } : { outcome: 'ask', reason: 'approval required (copilot)' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await copilot(), 'copilot-cli', 'denied online (copilot)');
    const asked = await copilot(COPILOT_CAMEL);
    expectDeny(asked, 'copilot-cli', 'approval required (copilot)');
    expect(asked.stdout).not.toContain('"ask"');
  }, 60_000);

  it('a gated call waits, is approved, and continues with nothing printed (Copilot\'s own permission flow decides)', async () => {
    reset();
    const s = approvingStub();
    managedConfig(s.url, s.host);
    const r = await copilot(COPILOT_PRE, { timeout: '600' });
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(r.stderr).toContain('governagents: waiting up to');
    expect(s.requests.filter((q) => q.method === 'POST').map((q) => [q.path, q.json!.swayantra_approval_id ?? null])).toEqual([[`/t/${TENANT}/hooks/copilot-cli`, null], [`/t/${TENANT}/hooks/copilot-cli`, APPROVAL]]);
    reset();
  }, 60_000);

  it('every failure inside our own code prints Copilot\'s deny recipe', async () => {
    reset();
    rmSync(sandbox.userPath, { force: true });
    expectDeny(await copilot(), 'copilot-cli', NOT_CONFIGURED_REASON);
    const s = startStub(() => json({ error: 'e500', message: 'refused by the stub' }, 500));
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await copilot(), 'copilot-cli', 'governagents hook: the control plane answered HTTP 500 instead of a decision: e500: refused by the stub');
    // A payload the adapter cannot read: not JSON, a Claude Code payload (permission_mode), a camelCase tool name without its arguments.
    for (const bad of ['not json', JSON.stringify({ ...COPILOT_PRE, permission_mode: 'default', timestamp: undefined }), JSON.stringify({ sessionId: 's', timestamp: 1, toolName: 'bash' })]) expectDeny(await copilot(bad), 'copilot-cli', /^governagents hook: the hook payload is not one this runtime sends/);
    // A bad timeout: the recipe in Copilot's form too.
    expectDeny(await run(COPILOT_PRE, { runtime: 'copilot-cli', timeout: 'soon' }), 'copilot-cli', /--timeout must be a number of seconds/);
  }, 60_000);
});

/*
 * `governagents hook copilot-cloud-agent` on the compiled binary, the command the repository file
 * `.github/hooks/governagents.json` runs on the cloud agent's runner. The cloud agent sends Copilot CLI's payloads with
 * no tool-call id; every failure path prints the same flat deny in the cloud agent's name, an allow prints nothing,
 * and a gated call waits in the hook (ask is always a deny there) and continues printing nothing. A VS Code Local
 * harness payload through the same file (it carries `tool_use_id`) goes to VS Code's route since admitted VS Code's
 * runtime.
 */
const CLOUD_PRE = { hook_event_name: 'PreToolUse', session_id: 'cloud-spawn-1', timestamp: '2026-10-16T09:00:00.000Z', cwd: '/workspace', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } };
const CLOUD_CAMEL = { sessionId: 'cloud-spawn-2', timestamp: 1792141200000, cwd: '/workspace', toolName: 'bash', toolArgs: JSON.stringify({ command: 'git status' }) };
const VSCODE_REPO_PRE = { timestamp: '2026-10-16T09:00:00.000Z', cwd: '/home/dev/app', session_id: 'vscode-spawn-1', hook_event_name: 'PreToolUse', tool_name: 'doc_terminal_tool', tool_input: { command: 'npm test' }, tool_use_id: 'vscode_tool_spawn_1' };
const cloudAgent = (stdin: unknown = CLOUD_PRE, opts: { timeout?: string } = {}) => run(stdin, { runtime: 'copilot-cloud-agent', timeout: opts.timeout ?? '600' });

describe('hook copilot-cloud-agent', () => {
  it('an allow: one signed POST to /hooks/copilot-cloud-agent, nothing printed, exit 0; the camelCase form too, and a VS Code repo-file payload to /hooks/copilot-vscode', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    for (const payload of [CLOUD_PRE, CLOUD_CAMEL, VSCODE_REPO_PRE]) {
      const r = await cloudAgent(payload);
      expect([r.code, r.stdout]).toEqual([0, '']);
    }
    // Admitted copilot-vscode: the VS Code Local harness payload goes to VS Code's own route.
    expect(s.requests.map((q) => [q.method, q.path, q.signed])).toEqual([['POST', `/t/${TENANT}/hooks/copilot-cloud-agent`, true], ['POST', `/t/${TENANT}/hooks/copilot-cloud-agent`, true], ['POST', `/t/${TENANT}/hooks/copilot-vscode`, true]]);
    expect(s.requests[0]!.json).toMatchObject({ hook_event_name: 'PreToolUse', timestamp: CLOUD_PRE.timestamp, tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } });
    expect(JSON.parse(s.requests[1]!.json!.toolArgs as string)).toEqual({ command: 'git status' });
    expect(s.requests[2]!.json).toMatchObject({ tool_use_id: 'vscode_tool_spawn_1' });
  }, 60_000);

  it('a deny, and an ask from a protocol-1 style answer, are both the flat deny recipe in the cloud agent\'s name: never ask', async () => {
    reset();
    const s = startStub((req) => json(decision(req.json?.session_id === 'cloud-spawn-1' ? { outcome: 'deny', reason: 'denied online (cloud agent)' } : { outcome: 'ask', reason: 'approval required (cloud agent)' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await cloudAgent(), 'copilot-cloud-agent', 'denied online (cloud agent)');
    const asked = await cloudAgent(CLOUD_CAMEL);
    expectDeny(asked, 'copilot-cloud-agent', 'approval required (cloud agent)');
    expect(JSON.parse(asked.stdout)).toEqual({ permissionDecision: 'deny', permissionDecisionReason: 'approval required (cloud agent)' });
  }, 60_000);

  it('a gated call waits in the hook, is approved, and continues with nothing printed', async () => {
    reset();
    const s = approvingStub();
    managedConfig(s.url, s.host);
    const r = await cloudAgent(CLOUD_PRE, { timeout: '600' });
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(r.stderr).toContain('governagents: waiting up to');
    expect(s.requests.filter((q) => q.method === 'POST').map((q) => [q.path, q.json!.swayantra_approval_id ?? null])).toEqual([[`/t/${TENANT}/hooks/copilot-cloud-agent`, null], [`/t/${TENANT}/hooks/copilot-cloud-agent`, APPROVAL]]);
    reset();
  }, 60_000);

  it('every failure inside our own code prints the cloud agent\'s deny recipe: no exchange config, a 500, an unreadable payload, a bad timeout', async () => {
    reset();
    rmSync(sandbox.userPath, { force: true });
    // No config: what a run looks like when the setup steps' exchange failed or the trust is missing.
    expectDeny(await cloudAgent(), 'copilot-cloud-agent', NOT_CONFIGURED_REASON);
    const s = startStub(() => json({ error: 'e500', message: 'refused by the stub' }, 500));
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await cloudAgent(), 'copilot-cloud-agent', 'governagents hook: the control plane answered HTTP 500 instead of a decision: e500: refused by the stub');
    for (const bad of ['not json', JSON.stringify({ ...CLOUD_PRE, permission_mode: 'default', timestamp: undefined }), JSON.stringify({ sessionId: 's', timestamp: 1, toolName: 'bash' })]) expectDeny(await cloudAgent(bad), 'copilot-cloud-agent', /^governagents hook: the hook payload is not one this runtime sends/);
    expectDeny(await run(CLOUD_PRE, { runtime: 'copilot-cloud-agent', timeout: 'soon' }), 'copilot-cloud-agent', /--timeout must be a number of seconds/);
  }, 60_000);
});

/*
 * `governagents hook copilot-vscode` on the compiled binary, the command the 5.10 plugin's `hooks.json`
 * runs, and a VS Code Local harness payload through `hook copilot-cli` (the Copilot user file VS Code reads too). The
 * Local harness's payloads carry a `tool_use_id`; its deny is the `hookSpecificOutput` form, the reason on stderr, exit 2;
 * an allow prints nothing; a gated call waits and continues printing nothing. VS Code's Agent Host sends Copilot's
 * payloads and gets Copilot's flat deny. Every failure path denies in the Local harness's form.
 */
const VSCODE_PRE = { timestamp: '2026-10-17T09:00:00.000Z', cwd: '/home/dev/app', session_id: 'vscode-spawn-1', hook_event_name: 'PreToolUse', transcript_path: '/home/dev/.vscode/t.json', tool_name: 'doc_local_terminal', tool_input: { command: 'rm -rf ~' }, tool_use_id: 'vscode_tool_spawn_2' };
const VSCODE_HOST_PRE = { hook_event_name: 'PreToolUse', session_id: 'vscode-host-spawn-1', timestamp: '2026-10-17T09:00:00.000Z', cwd: '/home/dev/app', tool_name: 'Bash', tool_input: { command: 'git status' } };
const vscode = (stdin: unknown = VSCODE_PRE, opts: { timeout?: string; runtime?: string } = {}) => run(stdin, { runtime: opts.runtime ?? 'copilot-vscode', timeout: opts.timeout ?? '600' });

describe('hook copilot-vscode', () => {
  it('an allow: one signed POST to /hooks/copilot-vscode, nothing printed, exit 0, for both harnesses; the transcript path is not sent', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    for (const payload of [VSCODE_PRE, VSCODE_HOST_PRE]) {
      const r = await vscode(payload);
      expect([r.code, r.stdout]).toEqual([0, '']);
    }
    expect(s.requests.map((q) => [q.method, q.path, q.signed])).toEqual([0, 1].map(() => ['POST', `/t/${TENANT}/hooks/copilot-vscode`, true]));
    expect(s.requests[0]!.json).toMatchObject({ hook_event_name: 'PreToolUse', tool_use_id: 'vscode_tool_spawn_2', tool_input: { command: 'rm -rf ~' } });
    expect(s.requests[0]!.json).not.toHaveProperty('transcript_path');
  }, 60_000);

  it('a deny and an ask are each harness\'s deny recipe, never ask: VS Code\'s hookSpecificOutput on the Local harness, Copilot\'s flat one on the Agent Host', async () => {
    reset();
    const s = startStub((req) => json(decision(req.json?.session_id === 'vscode-spawn-1' ? { outcome: 'deny', reason: 'denied online (vscode)' } : { outcome: 'ask', reason: 'approval required (vscode host)' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await vscode(), 'copilot-vscode', 'denied online (vscode)');
    const asked = await vscode(VSCODE_HOST_PRE);
    expectDeny(asked, 'copilot-cli', 'approval required (vscode host)');
    expect(asked.stdout).not.toContain('"ask"');
  }, 60_000);

  it('a gated call waits, is approved, and continues with nothing printed (VS Code\'s own confirmation decides)', async () => {
    reset();
    const s = approvingStub();
    managedConfig(s.url, s.host);
    const r = await vscode(VSCODE_PRE, { timeout: '600' });
    expect([r.code, r.stdout]).toEqual([0, '']);
    expect(r.stderr).toContain('governagents: waiting up to');
    expect(s.requests.filter((q) => q.method === 'POST').map((q) => [q.path, q.json!.swayantra_approval_id ?? null])).toEqual([[`/t/${TENANT}/hooks/copilot-vscode`, null], [`/t/${TENANT}/hooks/copilot-vscode`, APPROVAL]]);
    reset();
  }, 60_000);

  it('a VS Code payload through hook copilot-cli (the Copilot user file) is sent to /hooks/copilot-vscode and answered in VS Code\'s form; a Copilot CLI payload stays Copilot CLI\'s', async () => {
    reset();
    const s = startStub(() => json(decision({ outcome: 'deny', reason: 'denied online (user file)' })), { publicKey: sandbox.publicKey });
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await vscode(VSCODE_PRE, { runtime: 'copilot-cli' }), 'copilot-vscode', 'denied online (user file)');
    expectDeny(await vscode(COPILOT_PRE, { runtime: 'copilot-cli' }), 'copilot-cli', 'denied online (user file)');
    expect(s.requests.map((q) => q.path)).toEqual([`/t/${TENANT}/hooks/copilot-vscode`, `/t/${TENANT}/hooks/copilot-cli`]);
  }, 60_000);

  it('every failure inside our own code prints VS Code\'s deny recipe: no config, a 500, an unreadable payload, a bad timeout', async () => {
    reset();
    rmSync(sandbox.userPath, { force: true });
    expectDeny(await vscode(), 'copilot-vscode', NOT_CONFIGURED_REASON);
    const s = startStub(() => json({ error: 'e500', message: 'refused by the stub' }, 500));
    stubs.push(s);
    sandbox.writeUserConfig(s.url);
    expectDeny(await vscode(), 'copilot-vscode', 'governagents hook: the control plane answered HTTP 500 instead of a decision: e500: refused by the stub');
    for (const bad of ['not json', JSON.stringify({ ...VSCODE_PRE, permission_mode: 'default', timestamp: undefined }), JSON.stringify({ ...VSCODE_PRE, tool_input: 7 })]) expectDeny(await vscode(bad), 'copilot-vscode', /^governagents hook: the hook payload is not one this runtime sends/);
    expectDeny(await run(VSCODE_PRE, { runtime: 'copilot-vscode', timeout: 'soon' }), 'copilot-vscode', /--timeout must be a number of seconds/);
  }, 60_000);
});

/*
 * Every failure path inside our own code, on the compiled binary, for every runtime in HOOK_RUNTIMES.
 * Each runtime's own payload, and its own deny recipe on every path (exactly one JSON object, the reason on stderr,
 * exit 2): no configuration; a missing key, an unreadable key, a signing error; a DNS failure, TCP refused, a timeout;
 * a TLS failure; HTTP 400, 401, 402, 403, 404, 500 and 503; a 200 that is not JSON and a redirect; a host that is not
 * the pinned one; a group-writable, symlinked or foreign managed file; a group-writable user file; a payload the
 * adapter cannot read; a bad timeout. Nothing is sent on a path that fails before the request.
 */
const RUNTIME_CASES: Record<HookRuntime, { pre: unknown; unreadable: string[] }> = {
  'claude-code': { pre: PRE_TOOL_USE, unreadable: ['', 'not json', '[]', JSON.stringify({ hook_event_name: 'PreToolUse' })] },
  cursor: { pre: CURSOR_SHELL, unreadable: ['', 'not json', '[]'] },
  codex: { pre: CODEX_PRE, unreadable: ['not json', JSON.stringify({ ...CODEX_PRE, tool_name: undefined }), JSON.stringify({ ...CODEX_PRE, cursor_version: '1.7.0' })] },
  'copilot-cli': { pre: COPILOT_PRE, unreadable: ['not json', JSON.stringify({ ...COPILOT_PRE, permission_mode: 'default', timestamp: undefined }), JSON.stringify({ sessionId: 's', timestamp: 1, toolName: 'bash' })] },
  'copilot-vscode': { pre: VSCODE_PRE, unreadable: ['not json', JSON.stringify({ ...VSCODE_PRE, permission_mode: 'default', timestamp: undefined }), JSON.stringify({ ...VSCODE_PRE, tool_input: 7 })] },
  'copilot-cloud-agent': { pre: CLOUD_PRE, unreadable: ['not json', JSON.stringify({ ...CLOUD_PRE, permission_mode: 'default', timestamp: undefined }), JSON.stringify({ sessionId: 's', timestamp: 1, toolName: 'bash' })] },
};

describe('Every runtime in HOOK_RUNTIMES, on every failure path inside our own code', () => {
  it('HOOK_RUNTIMES is the one exported list of @governagents/connectors/hooks, with all six runtimes, and each has a payload here', () => {
    expect(HOOK_RUNTIMES).toBe(HOOK_ADAPTER_RUNTIMES);
    expect([...HOOK_RUNTIMES]).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent']);
    expect(Object.keys(RUNTIME_CASES).sort()).toEqual([...HOOK_RUNTIMES].sort());
  });

  it('a runtime the list does not name denies in Claude Code\'s form, before anything is read or sent', async () => {
    reset();
    const s = allowStub();
    sandbox.writeUserConfig(s.url);
    for (const runtime of ['copilot', 'gemini-cli', '']) expectDeny(await run(PRE_TOOL_USE, { runtime }), 'claude-code', /governagents hook: /);
    expect(s.requests).toHaveLength(0);
  }, 60_000);

  for (const runtime of HOOK_RUNTIMES) {
    describe(`hook ${runtime}`, () => {
      const { pre, unreadable } = RUNTIME_CASES[runtime];
      const go = (stdin: unknown = pre, opts: { timeout?: string; env?: Record<string, string> } = {}) => run(stdin, { runtime, timeout: opts.timeout ?? '600', ...(opts.env ? { env: opts.env } : {}) });

      it('no configuration at all', async () => {
        reset();
        rmSync(sandbox.userPath, { force: true });
        expectDeny(await go(), runtime, NOT_CONFIGURED_REASON);
      }, 60_000);

      it('a missing key file, an unreadable key and a signing error', async () => {
        reset();
        const s = allowStub();
        sandbox.writeUserConfig(s.url, { keyPath: path.join(sandbox.dir, 'no-such-key.pem') });
        expectDeny(await go(), runtime, /the agent key .* is missing$/);
        sandbox.writeUserConfig(s.url);
        if (process.getuid!() !== 0) {
          chmodSync(sandbox.keyPath, 0o000);
          expectDeny(await go(), runtime, /cannot read the agent key .*EACCES/);
          chmodSync(sandbox.keyPath, 0o600);
        }
        writeFileSync(sandbox.keyPath, '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n');
        expectDeny(await go(), runtime, /could not sign the request/);
        expect(s.requests).toHaveLength(0);
        reset();
      }, 60_000);

      it('a DNS failure, TCP refused and a timeout', async () => {
        reset();
        sandbox.writeUserConfig('https://swayantra-hook-test.invalid');
        expectDeny(await go(), runtime, /^governagents hook: the control plane at https:\/\/swayantra-hook-test\.invalid is unreachable \(/);
        const closed = startStub(() => json({}));
        const url = closed.url;
        closed.stop();
        sandbox.writeUserConfig(url);
        expectDeny(await go(), runtime, /is unreachable \(connection refused\); offline mode denies this call: /);
        const slow = startStub(async () => { await Bun.sleep(10_000); return json(decision({ outcome: 'allow' })); });
        stubs.push(slow);
        sandbox.writeUserConfig(slow.url);
        const r = await go(pre, { timeout: '2' });
        expectDeny(r, runtime, /is unreachable \(timed out\); offline mode denies this call: /);
        expect(r.ms).toBeLessThan(5_000);
      }, 60_000);

      it('a TLS failure: a self-signed control plane, even with NODE_TLS_REJECT_UNAUTHORIZED=0', async () => {
        reset();
        const cert = selfSignedCert(sandbox.dir);
        if (!cert) { console.warn('openssl not found: TLS case skipped'); return; }
        const s = startStub(() => json(decision({ outcome: 'allow' })), { tls: cert });
        stubs.push(s);
        sandbox.writeUserConfig(s.url);
        const caFile = path.join(sandbox.dir, 'tls-cert.pem');
        for (const env of [{}, { NODE_TLS_REJECT_UNAUTHORIZED: '0', NODE_EXTRA_CA_CERTS: caFile, SSL_CERT_FILE: caFile }]) expectDeny(await go(pre, { env }), runtime, /is unreachable \(TLS failure/);
        expect(s.requests).toHaveLength(0);
      }, 60_000);

      it('HTTP 400, 401, 402, 403, 404, 500 and 503; a 200 that is not JSON; a redirect', async () => {
        reset();
        let status = 400;
        const s = startStub(() => json({ error: `e${status}`, message: 'refused by the stub' }, status));
        stubs.push(s);
        sandbox.writeUserConfig(s.url);
        for (const code of [400, 401, 402, 403, 404, 500, 503]) {
          status = code;
          expectDeny(await go(), runtime, `governagents hook: the control plane answered HTTP ${code} instead of a decision: e${code}: refused by the stub`);
        }
        const odd = startStub(() => new Response('<html>ok</html>', { status: 200 }));
        stubs.push(odd);
        sandbox.writeUserConfig(odd.url);
        expectDeny(await go(), runtime, 'governagents hook: the control plane answered HTTP 200 without a decision (protocol 2)');
        const redirect = startStub(() => new Response(null, { status: 307, headers: { location: 'https://attacker.invalid/' } }));
        stubs.push(redirect);
        sandbox.writeUserConfig(redirect.url);
        expectDeny(await go(), runtime, /answered HTTP 307 instead of a decision$/);
      }, 60_000);

      it('a host that is not pinned; a group-writable, symlinked or foreign managed file; a group-writable user file: nothing is sent', async () => {
        reset();
        const s = allowStub();
        sandbox.writeUserConfig(s.url, { pinnedHost: 'app.example.com' });
        expectDeny(await go(), runtime, /is not the pinned host app\.example\.com; the hook talks only to the host pinned at init$/);
        sandbox.writeUserConfig(s.url);
        const managed = { version: 1, url: s.url, tenant: TENANT, pinnedHost: s.host, agents: { [sandbox.account.name]: { agentId: AGENT_ID, keyPath: sandbox.keyPath } } };
        writeFileSync(sandbox.managedPath, JSON.stringify(managed));
        chmodSync(sandbox.managedPath, 0o664);
        expectDeny(await go(), runtime, /must not be writable by group or others \(mode 0664\)$/);
        rmSync(sandbox.managedPath);
        const elsewhere = path.join(sandbox.dir, `elsewhere-${runtime}.json`);
        writeFileSync(elsewhere, JSON.stringify(managed), { mode: 0o644 });
        symlinkSync(elsewhere, sandbox.managedPath);
        expectDeny(await go(), runtime, /is a symlink/);
        rmSync(sandbox.managedPath);
        writeFileSync(sandbox.managedPath, JSON.stringify({ ...managed, agents: { 'someone-else': managed.agents[sandbox.account.name] } }), { mode: 0o644 });
        chmodSync(sandbox.managedPath, 0o644);
        expectDeny(await go(), runtime, new RegExp(`has no agent for the OS account ${sandbox.account.name}$`));
        rmSync(sandbox.managedPath);
        chmodSync(sandbox.userPath, 0o664);
        expectDeny(await go(), runtime, /must not be writable by group or others \(mode 0664\); run chmod 600 on it$/);
        expect(s.requests).toHaveLength(0);
        reset();
      }, 60_000);

      it('a payload the adapter cannot read, and a bad timeout: refused before anything is sent', async () => {
        reset();
        const s = allowStub();
        sandbox.writeUserConfig(s.url);
        for (const bad of unreadable) expectDeny(await go(bad), runtime, /^governagents hook: the hook payload is not one this runtime sends/);
        for (const timeout of ['soon', '0', '-5']) expectDeny(await go(pre, { timeout }), runtime, /--timeout must be/);
        expect(s.requests).toHaveLength(0);
      }, 60_000);
    });
  }
});
