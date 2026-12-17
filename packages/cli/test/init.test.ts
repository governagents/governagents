/**
 * `governagents init`, against a fake control plane.
 *
 * The fake server answers the device flow, `GET /cli/me`, `POST /cli/self-test`,
 * `POST /cli/agents`, `POST /cli/packs/bind`, the signed `GET /agent/bundle` and
 * `POST /mcp/enroll` (the `--token` path), and records every request. The machine is a throwaway home
 * (`testMachine`), with the real Claude Code and Cursor writers wrapped so their `detect` and
 * `apply` land in the same call log. The keychain is an in-memory store unless a test checks the
 * refusal (the real `openCredentialStore`, with no `secret-tool` and no session bus).
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { generateAgentKeypair, generateEnrollmentToken, verifyFleetClaim } from '@governagents/agent-identity';
import { COMMANDS, runCommand } from '../bin/governagents';
import { INIT_USAGE, initMain, parseInitArgs, type InitDeps } from '../src/commands/init';
import { inviteMain } from '../src/commands/invite';
import { NO_KEYCHAIN_MESSAGE_LINUX, openCredentialStore, type CredentialStore, type StoredCliLogin } from '../src/credentials/store';
import { parseHookConfig } from '../src/hook/config';
import type { InitPrompt } from '../src/init/prompt';
import { readManagedMachineConfig } from '../src/init/managed';
import { USER_INSTALL_TIER_SENTENCE } from '../src/init/summary';
import { writerFor, type ExecFn, type RuntimeWriter, type WriterRuntime } from '../src/writers/index';
import type { CopilotCloudPlan, CopilotCloudResult, CopilotCloudWriter } from '../src/writers/copilot-cloud';
import { testMachine, type TestMachine } from './writers/helpers';
import clientFixture from './fixtures/broker-client-config.json';
import { defaultBrokerSideDoors } from '@governagents/broker';

const ORIGIN = 'https://app.example.test';
const T = '/t/acme/api/v1';
const UID = process.getuid!();
const BUNDLE_KEY = `kid-test-1:${generateAgentKeypair().publicKey}`;

interface Agent { id: string; slug: string; runtime: string; status: string; installSource: string; machine: { id: string; hostname: string }; lastHeartbeatAt: string | null; lastSeenAt: string | null }

interface Server {
  sideDoorsEnabled: boolean;
  calls: string[];
  clientConfig: unknown;
  clientConfigStatus: number;
  me: { mfaEnrolled: boolean; agents: Agent[] };
  /** The self-test answer per runtime (default: denied by coding-agent-critical). */
  selfTest: Record<string, Record<string, unknown>>;
  /** Called on each GET /cli/me (after the answer is built, so a test can change state for the next one). */
  onMe?: (n: number) => void;
  bundle: 'ok' | 'not-configured';
  revoked: string[];
  enrolled: Array<{ token: string; publicKey: string }>;
  rotations: Array<{ agentId: string; publicKey: string }>;
  /** The local profile's `decoysOffered`; null answers the signed GET 404 (no offer). */
  decoysOffered: boolean | null;
  /** The bodies of POST /decoys, and the status it answers. */
  decoyBodies: Array<Record<string, unknown>>;
  decoysStatus: number;
  /** The bodies of POST /cli/machines/{id}/claim, and the status it answers. */
  claims: Array<{ machineId: string; body: Record<string, unknown>; authorization: string | null }>;
  claimStatus: number;
  fetch: typeof fetch;
}

/** The fingerprint key the fake local profile carries. */
const DECOY_TEST_KEY = Buffer.alloc(32, 7).toString('base64url');

function fakeServer(): Server {
  let meCount = 0;
  let agentN = 0;
  const s: Server = {
    sideDoorsEnabled: false,
    calls: [],
    clientConfig: { sources: [] },
    clientConfigStatus: 200,
    me: { mfaEnrolled: true, agents: [] },
    selfTest: {},
    bundle: 'ok',
    revoked: [],
    enrolled: [],
    rotations: [],
    decoysOffered: null,
    decoyBodies: [],
    decoysStatus: 201,
    claims: [],
    claimStatus: 200,
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const method = (init?.method ?? 'GET').toUpperCase();
      const p = url.pathname;
      s.calls.push(`${method} ${p}`);
      const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
      const body = typeof init?.body === 'string' ? init.body : '';
      if (p === '/t/acme/broker/side-doors') {
        if (!new Headers(init?.headers).get('x-swayantra-signature')) return json(401, { error: 'unsigned' });
        return json(200, { sideDoors: { ...defaultBrokerSideDoors(), enabled: s.sideDoorsEnabled }, nonceMaxSeconds: 600 });
      }
      if (p === '/t/acme/broker/client-config') {
        if (!new Headers(init?.headers).get('x-swayantra-signature')) return json(401, { error: 'unsigned' });
        return json(s.clientConfigStatus, s.clientConfig);
      }
      if (p === '/api/v1/cli/device/code') return json(200, { device_code: 'dc-test', user_code: 'BCDF-GHJK', verification_uri: `${ORIGIN}/device`, expires_in: 600, interval: 5 });
      if (p === '/api/v1/cli/device/token') {
        const n = s.calls.filter((c) => c.endsWith('/device/token')).length;
        if (n === 1) return json(400, { error: 'authorization_pending' });
        return json(200, { access_token: `swyc_access_test_${n}`, refresh_token: `swyc_refresh_test_${n}`, token_type: 'Bearer', expires_in: 3600, tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@example.test' }, apiBase: ORIGIN });
      }
      const auth = new Headers(init?.headers).get('authorization');
      if (p === `${T}/cli/session/revoke`) { s.revoked.push(auth ?? ''); return json(200, { revoked: true }); }
      if (p === `${T}/cli/me`) {
        const answer = json(200, { user: { id: 'usr-1', email: 'dev@example.test', role: 'developer' }, tenant: { slug: 'acme', name: 'Acme' }, apiBase: ORIGIN, mfaEnrolled: s.me.mfaEnrolled, login: { id: 'cli-1' }, agents: s.me.agents.map((a) => ({ ...a })) });
        s.onMe?.(++meCount);
        return answer;
      }
      if (p === `${T}/cli/self-test`) {
        const runtime = (JSON.parse(body) as { runtime: string }).runtime;
        return json(200, s.selfTest[runtime] ?? { outcome: 'denied', mode: 'enforce', wouldDeny: true, decisionId: `dec-${runtime}`, reason: 'policy', policies: ['coding-agent-critical'], riskIds: ['fs.delete-recursive'], runtime, command: 'rm -rf ~' });
      }
      if (p === `${T}/cli/packs/bind`) return json(200, { bound: true, packs: [{ slug: 'coding-agent-critical', mode: 'enforce' }] });
      if (p === `${T}/cli/agents`) {
        const b = JSON.parse(body) as { runtime: string; publicKey: string; machine: { machineKeyHash: string; hostname: string } };
        let a = s.me.agents.find((x) => x.runtime === b.runtime);
        const created = !a;
        if (!a) {
          agentN++;
          a = { id: `00000000-0000-4000-8000-00000000000${agentN}`, slug: `${b.runtime}-devbox-${b.machine.machineKeyHash.slice(0, 6)}`, runtime: b.runtime, status: 'active', installSource: 'cli', machine: { id: 'mch-1', hostname: b.machine.hostname }, lastHeartbeatAt: null, lastSeenAt: null };
          s.me.agents.push(a);
        }
        return json(created ? 201 : 200, { agent: { id: a.id, slug: a.slug, runtime: a.runtime, status: a.status }, key: { id: `10000000-0000-4000-8000-00000000000${agentN}`, fingerprint: `fp-${agentN}` }, machine: { id: 'mch-1', hostname: b.machine.hostname }, created, keyAdded: created, seat: { id: 'seat-1', kind: 'developer', overCap: false, created: agentN === 1 }, tenant: { slug: 'acme' }, apiBase: ORIGIN });
      }
      const rotate = /^\/t\/acme\/api\/v1\/cli\/agents\/([^/]+)\/keys$/.exec(p);
      if (rotate) { s.rotations.push({ agentId: rotate[1]!, publicKey: (JSON.parse(body) as { publicKey: string }).publicKey }); return json(201, { agent: { id: rotate[1] }, key: { id: '20000000-0000-4000-8000-000000000001', fingerprint: 'fp-new' }, previousKeyIds: [] }); }
      if (/^\/t\/acme\/api\/v1\/cli\/agents\/[^/]+\/keys\/[^/]+\/confirm$/.test(p)) return json(200, { confirmed: true, revokedKeyIds: ['10000000-0000-4000-8000-000000000001'] });
      if (p === '/t/acme/agent/bundle') {
        if (!new Headers(init?.headers).get('x-swayantra-signature')) return json(401, { error: 'unsigned' });
        return s.bundle === 'ok' ? json(200, { bundle: 'syb1.x', seq: 1, signingKey: { kid: 'kid-test-1', publicKey: BUNDLE_KEY.split(':')[1], entry: BUNDLE_KEY } }) : json(503, { error: 'offline-bundle-not-configured' });
      }
      // The signed local profile, the CLI token refresh and the decoy registration.
      if (p === '/t/acme/agent/local-profile') {
        const agentId = new Headers(init?.headers).get('x-swayantra-agent');
        if (!new Headers(init?.headers).get('x-swayantra-signature') || !agentId) return json(401, { error: 'unsigned' });
        if (s.decoysOffered === null) return json(404, { error: 'not-found' });
        return json(200, { v: 1, tenant: 'acme', agentId, issuedAt: '2026-10-19T10:00:00.000Z', refreshAfterSeconds: 3600, fingerprintKey: { kid: 'dfk1-test', key: DECOY_TEST_KEY }, detectors: [], actions: {}, fixtureContexts: [], promptExcerptOnBlock: false, dlpProfileHash: 'a'.repeat(64), detectorCatalogVersion: 5, decoysOffered: s.decoysOffered });
      }
      if (p === `${T}/cli/token/refresh`) return json(200, { access_token: 'swyc_access_refreshed', refresh_token: 'swyc_refresh_refreshed', token_type: 'Bearer', expires_in: 3600, apiBase: ORIGIN });
      if (p === `${T}/decoys` && method === 'POST') {
        s.decoyBodies.push({ ...(JSON.parse(body) as Record<string, unknown>), authorization: auth });
        return s.decoysStatus === 201 ? json(201, { decoys: [] }) : json(s.decoysStatus, { error: 'insufficient-scope', detail: 'This CLI login lacks the cli.decoys.register scope.' });
      }
      // The managed-machine claim.
      const claimPath = /^\/t\/acme\/api\/v1\/cli\/machines\/([^/]+)\/claim$/.exec(p);
      if (claimPath && method === 'POST') {
        s.claims.push({ machineId: claimPath[1]!, body: JSON.parse(body) as Record<string, unknown>, authorization: auth });
        if (s.claimStatus !== 200) return json(s.claimStatus, { type: 'about:blank', title: 'Claim not signed by this machine', status: s.claimStatus, detail: 'The claim must be signed with one of your OS account\'s fleet agent keys on this machine.', reason: 'claim-signature-invalid' });
        return json(200, { machine: { id: claimPath[1], hostname: 'mdm-mac' }, machineUser: 'dev', agents: [{ id: '50000000-0000-4000-8000-000000000001', slug: 'claude-code-dev-mdm-mac-abcdef', runtime: 'claude-code', status: 'active', ownerUserId: 'usr-1' }], bound: ['50000000-0000-4000-8000-000000000001'], alreadyOwned: [] });
      }
      if (p === '/t/acme/mcp/enroll') {
        const b = JSON.parse(body) as { token: string; publicKey: string };
        s.enrolled.push(b);
        return json(201, { agentId: '30000000-0000-4000-8000-000000000001', agentSlug: 'ci-claude', keyId: '40000000-0000-4000-8000-000000000001', fingerprint: 'fp-ci' });
      }
      return json(404, { error: 'not-found', path: p });
    }) as typeof fetch,
  };
  return s;
}

function memoryStore(): CredentialStore & { held: StoredCliLogin | null } {
  const st = {
    backend: 'macos-keychain' as const,
    isolation: 'code-signature-bypassable' as const,
    held: null as StoredCliLogin | null,
    read: async () => st.held,
    write: async (l: StoredCliLogin) => { st.held = l; },
    delete: async () => { const had = st.held !== null; st.held = null; return had; },
  };
  return st;
}

interface Fx {
  m: TestMachine;
  server: Server;
  store: ReturnType<typeof memoryStore>;
  out: string[];
  err: string[];
  opened: string[];
  answers: boolean[];
  /** What `prompt.enter` does: never resolve (until aborted), or say Enter at once. */
  enter: 'never' | 'now';
  versions: Record<string, string>;
  deps(over?: Partial<InitDeps>): Partial<InitDeps>;
  run(args: string[], over?: Partial<InitDeps>): Promise<number | 'usage'>;
  file(rel: string): string;
  /** stdout lines as JSON (`--non-interactive`). */
  events(): Array<Record<string, unknown>>;
}

let fx: Fx | undefined;
afterEach(() => { fx?.m.cleanup(); fx = undefined; });

function machine(opts: { runtimes?: WriterRuntime[] } = {}): Fx {
  const m = testMachine();
  const server = fakeServer();
  const store = memoryStore();
  const bin = path.join(m.root, 'runtime-bin');
  mkdirSync(bin);
  const versions: Record<string, string> = { claude: '2.1.299 (Claude Code)', 'cursor-agent': '2026.10.14-0f9edde' };
  for (const name of Object.keys(versions)) writeFileSync(path.join(bin, name), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  const exec: ExecFn = (file) => (versions[path.basename(file)] ? { status: 0, stdout: `${versions[path.basename(file)]}\n`, stderr: '' } : { status: 127, stdout: '', stderr: 'not found' });
  let clock = Date.parse('2026-10-19T10:00:00Z');
  const f: Fx = {
    m, server, store, out: [], err: [], opened: [], answers: [], enter: 'never', versions,
    deps: (over = {}) => {
      const prompt: InitPrompt = {
        confirm: async () => (f.answers.length ? f.answers.shift()! : true),
        enter: (signal) => (f.enter === 'now' ? Promise.resolve('enter') : new Promise((resolve) => signal.addEventListener('abort', () => resolve('aborted'), { once: true }))),
        close: () => {},
      };
      const wrap = (w: RuntimeWriter): RuntimeWriter => ({
        runtime: w.runtime,
        mode: w.mode,
        detect: async () => { server.calls.push(`detect:${w.runtime}`); return w.detect(); },
        plan: (ctx) => w.plan(ctx),
        apply: async (plan) => { server.calls.push(`apply:${w.runtime}`); return w.apply(plan); },
        remove: () => w.remove(),
        verify: (ctx) => w.verify(ctx),
      });
      return {
        out: (l) => f.out.push(l),
        err: (l) => f.err.push(l),
        prompt,
        openUrl: (u) => { f.opened.push(u); return true; },
        openStore: async () => ({ ok: true, store, warning: null }),
        fetch: server.fetch,
        brokerFetch: async (url, init) => server.fetch(url, { method: init.method, headers: init.headers, body: init.body, signal: init.signal }),
        sleep: async (ms) => { clock += ms; },
        now: () => clock,
        home: m.home,
        account: () => ({ name: 'dev', uid: UID, home: m.home }),
        uid: UID,
        cwd: m.project,
        writerEnv: (mode) => m.env(mode, { exec, vars: { PATH: `${bin}:/usr/bin:/bin` } }),
        writer: (runtime, env) => wrap(writerFor(runtime, env)),
        installDaemon: async () => { server.calls.push('daemon:install'); },
        runtimes: opts.runtimes ?? ['claude-code', 'cursor'],
        device: { hostname: 'devbox', os: 'linux', arch: 'x64', clientVersion: '0.2.0' },
        lock: { withLock: (fn) => fn() },
        managedConfigExists: () => false,
        readManagedConfig: () => ({ ok: false, reason: 'test: no managed file' }),
        writeSkills: () => [],
        pollMs: 3_000,
        // No git or gh here; `copilot-cloud.test.ts` drives the real writer.
        copilotCloud: { plan: () => { server.calls.push('copilot-cloud:plan'); return { state: 'skipped', reason: 'not-github', detail: 'no remote of the test project is a GitHub repository' }; }, apply: () => { throw new Error('not planned'); } },
        ...over,
      };
    },
    run: (args, over) => initMain(args, f.deps(over)),
    file: (rel) => (rel.startsWith('~/') ? path.join(m.home, rel.slice(2)) : path.join(m.project, rel)),
    events: () => f.out.map((l) => JSON.parse(l) as Record<string, unknown>),
  };
  fx = f;
  return f;
}

const idx = (calls: string[], c: string) => { const i = calls.indexOf(c); if (i < 0) throw new Error(`${c} not called: ${calls.join(', ')}`); return i; };
const summaryOf = (f: Fx) => f.events().find((e) => e.event === 'summary') as { ok: boolean; text: string[]; summary: Record<string, unknown> } | undefined;

describe('governagents init: native provider profiles', () => {
  it('reads signed metadata for every enrolled runtime and writes native profiles', async () => {
    const f = machine();
    f.server.clientConfig = clientFixture;
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    expect(f.server.calls.filter((c) => c === 'GET /t/acme/broker/client-config')).toHaveLength(2);
    expect(readFileSync(f.file('~/.aws/config'), 'utf8')).toContain('[profile swayantra-team-aws]');
    expect(readFileSync(f.file('~/.kube/config'), 'utf8')).toContain('kube-credentials');
  });
  it('applies the signed tenant opt-in without enabling the developer sandbox itself', async () => {
    const f = machine({ runtimes: ['claude-code'] });
    f.server.sideDoorsEnabled = true;
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const doc = JSON.parse(readFileSync(f.file('~/.claude/settings.json'), 'utf8'));
    expect(doc.permissions.deny).toContain('Read(~/.aws/credentials)');
    expect(doc.sandbox).toBeUndefined();
  });
  it('reports a signed metadata failure rather than claiming setup succeeded', async () => {
    const f = machine();
    f.server.clientConfigStatus = 503;
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(1);
    expect(JSON.stringify(f.events())).toContain('native provider');
    expect(existsSync(f.file('~/.aws/config'))).toBe(false);
  });
});

describe('governagents init: the nine steps, in order', () => {
  it('login, /cli/me, self-test, detect, register, factor check, writes, heartbeat poll; and the config the hook reads', async () => {
    const f = machine();
    // The Claude Code agent's SessionStart arrives on the second poll after the write; Cursor's never.
    f.server.onMe = (n) => { if (n === 4) { const a = f.server.me.agents.find((x) => x.runtime === 'claude-code'); if (a) a.lastHeartbeatAt = '2026-10-19T10:05:00.000Z'; } };
    expect(await f.run(['--url', ORIGIN, '--non-interactive', '--wait', '30'])).toBe(0);
    const c = f.server.calls;
    const order = ['POST /api/v1/cli/device/code', 'POST /api/v1/cli/device/token', `GET ${T}/cli/me`, `POST ${T}/cli/self-test`, 'detect:claude-code', `POST ${T}/cli/agents`].map((x) => idx(c, x));
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    // every detect before any registration, every self-test before any registration
    expect(c.lastIndexOf('detect:cursor')).toBeLessThan(idx(c, `POST ${T}/cli/agents`));
    expect(c.lastIndexOf(`POST ${T}/cli/self-test`)).toBeLessThan(idx(c, `POST ${T}/cli/agents`));
    expect(c.filter((x) => x === `POST ${T}/cli/self-test`)).toHaveLength(2); // Claude Code's shell, then Cursor's
    // the factor check (GET /cli/me) after the registrations, then the bundle key, then the writes, then the polls
    const lastRegister = c.lastIndexOf(`POST ${T}/cli/agents`);
    const factor = c.indexOf(`GET ${T}/cli/me`, lastRegister);
    expect(factor).toBeGreaterThan(lastRegister);
    expect(idx(c, 'GET /t/acme/agent/bundle')).toBeGreaterThan(factor);
    expect(idx(c, 'apply:claude-code')).toBeGreaterThan(idx(c, 'GET /t/acme/agent/bundle'));
    expect(c.indexOf(`GET ${T}/cli/me`, c.indexOf('apply:cursor'))).toBeGreaterThan(c.indexOf('apply:cursor'));

    // ~/.governagents/config.json: the 1.4 format, pinned, one agent per runtime, the own key id and the bundle key; 0600
    const cfgFile = f.file('~/.governagents/config.json');
    expect(statSync(cfgFile).mode & 0o777).toBe(0o600);
    const doc = JSON.parse(readFileSync(cfgFile, 'utf8')) as Record<string, unknown>;
    const [claude, cursor] = f.server.me.agents;
    expect(doc).toEqual({
      version: 1,
      url: ORIGIN,
      tenant: 'acme',
      agentId: claude!.id,
      keyPath: `~/.governagents/keys/${claude!.id}.pem`,
      keyId: '10000000-0000-4000-8000-000000000001',
      pinnedHost: 'app.example.test',
      bundlePublicKeys: [BUNDLE_KEY],
      runtimeAgents: { 'claude-code': { agentId: claude!.id, keyPath: `~/.governagents/keys/${claude!.id}.pem` }, cursor: { agentId: cursor!.id, keyPath: `~/.governagents/keys/${cursor!.id}.pem` } },
      activationInstalls: { 'claude-code': expect.stringMatching(/^[0-9a-f-]{36}$/), cursor: expect.stringMatching(/^[0-9a-f-]{36}$/) },
    });
    const parsed = parseHookConfig(readFileSync(cfgFile, 'utf8'), { source: 'user', account: { name: 'dev', uid: UID, home: f.m.home }, path: cfgFile });
    expect(parsed.ok).toBe(true);
    for (const a of [claude!, cursor!]) expect(statSync(f.file(`~/.governagents/keys/${a.id}.pem`)).mode & 0o777).toBe(0o600);
    // the runtimes' files carry the hook
    expect(readFileSync(f.file('~/.claude/settings.json'), 'utf8')).toContain(`${f.m.binary} hook claude-code --timeout 600`);
    expect(readFileSync(f.file('~/.cursor/hooks.json'), 'utf8')).toContain(`${f.m.binary} hook cursor --timeout`);
    // the login went to the keychain store
    expect(f.store.held?.tenant.slug).toBe('acme');
    // the heartbeat: Claude Code seen, Cursor not yet seen
    const beats = f.events().filter((e) => e.event === 'heartbeat').map((e) => [e.runtime, e.state]);
    expect(beats).toEqual([['claude-code', 'seen'], ['cursor', 'not-yet-seen']]);
    const s = summaryOf(f)!;
    expect(s.ok).toBe(true);
    expect(s.text.join('\n')).toContain('live: the hook reported in at 2026-10-19T10:05:00.000Z');
    expect(s.text.join('\n')).toContain('not yet seen: no SessionStart heartbeat since the configs were written. Open a new Grok Build (Cursor) session');
  });

  it('a re-run is idempotent: the same agents (their keys sent again), the same files, nothing new registered', async () => {
    const f = machine();
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const first = readFileSync(f.file('~/.claude/settings.json'), 'utf8');
    const agents = f.server.me.agents.map((a) => a.id);
    f.out.length = 0;
    expect(await f.run(['--non-interactive'])).toBe(0); // the url comes from the config now
    expect(f.server.me.agents.map((a) => a.id)).toEqual(agents);
    expect(readFileSync(f.file('~/.claude/settings.json'), 'utf8')).toBe(first);
    expect(f.events().filter((e) => e.event === 'register').map((e) => e.created)).toEqual([false, false]);
    // the login this machine held before is revoked once the new one is stored
    expect(f.server.revoked).toEqual(['Bearer swyc_access_test_2']);
  });

  it('--run-info adds the --run-env word to this machine\'s hook commands; a later init keeps it, --no-run-info drops it', async () => {
    expect(parseInitArgs(['--run-info'])).toMatchObject({ runInfo: true });
    expect(parseInitArgs(['--no-run-info'])).toMatchObject({ runInfo: false });
    expect(parseInitArgs([])!.runInfo).toBeUndefined();
    expect(parseInitArgs(['--run-info', '--no-run-info'])).toBeNull();
    expect(parseInitArgs(['--no-run-info', '--run-info'])).toBeNull();
    expect(parseInitArgs(['--run-info', '--run-info'])).toBeNull();
    const f = machine();
    expect(await f.run(['--url', ORIGIN, '--non-interactive', '--run-info'])).toBe(0);
    const on = readFileSync(f.file('~/.claude/settings.json'), 'utf8');
    expect(on).toContain(`${f.m.binary} hook claude-code --timeout 600 --run-env \\"CLAUDE_CODE_ENTRYPOINT=$CLAUDE_CODE_ENTRYPOINT,`);
    expect(readFileSync(f.file('~/.cursor/hooks.json'), 'utf8')).toContain(' --run-env ');
    expect(await f.run(['--non-interactive'])).toBe(0);
    expect(readFileSync(f.file('~/.claude/settings.json'), 'utf8')).toBe(on);
    expect(await f.run(['--non-interactive', '--no-run-info'])).toBe(0);
    const off = readFileSync(f.file('~/.claude/settings.json'), 'utf8');
    expect(off).not.toContain('--run-env');
    expect(off).toContain(`${f.m.binary} hook claude-code --timeout 600"`);
  });
});

describe('init --local', () => {
  it('takes no workspace words', () => {
    expect(parseInitArgs(['--local'])).toMatchObject({ local: true });
    expect(parseInitArgs(['--local', '--non-interactive'])).toMatchObject({ local: true, nonInteractive: true });
    for (const extra of [['--url', ORIGIN], ['--repo'], ['--rotate-key'], ['--wait', '5'], ['--allow-file-credentials'], ['--run-info']]) expect(parseInitArgs(['--local', ...extra])).toBeNull();
  });

  it('writes the hooks and the local config with no login, no server call, no daemon and no credential helper', async () => {
    const f = machine();
    expect(await f.run(['--local', '--non-interactive'])).toBe(0);
    expect(f.server.calls.filter((c) => !/^(detect|apply):/.test(c))).toEqual([]);
    expect(f.store.held).toBeNull();
    const cfg = f.file('~/.governagents/config.json');
    expect(JSON.parse(readFileSync(cfg, 'utf8'))).toEqual({ version: 1, mode: 'local', whenItCannotAsk: 'allow' });
    expect(statSync(cfg).mode & 0o777).toBe(0o600);
    expect(readFileSync(f.file('~/.claude/settings.json'), 'utf8')).toContain(`${f.m.binary} hook claude-code --timeout 600`);
    expect(readFileSync(f.file('~/.cursor/hooks.json'), 'utf8')).toContain(`${f.m.binary} hook cursor --timeout`);
    expect(existsSync(f.file('~/.gitconfig'))).toBe(false);
    expect(summaryOf(f)!.text.join('\n')).toContain('Local mode is on. No account was made');
    // Again: the same, and a setting the person changed is kept.
    writeFileSync(cfg, JSON.stringify({ version: 1, mode: 'local', whenItCannotAsk: 'deny' }));
    expect(await f.run(['--local', '--non-interactive'])).toBe(0);
    expect(JSON.parse(readFileSync(cfg, 'utf8')).whenItCannotAsk).toBe('deny');
  });

  it('declined on a terminal, it writes nothing', async () => {
    const f = machine();
    f.answers = [false];
    expect(await f.run(['--local'])).toBe(1);
    for (const rel of ['~/.claude/settings.json', '~/.cursor/hooks.json', '~/.governagents/config.json']) expect(existsSync(f.file(rel))).toBe(false);
  });

  it('a machine connected to a workspace stays connected; a machine in local mode connects with a plain init', async () => {
    const f = machine();
    expect(await f.run(['--local', '--non-interactive'])).toBe(0);
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const before = readFileSync(f.file('~/.governagents/config.json'), 'utf8');
    expect(JSON.parse(before)).toMatchObject({ tenant: 'acme', url: ORIGIN });
    expect(JSON.parse(before).mode).toBeUndefined();
    expect(await f.run(['--local', '--non-interactive'])).toBe(1);
    expect(readFileSync(f.file('~/.governagents/config.json'), 'utf8')).toBe(before);
    expect(String(f.events().at(-1)!.message)).toContain('already connected to a workspace');
  });

  it('a managed machine is left alone', async () => {
    const f = machine();
    expect(await f.run(['--local', '--non-interactive'], { managedConfigExists: () => true })).toBe(1);
    expect(existsSync(f.file('~/.governagents/config.json'))).toBe(false);
  });
});

describe('the self-test gates every write', () => {
  const NOT_DENIED: Array<Record<string, unknown>> = [
    { outcome: 'allowed', mode: 'observe', wouldDeny: true, reason: 'policy', policies: ['coding-agent-critical'] },
    { outcome: 'allowed', mode: 'observe', wouldDeny: true, observeTrial: true, reason: 'policy' },
    { outcome: 'allowed', mode: 'enforce', wouldDeny: false, reason: 'policy' },
    { outcome: 'gated', mode: 'approve', wouldDeny: true, reason: 'policy' },
  ];

  for (const answer of NOT_DENIED) {
    it(`${JSON.stringify(answer)} stops before anything is detected, registered or written, and says why`, async () => {
      const f = machine();
      f.server.selfTest['claude-code'] = answer;
      expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(1);
      expect(f.server.calls.some((c) => c.startsWith('detect:') || c.endsWith('/cli/agents') || c.startsWith('apply:'))).toBe(false);
      for (const rel of ['~/.claude/settings.json', '~/.cursor/hooks.json', '~/.governagents/config.json']) expect(existsSync(f.file(rel))).toBe(false);
      const stopped = f.events().find((e) => e.event === 'stopped')!;
      expect(stopped).toMatchObject({ step: 'self-test', wroteNothing: true });
      expect(String(stopped.message)).toContain('The self-test was not denied');
      expect(String(stopped.message)).toContain('Nothing was written');
      if (answer.outcome === 'allowed' && answer.wouldDeny) expect(String(stopped.message)).toContain('in observe mode, so it only records');
      if (answer.outcome === 'gated') expect(String(stopped.message)).toContain('gated for an approval, not denied');
    });
  }

  it('a detected runtime whose own self-test is not denied stops before any registration', async () => {
    const f = machine();
    f.server.selfTest.cursor = { outcome: 'allowed', mode: 'observe', wouldDeny: true };
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(1);
    expect(f.server.calls).toContain('detect:cursor');
    expect(f.server.calls.some((c) => c.endsWith('/cli/agents'))).toBe(false);
    expect(existsSync(f.file('~/.governagents/config.json'))).toBe(false);
    // on a terminal it prints why on stderr
    const g = machine();
    g.server.selfTest['claude-code'] = { outcome: 'allowed', mode: 'observe', wouldDeny: true };
    expect(await g.run(['--url', ORIGIN])).toBe(1);
    expect(g.err.join('\n')).toContain('governagents init: stopped (self-test): The self-test was not denied');
  });

  it('denied with observeTrial continues, and the summary says the approval-tier packs are observe-only while the floor still blocks', async () => {
    const f = machine();
    f.server.selfTest['claude-code'] = { outcome: 'denied', mode: 'enforce', wouldDeny: true, reason: 'policy', observeTrial: true };
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const text = summaryOf(f)!.text.join('\n');
    expect(text).toContain('observe-only trial: the approval-tier packs only record what they would have stopped. The safety floor still blocks');
    expect(existsSync(f.file('~/.governagents/config.json'))).toBe(true);
  });

  it('a workspace with no bindings (no-policy) is offered the packs; after binding, the self-test runs again', async () => {
    const f = machine();
    f.server.selfTest['claude-code'] = { outcome: 'denied', mode: 'enforce', wouldDeny: true, reason: 'no-policy' };
    const origFetch = f.server.fetch;
    f.server.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (new URL(String(input)).pathname === `${T}/cli/packs/bind`) delete f.server.selfTest['claude-code'];
      return origFetch(input, init);
    }) as typeof fetch;
    expect(await f.run(['--url', ORIGIN])).toBe(0);
    const c = f.server.calls;
    expect(c.filter((x) => x === `POST ${T}/cli/self-test`).length).toBeGreaterThanOrEqual(2);
    expect(idx(c, `POST ${T}/cli/packs/bind`)).toBeLessThan(c.lastIndexOf(`POST ${T}/cli/self-test`));
    // declined: no bind, and the summary says every call is denied (no-policy)
    const g = machine();
    g.server.selfTest['claude-code'] = { outcome: 'denied', mode: 'enforce', wouldDeny: true, reason: 'no-policy' };
    g.answers = [true, false];
    expect(await g.run(['--url', ORIGIN])).toBe(0);
    expect(g.server.calls).not.toContain(`POST ${T}/cli/packs/bind`);
    expect(g.out.join('\n')).toContain('every call is denied (no-policy) until an admin binds the coding-agent packs');
  });
});

describe('the login and the workspace', () => {
  it('with no keychain and no --allow-file-credentials, init stops before the login and names Secret Service', async () => {
    const f = machine();
    const empty = path.join(f.m.root, 'no-keychain');
    mkdirSync(empty);
    const openStore = (o: { allowFileCredentials: boolean }) => openCredentialStore({ platform: 'linux', searchPath: [empty], hasSessionBus: () => false, home: f.m.home, allowFileCredentials: o.allowFileCredentials });
    expect(await f.run(['--url', ORIGIN], { openStore })).toBe(1);
    expect(f.server.calls).toEqual([]);
    expect(f.err.join('\n')).toContain(NO_KEYCHAIN_MESSAGE_LINUX);
    expect(f.err.join('\n')).toContain('Secret Service');
    expect(existsSync(f.file('~/.governagents/credentials.json'))).toBe(false);
    // with the flag: the 0600 file, and a warning in the summary
    expect(await f.run(['--url', ORIGIN, '--allow-file-credentials'], { openStore })).toBe(0);
    expect(statSync(f.file('~/.governagents/credentials.json')).mode & 0o777).toBe(0o600);
    expect(f.out.join('\n')).toContain('Any process running as your user can read it');
  });

  it('prints who signed in and in which workspace, and stops, signed out, when the user says no', async () => {
    const f = machine();
    f.answers = [false];
    expect(await f.run(['--url', ORIGIN])).toBe(1);
    expect(f.out.join('\n')).toContain('To sign in, open https://app.example.test/device and enter the code:');
    expect(f.out.join('\n')).toContain('Signed in as dev@example.test in Acme (acme).');
    expect(f.server.revoked).toHaveLength(1);
    expect(f.store.held).toBeNull();
    expect(f.server.calls.some((c) => c.endsWith('/cli/self-test'))).toBe(false);
    expect(f.err.join('\n')).toContain('nothing was written');
  });

  it('refuses, non-interactively, to re-pin a hook pinned to another host', async () => {
    const f = machine();
    mkdirSync(f.file('~/.governagents'), { recursive: true });
    writeFileSync(f.file('~/.governagents/config.json'), JSON.stringify({ version: 1, url: 'https://other.example.test', tenant: 'acme', agentId: 'a', keyPath: '~/k.pem', pinnedHost: 'other.example.test' }), { mode: 0o600 });
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(1);
    expect(String(f.events().find((e) => e.event === 'stopped')!.message)).toContain('pinned to other.example.test, and this login is for app.example.test');
    expect(f.server.calls.some((c) => c.endsWith('/cli/self-test'))).toBe(false);
  });

  it('a managed machine whose file cannot be used for this account stops before any call, and --repo writes nothing there; and init needs to know the control plane', async () => {
    const f = machine();
    expect(await f.run(['--url', ORIGIN], { managedConfigExists: () => true })).toBe(1);
    expect(f.server.calls).toEqual([]);
    expect(f.err.join('\n')).toContain('managed install');
    expect(f.err.join('\n')).toContain('test: no managed file');
    // 5.7.1: --repo on a managed machine is left to its device management.
    expect(await f.run(['--url', ORIGIN, '--repo'], { managedConfigExists: () => true })).toBe(1);
    expect(f.server.calls).toEqual([]);
    expect(f.err.join('\n')).toContain('writes nothing here');
    expect(await f.run([])).toBe(1);
    expect(f.err.join('\n')).toContain('Pass --url https://');
  });
});

describe('the factor, the summary and the flags', () => {
  it('no factor: the browser opens on the security page; a skip is reported in the summary', async () => {
    const f = machine();
    f.server.me.mfaEnrolled = false;
    f.enter = 'now';
    expect(await f.run(['--url', ORIGIN])).toBe(0);
    expect(f.opened).toEqual([`${ORIGIN}/t/acme/admin/security`]);
    expect(f.out.join('\n')).toContain('self-approval stays unavailable: you cannot approve your own agents\' requests until you enroll one at https://app.example.test/t/acme/admin/security');
    // enrolled while init waits: no such line
    const g = machine();
    g.server.me.mfaEnrolled = false;
    g.server.onMe = (n) => { if (n === 3) g.server.me.mfaEnrolled = true; };
    expect(await g.run(['--url', ORIGIN, '--wait', '0'])).toBe(0);
    expect(g.out.join('\n')).not.toContain('self-approval stays unavailable');
    // non-interactive: skipped, with the url
    const h = machine();
    h.server.me.mfaEnrolled = false;
    expect(await h.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    expect(h.events().find((e) => e.event === 'factor')).toMatchObject({ enrolled: false, skipped: true, url: `${ORIGIN}/t/acme/admin/security` });
    expect(summaryOf(h)!.text.join('\n')).toContain('self-approval stays unavailable');
  });

  it('the summary: the T5 sentence, the ways around it on each detected runtime, the console and the managed install; Claude Code before v2.1.295 fails open', async () => {
    const f = machine();
    f.versions.claude = '2.1.200 (Claude Code)';
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const text = summaryOf(f)!.text.join('\n');
    expect(text).toContain(USER_INSTALL_TIER_SENTENCE);
    expect(USER_INSTALL_TIER_SENTENCE).toContain('It checks every call it sees and blocks what policy denies. It does not claim that every call is checked.');
    expect(text).toContain('- Claude Code: a project\'s `disableAllHooks`');
    expect(text).toContain('- Claude Code: starting `claude --bare`, or `claude --settings <file>`');
    expect(text).toContain('- Grok Build (Cursor): ');
    expect(text).not.toContain('- ChatGPT (Codex): ');
    expect(text).toContain('WARNING: Claude Code 2.1.200 is older than v2.1.295: if the hook cannot start or crashes, the call runs unchecked (fail open)');
    expect(text).toContain(`Console: ${ORIGIN}/t/acme/admin`);
    expect(text).toContain('managed install through device management (MDM): it is T2 for the critical tier, plus T3 or T4 hooks');
    // Codex detected: its trust step is a printed next step, not a failed install
    const g = machine({ runtimes: ['claude-code', 'codex'] });
    g.versions.codex = 'codex-cli 0.162.1';
    writeFileSync(path.join(g.m.root, 'runtime-bin', 'codex'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    expect(await g.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const gt = summaryOf(g)!.text.join('\n');
    expect(gt).toContain('- ChatGPT (Codex): the trust step');
    expect(gt).toMatch(/next: .*\/hooks/);
    expect(gt).toContain('not verified here: the hooks of ChatGPT (Codex) have no session-start event to report in with');
  });

  it('--non-interactive: every stdout line is JSON, the device line first; the plans are printed and applied', async () => {
    const f = machine();
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const ev = f.events();
    expect(Object.keys(ev[0]!).sort()).toEqual(['next_step', 'user_code', 'verification_uri']);
    expect(ev.filter((e) => e.event === 'plan' && e.runtime).map((e) => e.runtime)).toEqual(['claude-code', 'cursor']);
    expect(ev.filter((e) => e.event === 'apply').map((e) => e.runtime)).toEqual(['claude-code', 'cursor']);
    expect(ev.at(-1)!.event).toBe('summary');
    expect(f.err).toEqual([]);
    // the skill file is not written without a terminal; the summary says how
    expect(summaryOf(f)!.text.join('\n')).toContain('governagents docs agents --scope user');
  });

  it('there is no observe-only or trial flag: each is an unknown word (usage, exit 1)', async () => {
    for (const args of [['--observe'], ['--observe-only'], ['--trial'], ['--observe-trial'], ['--mode', 'observe'], ['--url', ORIGIN, '--observe']]) expect(parseInitArgs(args)).toBeNull();
    const f = machine();
    expect(await f.run(['--observe'])).toBe('usage');
    expect(f.server.calls).toEqual([]);
    const err: string[] = [];
    expect(await runCommand('init', ['--observe'], { out: () => {}, err: (t) => err.push(t) })).toBe(1);
    expect(err.join('\n')).toContain('init [--url <origin>]');
    // the flags that exist, and their combinations
    expect(parseInitArgs(['--dir', 'x'])).toBeNull();
    expect(parseInitArgs(['--token', 'swye_x'])).toBeNull();
    expect(parseInitArgs(['--tenant', 'acme'])).toBeNull();
    expect(parseInitArgs(['--wait', '99999'])).toBeNull();
    expect(parseInitArgs(['--rotate-key', '--repo'])).toBeNull();
    expect(parseInitArgs(['--repo', '--dir', 'x', '--wait', '10'])).toMatchObject({ repo: true, dir: 'x', wait: 10 });
    // the dispatcher's usage lines are the command's
    expect(COMMANDS.init!.usage).toEqual([...INIT_USAGE]);
  });

  it('--repo writes the repository\'s files instead of the user\'s settings', async () => {
    const f = machine();
    mkdirSync(path.join(f.m.project, '.git'));
    expect(await f.run(['--url', ORIGIN, '--non-interactive', '--repo'])).toBe(0);
    const project = JSON.parse(readFileSync(f.file('.claude/settings.json'), 'utf8')) as { hooks: { PreToolUse: Array<{ hooks: Array<{ command: string }> }> } };
    expect(project.hooks.PreToolUse[0]!.hooks[0]!.command).toBe('/usr/bin/env -i "$HOME/.governagents/bin/governagents" hook claude-code --timeout 600');
    expect(existsSync(f.file('~/.claude/settings.json'))).toBe(false);
    expect(existsSync(f.file('~/.governagents/config.json'))).toBe(true);
    expect(summaryOf(f)!.text.join('\n')).toContain('review and commit them for the team');
    // A repository that is not on GitHub is a note, not a failure.
    expect(summaryOf(f)!.text.join('\n')).toContain('The Copilot cloud pull request was not opened: no remote of the test project is a GitHub repository.');
  });

  it('--repo then opens the Copilot cloud pull request: after the project writers, for this workspace and --code-owner, and prints the guidance with or without gh', async () => {
    const plan: CopilotCloudPlan = {
      root: '/repo', repo: { host: 'github.com', owner: 'acme', name: 'app', remote: 'origin', url: 'https://github.com/acme/app.git' },
      defaultBranch: 'main', base: 'a'.repeat(40), baseTree: 'b'.repeat(40), tree: 'c'.repeat(40), branch: 'governagents/copilot-cloud-agent-cccccccc',
      files: [{ path: '.github/hooks/governagents.json', before: null, after: '{}\n', changed: true, diff: '--- /dev/null\n+++ .github/hooks/governagents.json\n+{}\n' }],
      changed: true, gh: 'signed-in', owners: ['@acme/sec', '@acme/lead'], ownersFrom: 'flag',
      release: { version: '1.4.0', sha256: 'd'.repeat(64), manifestUrl: 'https://get.swayantra.test/v1.4.0/manifest.json' },
      title: 'Govern the Copilot cloud agent with Govern Agents', body: 'the description', ruleset: '{\n  "name": "ruleset"\n}\n', guidance: 'GUIDANCE ONE\nGUIDANCE TWO', notes: [],
    };
    const fake = (f: Fx, result: CopilotCloudResult, inputs: unknown[], p: CopilotCloudPlan = plan): CopilotCloudWriter => ({
      plan: (input) => { f.server.calls.push('copilot-cloud:plan'); inputs.push(input); return p; },
      apply: () => { f.server.calls.push('copilot-cloud:apply'); return result; },
    });
    const opened: CopilotCloudResult = { state: 'opened', branch: plan.branch, base: 'main', url: 'https://github.com/acme/app/pull/7', files: ['.github/hooks/governagents.json'] };

    // --non-interactive: planned after the project writers, made, and the guidance in the event.
    const f = machine();
    mkdirSync(path.join(f.m.project, '.git'));
    const inputs: unknown[] = [];
    expect(await f.run(['--url', ORIGIN, '--non-interactive', '--repo', '--code-owner', '@acme/sec,@acme/lead'], { copilotCloud: fake(f, opened, inputs) })).toBe(0);
    expect(idx(f.server.calls, 'copilot-cloud:plan')).toBeGreaterThan(f.server.calls.lastIndexOf('apply:cursor'));
    expect(idx(f.server.calls, 'copilot-cloud:plan')).toBeGreaterThan(f.server.calls.lastIndexOf('apply:claude-code'));
    expect(inputs).toEqual([{ projectDir: f.m.project, tenantSlug: 'acme', apiBase: ORIGIN, owners: ['@acme/sec', '@acme/lead'] }]);
    expect(f.events().find((e) => e.event === 'plan' && e.what === 'copilot-cloud')).toMatchObject({ repo: 'github.com/acme/app', branch: plan.branch, gh: 'signed-in' });
    expect(f.events().find((e) => e.event === 'copilot-cloud')).toMatchObject({ state: 'opened', url: 'https://github.com/acme/app/pull/7', repo: 'github.com/acme/app', guidance: 'GUIDANCE ONE\nGUIDANCE TWO' });
    expect(summaryOf(f)!.text.join('\n')).toContain('Opened the Copilot cloud pull request (github.com/acme/app): https://github.com/acme/app/pull/7.');

    // On a terminal without gh: the diff, one question, then the branch, the commands, the ruleset and the guidance.
    const g = machine();
    mkdirSync(path.join(g.m.project, '.git'));
    g.enter = 'now';
    const branch: CopilotCloudResult = { state: 'branch', branch: plan.branch, base: 'main', files: ['.github/hooks/governagents.json'], commands: [`git push origin ${plan.branch}`, `gh pr create --repo github.com/acme/app --base main --head ${plan.branch} --fill`], compareUrl: `https://github.com/acme/app/compare/main...${plan.branch}?expand=1`, why: 'gh is not installed' };
    expect(await g.run(['--url', ORIGIN, '--repo'], { copilotCloud: fake(g, branch, [], { ...plan, gh: 'absent' }) })).toBe(0);
    const out = g.out.join('\n');
    expect(out).toContain('+++ .github/hooks/governagents.json');
    expect(out).toContain(`git push origin ${plan.branch} && gh pr create`);
    expect(out).toContain('"name": "ruleset"');
    expect(out).toContain('GUIDANCE ONE\nGUIDANCE TWO');
    expect(g.server.calls).toContain('copilot-cloud:apply');

    // Declined on a terminal: nothing is made, and the summary says how to open it later.
    const h = machine();
    mkdirSync(path.join(h.m.project, '.git'));
    h.enter = 'now';
    h.answers = [true, true, true, false];
    expect(await h.run(['--url', ORIGIN, '--repo'], { copilotCloud: fake(h, opened, []) })).toBe(0);
    expect(h.server.calls).not.toContain('copilot-cloud:apply');
    expect(h.out.join('\n')).toContain('The Copilot cloud pull request was not opened (declined)');
    expect(h.out.join('\n')).not.toContain('GUIDANCE ONE');

    // A pull request that could not be made fails init.
    const k = machine();
    mkdirSync(path.join(k.m.project, '.git'));
    expect(await k.run(['--url', ORIGIN, '--non-interactive', '--repo', '--code-owner', '@acme/sec'], { copilotCloud: fake(k, { state: 'failed', step: 'push', detail: 'rejected', commands: [`git push origin ${plan.branch}`] }, []) })).toBe(1);
    expect(summaryOf(k)!.text.join('\n')).toContain('The Copilot cloud pull request was not opened (push): rejected; to finish by hand: git push origin');
    // An unexpected error after the project files are written is this step's failure, not a crash.
    const u = machine();
    mkdirSync(path.join(u.m.project, '.git'));
    expect(await u.run(['--url', ORIGIN, '--non-interactive', '--repo'], { copilotCloud: { plan: () => { throw new Error('boom'); }, apply: () => { throw new Error('not planned'); } } })).toBe(1);
    expect(summaryOf(u)!.text.join('\n')).toContain('The Copilot cloud pull request was not opened (unexpected): boom.');

    // --code-owner only with --repo, and never empty.
    expect(parseInitArgs(['--code-owner', '@acme/sec'])).toBeNull();
    expect(parseInitArgs(['--repo', '--code-owner', ','])).toBeNull();
    expect(parseInitArgs(['--repo', '--code-owner', '@a, @b'])).toMatchObject({ repo: true, codeOwners: ['@a', '@b'] });
  });
});

describe('--token, the CI path', () => {
  it('enrolls through POST /t/{slug}/mcp/enroll: no device login, no CLI token, no keychain', async () => {
    const f = machine();
    let opened = 0;
    const token = generateEnrollmentToken().token;
    expect(await f.run(['--token', token, '--tenant', 'acme', '--runtime', 'claude-code', '--url', ORIGIN, '--non-interactive'], { openStore: async () => { opened++; return { ok: false, error: 'no-keychain', message: 'x' }; } })).toBe(0);
    expect(opened).toBe(0);
    expect(f.server.calls.some((c) => c.includes('/api/v1/cli/'))).toBe(false);
    expect(f.server.calls.some((c) => c.includes('/cli/'))).toBe(false);
    expect(f.server.calls).toContain('POST /t/acme/mcp/enroll');
    expect(f.server.enrolled).toHaveLength(1);
    expect(f.server.enrolled[0]!.token).toBe(token);
    const doc = JSON.parse(readFileSync(f.file('~/.governagents/config.json'), 'utf8')) as Record<string, unknown>;
    expect(doc).toMatchObject({ url: ORIGIN, tenant: 'acme', agentId: '30000000-0000-4000-8000-000000000001', keyId: '40000000-0000-4000-8000-000000000001', runtimeAgents: { 'claude-code': { agentId: '30000000-0000-4000-8000-000000000001' } } });
    expect(statSync(f.file('~/.governagents/keys/30000000-0000-4000-8000-000000000001.pem')).mode & 0o777).toBe(0o600);
    expect(readFileSync(f.file('~/.claude/settings.json'), 'utf8')).toContain('hook claude-code --timeout 600');
    expect(summaryOf(f)!.text.join('\n')).toContain('A --token install has no CLI login, so init ran no self-test');
    // a token that is not an enrollment token is refused before any request
    const g = machine();
    expect(await g.run(['--token', 'not-a-token', '--tenant', 'acme', '--runtime', 'claude-code', '--url', ORIGIN])).toBe(1);
    expect(g.server.calls).toEqual([]);
  });
});

describe('--rotate-key', () => {
  it('a fresh device login, then each agent\'s rotation, confirmed, and the config\'s keyId updated', async () => {
    const f = machine();
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    const before = JSON.parse(readFileSync(f.file('~/.governagents/config.json'), 'utf8')) as Record<string, unknown>;
    f.server.calls.length = 0;
    f.out.length = 0;
    expect(await f.run(['--rotate-key', '--non-interactive'])).toBe(0);
    expect(idx(f.server.calls, 'POST /api/v1/cli/device/token')).toBeLessThan(f.server.calls.findIndex((c) => /\/cli\/agents\/[^/]+\/keys$/.test(c)));
    expect(f.server.rotations.map((r) => r.agentId).sort()).toEqual(f.server.me.agents.map((a) => a.id).sort());
    const after = JSON.parse(readFileSync(f.file('~/.governagents/config.json'), 'utf8')) as Record<string, unknown>;
    expect(after.keyId).toBe('20000000-0000-4000-8000-000000000001');
    expect({ ...after, keyId: before.keyId } as Record<string, unknown>).toEqual(before);
    // with nothing to rotate, it says so
    const g = machine();
    expect(await g.run(['--rotate-key'])).toBe(1);
    expect(g.err.join('\n')).toContain('nothing to rotate');
  });
});

describe('governagents invite', () => {
  it('opens the console\'s Team page of the signed-in workspace; it sends nothing', async () => {
    const f = machine();
    const store = memoryStore();
    store.held = { version: 1, accessToken: 'swyc_a', refreshToken: 'swyc_r', accessExpiresAt: new Date().toISOString(), tenant: { slug: 'acme', name: 'Acme' }, user: null, apiBase: ORIGIN, savedAt: new Date().toISOString() };
    const out: string[] = [];
    const opened: string[] = [];
    expect(await inviteMain([], { out: (l) => out.push(l), err: () => {}, stores: async () => [store], home: f.m.home, openUrl: (u) => { opened.push(u); return false; } })).toBe(0);
    expect(opened).toEqual([`${ORIGIN}/t/acme/admin/team`]);
    expect(out.join('\n')).toContain('its login has no invite scope');
    const err: string[] = [];
    expect(await inviteMain([], { out: () => {}, err: (l) => err.push(l), stores: async () => [], home: f.m.home, openUrl: () => true })).toBe(1);
    expect(err.join('\n')).toContain('Run governagents init first');
    expect(await inviteMain(['--x'])).toBe('usage');
  });
});

describe('the decoy offer', () => {
  const planted = (f: Fx) => ({ aws: existsSync(f.file('~/.aws/credentials')) ? readFileSync(f.file('~/.aws/credentials'), 'utf8') : null, env: existsSync(f.file('~/.env')) ? readFileSync(f.file('~/.env'), 'utf8') : null });

  it('offered (decoysOffered): on a terminal it refreshes the login, plants, and registers only fingerprints and labels for its own agent', async () => {
    const f = machine();
    f.server.decoysOffered = true;
    expect(await f.run(['--url', ORIGIN, '--wait', '0'])).toBe(0);
    const c = f.server.calls;
    // after the writes, the signed profile, then the refresh, then the registration
    expect(idx(c, 'GET /t/acme/agent/local-profile')).toBeGreaterThan(idx(c, 'apply:cursor'));
    expect(idx(c, `POST ${T}/cli/token/refresh`)).toBeGreaterThan(idx(c, 'GET /t/acme/agent/local-profile'));
    expect(idx(c, `POST ${T}/decoys`)).toBeGreaterThan(idx(c, `POST ${T}/cli/token/refresh`));
    const [reg] = f.server.decoyBodies;
    expect(reg!.authorization).toBe('Bearer swyc_access_refreshed');
    expect(reg!.agentId).toBe(f.server.me.agents.find((a) => a.runtime === 'claude-code')!.id);
    const decoys = reg!.decoys as Array<Record<string, unknown>>;
    expect(new Set(decoys.map((d) => d.kind))).toEqual(new Set(['aws-access-key-id', 'aws-secret-access-key', 'github-token', 'env-entry']));
    for (const d of decoys) {
      expect(d.fingerprint).toMatch(/^[0-9a-f]{24}$/);
      expect(d.fingerprintKid).toBe('dfk1-test');
      expect(Object.keys(d).sort()).toEqual(['detector', 'fingerprint', 'fingerprintKid', 'groupId', 'kind', 'locationLabel']);
    }
    // the values never leave the laptop
    const files = planted(f);
    const values = [...(files.aws ?? '').matchAll(/= (\S+)/g), ...(files.env ?? '').matchAll(/=(\S+)/g)].map((m) => m[1]!);
    expect(values.length).toBe(4);
    const sent = JSON.stringify(f.server.decoyBodies);
    for (const v of values) expect(sent.includes(v)).toBe(false);
    expect(sent.includes(new URL(values[3]!).password)).toBe(false);
    expect(statSync(f.file('~/.governagents/keys/decoys.json')).mode & 0o777).toBe(0o600);
    expect(statSync(f.file('~/.aws/credentials')).mode & 0o777).toBe(0o600);
    // a re-run under the same key id plants and registers nothing new
    f.server.calls.length = 0;
    expect(await f.run(['--wait', '0'])).toBe(0);
    expect(f.server.decoyBodies).toHaveLength(1);
    expect(planted(f)).toEqual(files);
  });

  it('an older server (decoysOffered false, or a 404): no question, no refresh, nothing planted', async () => {
    for (const offered of [false, null]) {
      const f = machine();
      f.server.decoysOffered = offered;
      expect(await f.run(['--url', ORIGIN, '--wait', '0'])).toBe(0);
      expect(f.server.calls).not.toContain(`POST ${T}/cli/token/refresh`);
      expect(f.server.calls).not.toContain(`POST ${T}/decoys`);
      expect(planted(f)).toEqual({ aws: null, env: null });
      fx?.m.cleanup();
      fx = undefined;
    }
  });

  it('a refused registration takes the planted decoys out again, and the summary says so', async () => {
    const f = machine();
    f.server.decoysOffered = true;
    f.server.decoysStatus = 403;
    expect(await f.run(['--url', ORIGIN, '--wait', '0'])).toBe(0);
    expect(f.server.decoyBodies).toHaveLength(1);
    expect(planted(f)).toEqual({ aws: null, env: null });
    expect(existsSync(f.file('~/.governagents/keys/decoys.json'))).toBe(false);
    expect(f.out.join('\n')).toContain('Decoy credentials were not planted: the registration was refused');
  });

  it('--non-interactive plants none and says how', async () => {
    const f = machine();
    f.server.decoysOffered = true;
    expect(await f.run(['--url', ORIGIN, '--non-interactive'])).toBe(0);
    expect(f.server.calls).not.toContain(`POST ${T}/decoys`);
    expect(planted(f)).toEqual({ aws: null, env: null });
    expect(summaryOf(f)!.text.join('\n')).toContain('Decoy credentials were not planted (--non-interactive)');
  });

  it('the user says no: nothing is planted or sent', async () => {
    const f = machine();
    f.server.decoysOffered = true;
    // workspace, write, skill file: yes; decoys: no
    f.answers.push(true, true, true, false);
    expect(await f.run(['--url', ORIGIN, '--wait', '0'])).toBe(0);
    expect(f.server.calls).not.toContain(`POST ${T}/decoys`);
    expect(planted(f)).toEqual({ aws: null, env: null });
  });
});

describe('a managed machine: init binds the owner and writes nothing', () => {
  const MACHINE_ID = '60000000-0000-4000-8000-000000000001';
  const AGENT_ID = '50000000-0000-4000-8000-000000000001';

  /** A fake `/etc/governagents/config.json` in the test machine, owned by the test user (the test's "root"), with this account's key. */
  function managedFile(f: Fx, over: Record<string, unknown> = {}) {
    const kp = generateAgentKeypair();
    const dir = path.join(f.m.root, 'etc-swayantra');
    mkdirSync(dir, { recursive: true, mode: 0o755 });
    const keyPath = path.join(dir, 'dev.pem');
    writeFileSync(keyPath, kp.privateKeyPem, { mode: 0o640 });
    const file = path.join(dir, 'config.json');
    writeFileSync(file, JSON.stringify({ version: 1, url: ORIGIN, pinnedHost: 'app.example.test', tenant: 'acme', machineId: MACHINE_ID, agents: { dev: { agentId: AGENT_ID, keyPath } }, ...over }), { mode: 0o644 });
    const deps: Partial<InitDeps> = {
      managedConfigExists: () => true,
      readManagedConfig: (account) => readManagedMachineConfig(account, { managedPath: file, userPath: path.join(f.m.home, '.governagents', 'config.json'), managedOwnerUid: UID }),
    };
    return { kp, file, deps };
  }

  it('does the device login and the signed claim, registers nothing and writes no user config', async () => {
    const f = machine();
    const { kp, deps } = managedFile(f);
    f.server.me.agents.push({ id: AGENT_ID, slug: 'claude-code-dev-mdm-mac-abcdef', runtime: 'claude-code', status: 'active', installSource: 'fleet', machine: { id: MACHINE_ID, hostname: 'mdm-mac' }, lastHeartbeatAt: null, lastSeenAt: null });
    expect(await f.run(['--non-interactive'], deps)).toBe(0);
    const calls = f.server.calls;
    expect(idx(calls, 'POST /api/v1/cli/device/code')).toBeLessThan(idx(calls, `GET ${T}/cli/me`));
    expect(idx(calls, `GET ${T}/cli/me`)).toBeLessThan(idx(calls, `POST ${T}/cli/machines/${MACHINE_ID}/claim`));
    // No registration, no self-test, no writer: the managed installer did all of it.
    expect(calls.filter((c) => c.endsWith('/cli/agents') || c.endsWith('/cli/self-test') || c.startsWith('apply:'))).toEqual([]);
    // The claimed runtimes' versions are read (as the developer) for the tier summary, and nothing else.
    expect(calls.filter((c) => c.startsWith('detect:'))).toEqual(['detect:claude-code']);
    expect(existsSync(f.file('~/.governagents/config.json'))).toBe(false);
    // The claim: the CLI login's bearer, a body with no OS user name, signed with this account's key for this user and machine.
    expect(f.server.claims).toHaveLength(1);
    const { body, authorization, machineId } = f.server.claims[0]!;
    expect(machineId).toBe(MACHINE_ID);
    expect(authorization?.startsWith('Bearer swyc_')).toBe(true);
    expect(Object.keys(body).sort()).toEqual(['agentId', 'nonce', 'signature', 'timestamp']);
    expect(body.agentId).toBe(AGENT_ID);
    expect(verifyFleetClaim({ tenantSlug: 'acme', machineId: MACHINE_ID, userId: 'usr-1', claim: body as never, publicKey: kp.publicKey, nowMs: body.timestamp as number })).toMatchObject({ ok: true });
    const events = f.events();
    expect(events.find((e) => e.event === 'claim')).toMatchObject({ machineId: MACHINE_ID, machineUser: 'dev', bound: 1 });
    const summary = summaryOf(f)!;
    expect(summary.ok).toBe(true);
    expect(summary.summary).toMatchObject({ mode: 'managed', machineUser: 'dev', bound: 1, factor: 'enrolled' });
    const text = summary.text.join('\n');
    expect(text).toContain('you own the managed agents of the OS account dev');
    expect(text).toContain('expected, unconfirmed');
    // The tier summary's line for the claimed runtime (no row of the published matrix is measured yet), and the caveat.
    expect(text).toContain('Guarantee tier per coding agent (managed install on');
    expect((summary.summary as { tiers: { lines: Array<{ runtime: string; tier: string | null }> } }).tiers.lines).toMatchObject([{ runtime: 'claude-code', tier: null }]);
    expect(text).toContain('a developer with local admin rights can');
    expect(text).toContain('Nothing was written to your account');
    // No tier is claimed by init itself, and no user-install sentence.
    expect(text).not.toContain(USER_INSTALL_TIER_SENTENCE);
    expect(text).not.toMatch(/\bT[1-4]\b/);
  });

  it('stops before the claim when the login is for another workspace, and says so when the claim is refused', async () => {
    const f = machine();
    const { deps } = managedFile(f, { tenant: 'other-co' });
    expect(await f.run(['--non-interactive'], deps)).toBe(1);
    expect(f.server.claims).toEqual([]);
    expect(String(f.events().find((e) => e.event === 'stopped')!.message)).toContain('belongs to other-co');

    const g = machine();
    const refused = managedFile(g);
    g.server.claimStatus = 403;
    expect(await g.run(['--non-interactive'], refused.deps)).toBe(1);
    expect(g.server.claims).toHaveLength(1);
    const stop = g.events().find((e) => e.event === 'stopped')!;
    expect(stop).toMatchObject({ step: 'claim', wroteNothing: true });
    expect(String(stop.message)).toContain('fleet agent keys');
  });

  it('a managed file with no entry for this account, no machineId or another pinned host stops before any call', async () => {
    for (const over of [{ agents: { someone: { agentId: AGENT_ID, keyPath: '/nope.pem' } } }, { machineId: undefined }, { url: 'https://evil.example.test', pinnedHost: 'evil.example.test' }]) {
      const f = machine();
      const { deps } = managedFile(f, over);
      const code = await f.run(over.url ? ['--url', ORIGIN, '--non-interactive'] : ['--non-interactive'], deps);
      expect(code).toBe(1);
      expect(f.server.calls).toEqual([]);
      expect(f.events().find((e) => e.event === 'stopped')).toMatchObject({ step: 'preflight', wroteNothing: true });
    }
  });
});
