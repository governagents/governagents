/**
 * A stub control plane and a configured hook sandbox for the 1.4 hook tests
 * (`hook-spawn.test.ts`, `hook-wait.test.ts`; 1.8 reuses them).
 *
 *   - `startStub(handler)` serves `POST /t/{tenant}/hooks/{runtime}` and
 *     `GET /t/{tenant}/agent/approvals/{id}` on 127.0.0.1 (plain http, or
 *     https with a self-signed certificate), records every request and
 *     verifies its agent signature with the sandbox's public key, so a test
 *     can assert what was signed. The hook fetches its
 *     local profile (`GET /t/{tenant}/agent/local-profile`) before it sends an
 *     event when it has none cached: the stub answers that itself with
 *     `testLocalProfile(tenant)` (or `opts.localProfile`), records it in
 *     `profileRequests` and keeps `requests` for everything else, so a test
 *     counts the event traffic it always counted.
 *   - `hookSandbox()` is a temporary directory with the two configuration
 *     files' paths (the test build's `HookTestOverrides`), an Ed25519 agent
 *     key and helpers to write a config in 1.4's schema. `hookSandbox(dir)`
 *     lays out a given directory the same way (the spawn
 *     tests on CI's prebuilt artefact, whose overrides `build-bin.ts
 *     --test-overrides-sandbox <dir>` baked in for that directory).
 * All credentials are generated per run and obviously fake.
 */
import { generateAgentKeypair, verifySignedRequest } from '@governagents/agent-identity';
import { SECRET_CATALOG_VERSION } from '@governagents/policy/classify';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { HookConfig, HookTestOverrides, OsAccount } from '../../src/hook/config';
import { testOverridesForSandbox } from '../../scripts/build-bin';

export const TENANT = 'hook-test';
export const AGENT_ID = 'agt_hook_test';

export interface StubRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: Headers;
  body: string;
  json: Record<string, unknown> | null;
  /** Whether the agent signature verified against the sandbox key over this exact path and body. */
  signed: boolean;
}

export interface Stub {
  url: string;
  host: string;
  /** Every request but the local-profile fetches. */
  requests: StubRequest[];
  /** `GET /t/{tenant}/agent/local-profile`, answered by the stub itself unless `localProfile` is false. */
  profileRequests: StubRequest[];
  stop(): void;
}

export type StubHandler = (req: StubRequest) => Response | Promise<Response>;

/** The fingerprint key every stub's default local profile carries (random per test run, 32 bytes). */
export const TEST_FINGERPRINT_KEY: Uint8Array = crypto.getRandomValues(new Uint8Array(32));
export const TEST_FINGERPRINT_KID = 'dfk1-test00000000';
const LOCAL_PROFILE_PATH = /^\/t\/([^/]+)\/agent\/local-profile$/;

/** A local profile as `GET /t/{tenant}/agent/local-profile` answers it, for `tenant` and the sandbox agent. */
export function testLocalProfile(tenant: string = TENANT, fields: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    tenant,
    agentId: AGENT_ID,
    issuedAt: new Date().toISOString(),
    refreshAfterSeconds: 3_600,
    fingerprintKey: { kid: TEST_FINGERPRINT_KID, key: Buffer.from(TEST_FINGERPRINT_KEY).toString('base64url') },
    detectors: [],
    actions: { secret: { onRequest: 'flag', onResponse: 'redact' } },
    fixtureContexts: [],
    promptExcerptOnBlock: false,
    dlpProfileHash: 'a'.repeat(64),
    detectorCatalogVersion: SECRET_CATALOG_VERSION,
    ...fields,
  };
}

/** JSON with a status, as the routes answer. */
export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

/** A `HookDecisionV2` with every field, defaults filled in. */
export function decision(fields: Record<string, unknown>): Record<string, unknown> {
  return { outcome: 'allow', reason: 'allowed by policy', decisionId: crypto.randomUUID(), approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, autoApprove: false, ...fields };
}

/** An `AgentApprovalStatus` (1.3) with every field. */
export function approvalStatus(id: string, status: 'pending' | 'approved' | 'rejected' | 'expired', extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { id, status, votes: status === 'approved' ? 1 : 0, votesRequired: 1, expiresAt: new Date(Date.now() + 3_600_000).toISOString(), approvedValidUntil: status === 'approved' ? new Date(Date.now() + 900_000).toISOString() : null, consumed: false, channelsNotified: ['slack'], consumedByAttempt: null, ...extra };
}

export function startStub(handler: StubHandler, opts: { publicKey?: string; tls?: { cert: string; key: string }; localProfile?: StubHandler | false } = {}): Stub {
  const requests: StubRequest[] = [];
  const profileRequests: StubRequest[] = [];
  const server = Bun.serve({
    port: 0,
    hostname: '127.0.0.1',
    ...(opts.tls ? { tls: opts.tls } : {}),
    idleTimeout: 60,
    async fetch(request) {
      const u = new URL(request.url);
      const body = await request.text();
      let parsed: Record<string, unknown> | null = null;
      try { parsed = body ? (JSON.parse(body) as Record<string, unknown>) : null; } catch { parsed = null; }
      const signed = opts.publicKey
        ? verifySignedRequest({ method: request.method, path: u.pathname, body, header: (n) => request.headers.get(n) ?? undefined, publicKey: opts.publicKey }).ok
        : false;
      const req: StubRequest = { method: request.method, path: u.pathname, query: u.searchParams, headers: request.headers, body, json: parsed, signed };
      const profileFor = request.method === 'GET' && opts.localProfile !== false ? LOCAL_PROFILE_PATH.exec(u.pathname) : null;
      if (profileFor) {
        profileRequests.push(req);
        return opts.localProfile ? opts.localProfile(req) : json(testLocalProfile(decodeURIComponent(profileFor[1]!)));
      }
      requests.push(req);
      return handler(req);
    },
  });
  const scheme = opts.tls ? 'https' : 'http';
  return { url: `${scheme}://127.0.0.1:${server.port}`, host: `127.0.0.1:${server.port}`, requests, profileRequests, stop: () => server.stop(true) };
}

export interface Sandbox {
  dir: string;
  overrides: HookTestOverrides;
  managedPath: string;
  userPath: string;
  keyPath: string;
  publicKey: string;
  privateKeyPem: string;
  account: OsAccount;
  /** Write the user config (mode 0600) for `url`; `fields` override or add keys. */
  writeUserConfig(url: string, fields?: Record<string, unknown>): void;
  /** The parsed config the hook would load for `url` (for in-process tests). */
  config(url: string, fields?: Partial<HookConfig>): HookConfig;
}

/** The account the tests run as, from the same source the hook reads (never `$HOME`). */
export function testAccount(): OsAccount {
  const uid = process.getuid?.() ?? 0; // Windows has no uid
  const name = (spawnSync('/usr/bin/id', ['-un'], { encoding: 'utf8', env: {} }).stdout ?? '').trim() || `uid${uid}`;
  return { name, uid, home: tmpdir() };
}

/** A temporary directory laid out like an install: `etc/config.json`, `home/.governagents/config.json`, `home/.governagents/agent.pem`. */
export function hookSandbox(given?: string): Sandbox {
  const dir = given ? path.resolve(given) : mkdtempSync(path.join(tmpdir(), 'sy-hook-sandbox-'));
  mkdirSync(dir, { recursive: true });
  const etc = path.join(dir, 'etc');
  const home = path.join(dir, 'home', '.governagents');
  mkdirSync(etc, { recursive: true, mode: 0o755 });
  mkdirSync(home, { recursive: true, mode: 0o700 });
  chmodSync(etc, 0o755);
  const kp = generateAgentKeypair();
  const keyPath = path.join(home, 'agent.pem');
  writeFileSync(keyPath, kp.privateKeyPem, { mode: 0o600 });
  const managedPath = path.join(etc, 'config.json');
  const userPath = path.join(home, 'config.json');
  // One definition with `build-bin.ts --test-overrides-sandbox`, so a prebuilt artefact reads exactly these paths.
  const overrides: HookTestOverrides = testOverridesForSandbox(dir, process.getuid?.() ?? 0);
  if (overrides.managedConfigPath !== managedPath || overrides.userConfigPath !== userPath) throw new Error('hookSandbox: the layout and testOverridesForSandbox disagree');
  const account = testAccount();
  return {
    dir,
    overrides,
    managedPath,
    userPath,
    keyPath,
    publicKey: kp.publicKey,
    privateKeyPem: kp.privateKeyPem,
    account,
    writeUserConfig(url, fields = {}) {
      writeFileSync(userPath, JSON.stringify({ version: 1, url, tenant: TENANT, agentId: AGENT_ID, keyPath, pinnedHost: new URL(url).host, ...fields }), { mode: 0o600 });
      chmodSync(userPath, 0o600);
    },
    config(url, fields = {}) {
      return { source: 'user', path: userPath, origin: new URL(url).origin, tenant: TENANT, agentId: AGENT_ID, keyPath, pinnedHost: new URL(url).host, bundlePublicKeys: [], caFile: null, osUser: account.name, ...fields };
    },
  };
}

/** A self-signed certificate for 127.0.0.1 (openssl), or null where openssl is not installed. */
export function selfSignedCert(dir: string): { cert: string; key: string } | null {
  const keyFile = path.join(dir, 'tls-key.pem');
  const certFile = path.join(dir, 'tls-cert.pem');
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', keyFile, '-out', certFile, '-days', '2', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'], { encoding: 'utf8' });
  if (r.status !== 0) return null;
  return { cert: readFileSync(certFile, 'utf8'), key: readFileSync(keyFile, 'utf8') };
}
