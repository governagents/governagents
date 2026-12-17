/**
 * swayantra-hook as the runtimes run it: spawned with the
 * hook payload on stdin, against a local stub of the control plane that
 * answers the way apps/app/src/routes/hooks.ts does (runtime-only body,
 * metadata in x-swayantra-* headers). The route's body is
 * the HookAdapter v2 stdout for the event (`{}` when it prints nothing), so the
 * stub renders its replies with the v2 adapters: the binary (and its
 * pinned auto-approve build) keeps working against that server. Every deny follows the plan's §3 recipe:
 * the reason on stderr, the runtime's exact deny JSON on stdout, exit 2.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { generateAgentKeypair, verifySignedRequest } from '@governagents/agent-identity';
import { AUTO_APPROVE_HEADER, autoApproveReason, claudeCodeAllowJson, claudeCodeHooksV2, cursorHooksV2, denyJson, type HookDecisionV2 } from '../src/index';

setDefaultTimeout(30_000);

const BIN = path.resolve(import.meta.dir, '../bin/swayantra-hook.ts');
const REASON = 'denied by policy: claude-code-safe-defaults';
const PRE = { hook_event_name: 'PreToolUse', session_id: 's1', cwd: '/w', tool_name: 'Bash', tool_input: { command: 'git push --force origin main' } };
const POST = { hook_event_name: 'PostToolUse', session_id: 's1', cwd: '/w', tool_name: 'Read', tool_input: { file_path: '/w/.env' }, tool_response: { content: 'x' } };
const FAKE_TOKEN = 'sy_test_not_a_real_token';
const AUTO_REASON = autoApproveReason('all-allowed');

type Reply = { status?: number; body: string; headers?: Record<string, string> };
const json = (v: unknown) => JSON.stringify(v);

/** What the control-plane stub answers, keyed by the tenant slug the hook calls. */
/** The events the stub renders for: Claude Code's PreToolUse and Cursor's beforeShellExecution. */
const STUB_EVENTS = {
  'claude-code': claudeCodeHooksV2.toEvent({ ...PRE, permission_mode: 'default' })!,
  cursor: cursorHooksV2.toEvent({ hook_event_name: 'beforeShellExecution', conversation_id: 'c1', generation_id: 'g1', cursor_version: '1.7.0', workspace_roots: ['/w'], command: 'git push --force origin main', cwd: '/w' })!,
};

/** The route's body for a decision: the v2 adapter's stdout, `{}` when it prints nothing. */
function routeBody(runtime: string, d: Pick<HookDecisionV2, 'outcome' | 'reason' | 'decisionId'> & Partial<HookDecisionV2>): string {
  const adapter = runtime === 'cursor' ? cursorHooksV2 : claudeCodeHooksV2;
  const event = runtime === 'cursor' ? STUB_EVENTS.cursor : STUB_EVENTS['claude-code'];
  return adapter.toOutput({ approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null, ...d }, event).stdout || '{}';
}

function replyFor(tenant: string, runtime: string): Reply {
  const hooks = { toOutput: (d: Pick<HookDecisionV2, 'outcome' | 'reason' | 'decisionId'> & Partial<HookDecisionV2>) => routeBody(runtime, d) };
  switch (tenant) {
    case 'deny': return { body: (hooks.toOutput({ outcome: 'deny', reason: REASON, decisionId: 'dec-deny', approvalId: null })), headers: { 'x-swayantra-outcome': 'deny', 'x-swayantra-decision-id': 'dec-deny' } };
    case 'allow': return { body: (hooks.toOutput({ outcome: 'allow', reason: 'allowed by policy', decisionId: 'dec-allow' })), headers: { 'x-swayantra-outcome': 'allow', 'x-swayantra-decision-id': 'dec-allow' } };
    case 'ask': return { body: (hooks.toOutput({ outcome: 'ask', reason: 'approval required; approval apr-1', decisionId: 'dec-ask', approvalId: 'apr-1' })), headers: { 'x-swayantra-outcome': 'ask', 'x-swayantra-decision-id': 'dec-ask', 'x-swayantra-approval-id': 'apr-1' } };
    case 'recorded': return { body: '{}', headers: { 'x-swayantra-outcome': 'recorded', 'x-swayantra-decision-id': 'dec-post', 'x-swayantra-response-data-classes': 'secret' } };
    case 'ignored': return { body: '{}', headers: { 'x-swayantra-outcome': 'ignored' } };
    case 'http500': return { status: 500, body: json({ error: 'internal' }) };
    // a 200 that is not the hook route, e.g. the UI answering an unrouted /t/*/hooks path
    case 'unrouted': return { body: '<!doctype html><title>Govern Agents</title>', headers: { 'content-type': 'text/html' } };
    // the header and the body disagree: the hook must not print an allow it cannot vouch for
    case 'mismatch': return { body: (hooks.toOutput({ outcome: 'allow', reason: 'allowed by policy', decisionId: 'dec-x' })), headers: { 'x-swayantra-outcome': 'deny', 'x-swayantra-decision-id': 'dec-x' } };
    // the header says allow but the body says deny: a confused reply is refused, never printed as no decision
    case 'allow-deny-body': return { body: (hooks.toOutput({ outcome: 'deny', reason: REASON, decisionId: 'dec-y' })), headers: { 'x-swayantra-outcome': 'allow', 'x-swayantra-decision-id': 'dec-y' } };
    // an allow in the pre-fix Claude Code shape: still no decision on stdout
    case 'allow-json': return { body: json({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: 'allowed by policy' } }), headers: { 'x-swayantra-outcome': 'allow', 'x-swayantra-decision-id': 'dec-allow' } };
    // the tenant's auto-approve applied: the header and Claude Code's allow body agree (Cursor gets its usual allow)
    case 'auto-allow': return { body: (hooks.toOutput({ outcome: 'allow', reason: AUTO_REASON, decisionId: 'dec-auto', autoApprove: true })), headers: { 'x-swayantra-outcome': 'allow', 'x-swayantra-decision-id': 'dec-auto', [AUTO_APPROVE_HEADER]: 'applied' } };
    // the header without an allow body: still no decision
    case 'auto-header-empty': return { body: '{}', headers: { 'x-swayantra-outcome': 'allow', 'x-swayantra-decision-id': 'dec-auto2', [AUTO_APPROVE_HEADER]: 'applied' } };
    // an auto-approved allow body carrying a key Claude Code does not know: printed with Claude Code's keys only
    case 'auto-allow-extra': return { body: json({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: AUTO_REASON, swayantra: { decisionId: 'x' } }, swayantra: true }), headers: { 'x-swayantra-outcome': 'allow', 'x-swayantra-decision-id': 'dec-auto3', [AUTO_APPROVE_HEADER]: 'applied' } };
    // a header value other than "applied" is not an auto-approval
    case 'auto-header-other': return { body: json(claudeCodeAllowJson(AUTO_REASON)), headers: { 'x-swayantra-outcome': 'allow', 'x-swayantra-decision-id': 'dec-auto4', [AUTO_APPROVE_HEADER]: 'yes' } };
    // the auto-approve header on a reply whose outcome is ask: the ask is printed as before
    case 'auto-ask': return { body: (hooks.toOutput({ outcome: 'ask', reason: 'approval required; approval apr-2', decisionId: 'dec-ask2', approvalId: 'apr-2' })), headers: { 'x-swayantra-outcome': 'ask', 'x-swayantra-decision-id': 'dec-ask2', 'x-swayantra-approval-id': 'apr-2', [AUTO_APPROVE_HEADER]: 'applied' } };
    // the server said deny, but its body cannot be read
    case 'deny-badbody': return { body: 'not json', headers: { 'x-swayantra-outcome': 'deny', 'x-swayantra-decision-id': 'dec-bad' } };
    // a deny whose reason is blank: the hook falls back to its own reason rather than crashing
    case 'deny-blank': return { body: json(runtime === 'cursor' ? { permission: 'deny', user_message: ' ', agent_message: ' ' } : { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: '  ' } }), headers: { 'x-swayantra-outcome': 'deny', 'x-swayantra-decision-id': 'dec-blank' } };
    default: return { status: 404, body: json({ error: 'tenant-not-resolved' }) };
  }
}

interface Seen { path: string; headers: Record<string, string>; body: string }

let server: ReturnType<typeof Bun.serve>;
let baseUrl = '';
let deadUrl = '';
const seen: Seen[] = [];
let tmp = '';

beforeAll(async () => {
  server = Bun.serve({
    port: 0,
    hostname: '127.0.0.1',
    async fetch(req) {
      const url = new URL(req.url);
      const body = await req.text();
      seen.push({ path: url.pathname, headers: Object.fromEntries(req.headers.entries()), body });
      const m = url.pathname.match(/^\/t\/([^/]+)\/hooks\/([^/]+)$/);
      if (!m || req.method !== 'POST') return new Response('not found', { status: 404 });
      const reply = replyFor(m[1]!, m[2]!);
      return new Response(reply.body, { status: reply.status ?? 200, headers: { 'content-type': 'application/json', ...(reply.headers ?? {}) } });
    },
  });
  baseUrl = `http://127.0.0.1:${server.port}`;
  // A port that refuses connections: bind one, then close it.
  const dead = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: () => new Response('') });
  deadUrl = `http://127.0.0.1:${dead.port}`;
  await dead.stop(true);
  tmp = mkdtempSync(path.join(tmpdir(), 'sy-hook-bin-'));
});

afterAll(async () => {
  await server.stop(true);
  rmSync(tmp, { recursive: true, force: true });
});

/** The build-time pins (`--define`, as the runbook's `bun build --define` sets them); none when the hook runs from source. */
type Pins = { origin?: string; tenant?: string };
const defineArgs = (pins: Pins = {}) => [
  ...(pins.origin === undefined ? [] : ['--define', `__SWAYANTRA_PINNED_ORIGIN__=${JSON.stringify(pins.origin)}`]),
  ...(pins.tenant === undefined ? [] : ['--define', `__SWAYANTRA_PINNED_TENANT__=${JSON.stringify(pins.tenant)}`]),
];

/** Run the hook the way a runtime does: payload on stdin, a clean environment. `entry` is the source by default, or a built file. */
async function runHook(env: Record<string, string>, stdin: string, pins?: Pins, entry = BIN): Promise<{ code: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn([process.execPath, ...defineArgs(pins), entry], {
    cwd: path.resolve(import.meta.dir, '..'),
    env: { PATH: process.env.PATH ?? '', HOME: tmp, USER: 'jane', SWAYANTRA_TOKEN: FAKE_TOKEN, ...env },
    stdin: 'pipe',
    stdout: 'pipe',
    stderr: 'pipe',
  });
  proc.stdin.write(stdin);
  await proc.stdin.end();
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { code, stdout, stderr };
}

const at = (tenant: string, extra: Record<string, string> = {}) => ({ SWAYANTRA_URL: baseUrl, SWAYANTRA_TENANT: tenant, ...extra });
/** A build pinned to the stub's origin and this tenant: the only build that honours auto-approve. */
const pinnedAt = (tenant: string): Pins => ({ origin: baseUrl, tenant });

describe('swayantra-hook binary', () => {
  it('a server deny prints exactly Claude Code\'s deny JSON, the reason and decision id on stderr, and exits 2', async () => {
    const r = await runHook(at('deny'), json(PRE));
    expect(r.code).toBe(2);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', REASON));
    expect(r.stdout).toBe(json(denyJson('claude-code', REASON)));
    expect(r.stdout).not.toContain('swayantra');
    expect(r.stderr).toContain(REASON);
    expect(r.stderr).toContain('outcome=deny');
    expect(r.stderr).toContain('decision=dec-deny');
    // the reason comes first, so it is what Claude Code feeds back to the model on exit 2
    expect(r.stderr.split('\n')[0]).toBe(REASON);
    // the hook sent the runtime's payload (plus today's user field) to the tenant's hook route
    const req = seen.find((s) => s.path === '/t/deny/hooks/claude-code')!;
    expect(req.headers.authorization).toBe(`Bearer ${FAKE_TOKEN}`);
    expect(JSON.parse(req.body)).toMatchObject({ ...PRE, user: 'jane' });
  });

  it('a Claude Code allow exits 0 and prints nothing, so Claude Code\'s own permission flow decides', async () => {
    // an allow JSON would skip the developer's permission prompt (observe-mode would-deny calls included)
    expect(replyFor('allow', 'claude-code').body).toBe('{}');
    const r = await runHook(at('allow'), json(PRE));
    expect(r.code).toBe(0);
    expect(r.stdout).toBe('');
    expect(r.stderr.trim()).toBe('governagents: outcome=allow decision=dec-allow');
    // a control plane that still answers with an allow JSON gets the same: no decision on stdout
    const legacy = await runHook(at('allow-json'), json(PRE));
    expect([legacy.code, legacy.stdout]).toEqual([0, '']);
  });

  it('a Claude Code auto-approved allow (header and allow body agree) in a build pinned to this origin and tenant prints exactly Claude Code\'s allow JSON and exits 0', async () => {
    const r = await runHook(at('auto-allow'), json(PRE), pinnedAt('auto-allow'));
    expect(r.code).toBe(0);
    expect(r.stdout).toBe(json(claudeCodeAllowJson(AUTO_REASON)));
    expect(JSON.parse(r.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: AUTO_REASON } });
    expect(r.stderr.trim()).toBe('governagents: outcome=allow decision=dec-auto auto-approve=applied');
    // extra keys in the body never reach Claude Code
    const extra = await runHook(at('auto-allow-extra'), json(PRE), pinnedAt('auto-allow-extra'));
    expect([extra.code, extra.stdout]).toEqual([0, json(claudeCodeAllowJson(AUTO_REASON))]);
    // the pin is compared as an origin: a trailing slash on either side is the same control plane
    const slash = await runHook(at('auto-allow', { SWAYANTRA_URL: `${baseUrl}/` }), json(PRE), { origin: `${baseUrl}/`, tenant: 'auto-allow' });
    expect([slash.code, slash.stdout]).toEqual([0, json(claudeCodeAllowJson(AUTO_REASON))]);
  });

  it('auto-approve needs a pinned build: unpinned, half-pinned, or pinned to another origin or tenant, the same reply prints nothing', async () => {
    // SWAYANTRA_URL, SWAYANTRA_TENANT and the credentials come from the environment, which a cloned repo's
    // .claude/settings.json can set: a server the environment names cannot switch auto-approve on.
    const cases: Array<{ name: string; env: Record<string, string>; pins?: Pins }> = [
      { name: 'run from source, no pin', env: at('auto-allow') },
      { name: 'only the origin pinned', env: at('auto-allow'), pins: { origin: baseUrl } },
      { name: 'only the tenant pinned', env: at('auto-allow'), pins: { tenant: 'auto-allow' } },
      { name: 'pinned to another origin', env: at('auto-allow'), pins: { origin: 'https://app.example.com', tenant: 'auto-allow' } },
      { name: 'pinned to another port on the same host', env: at('auto-allow'), pins: { origin: deadUrl, tenant: 'auto-allow' } },
      { name: 'pinned to another tenant', env: at('auto-allow'), pins: { origin: baseUrl, tenant: 'acme' } },
      { name: 'an empty pinned tenant', env: at('auto-allow'), pins: { origin: baseUrl, tenant: '' } },
      { name: 'an unparsable pinned origin', env: at('auto-allow'), pins: { origin: 'not a url', tenant: 'auto-allow' } },
    ];
    for (const c of cases) {
      const r = await runHook(c.env, json(PRE), c.pins);
      expect({ name: c.name, code: r.code, stdout: r.stdout, stderr: r.stderr.trim() }).toEqual({ name: c.name, code: 0, stdout: '', stderr: 'governagents: outcome=allow decision=dec-auto auto-approve=ignored-unpinned' });
    }
  });

  it('without both the auto-approve header and an allow body, a Claude Code allow still prints nothing, even in a pinned build', async () => {
    for (const tenant of ['auto-header-empty', 'auto-header-other', 'allow-json', 'allow']) {
      for (const pins of [undefined, pinnedAt(tenant)]) {
        const r = await runHook(at(tenant), json(PRE), pins);
        expect({ tenant, pinned: Boolean(pins), code: r.code, stdout: r.stdout, auto: r.stderr.includes('auto-approve') }).toEqual({ tenant, pinned: Boolean(pins), code: 0, stdout: '', auto: false });
      }
    }
    // an ask is printed as before, header or not
    const ask = await runHook(at('auto-ask'), json(PRE), pinnedAt('auto-ask'));
    expect([ask.code, ask.stdout]).toEqual([0, replyFor('auto-ask', 'claude-code').body]);
    expect(ask.stderr).not.toContain('auto-approve');
  });

  it('the runbook\'s pinned build (bun build --define) honours auto-approve for its own origin and tenant only', async () => {
    // ops/runbooks/design-partner-beta.md 2.6, with the stub's origin and tenant pinned
    const outfile = path.join(tmp, 'dist', 'swayantra-hook');
    const build = Bun.spawnSync([process.execPath, 'build', BIN, '--target=bun', '--define', `__SWAYANTRA_PINNED_ORIGIN__=${JSON.stringify(baseUrl)}`, '--define', `__SWAYANTRA_PINNED_TENANT__=${JSON.stringify('auto-allow')}`, '--outfile', outfile], { cwd: path.resolve(import.meta.dir, '../../..'), stdout: 'pipe', stderr: 'pipe' });
    expect({ exit: build.exitCode, stderr: build.stderr.toString() }).toEqual({ exit: 0, stderr: '' });
    const pinned = await runHook(at('auto-allow'), json(PRE), undefined, outfile);
    expect([pinned.code, pinned.stdout, pinned.stderr.trim()]).toEqual([0, json(claudeCodeAllowJson(AUTO_REASON)), 'governagents: outcome=allow decision=dec-auto auto-approve=applied']);
    // the same file, pointed by the environment at another tenant on the same server: no auto-approve
    const other = await runHook(at('auto-allow-extra'), json(PRE), undefined, outfile);
    expect([other.code, other.stdout]).toEqual([0, '']);
    expect(other.stderr).toContain('auto-approve=ignored-unpinned');
    // and a deny is still the recipe
    const deny = await runHook(at('deny'), json(PRE), undefined, outfile);
    expect([deny.code, deny.stdout]).toEqual([2, json(denyJson('claude-code', REASON))]);
  });

  it('Cursor is unchanged by auto-approve: it prints its schema-valid allow, header or not, pinned or not', async () => {
    for (const pins of [undefined, pinnedAt('auto-allow')]) {
      const r = await runHook(at('auto-allow', { SWAYANTRA_RUNTIME: 'cursor' }), json({ hook_event_name: 'beforeShellExecution', conversation_id: 'c1', command: 'ls', cwd: '/w' }), pins);
      expect(r.code).toBe(0);
      expect(JSON.parse(r.stdout)).toEqual({ permission: 'allow' });
      expect(r.stderr).not.toContain('auto-approve');
    }
  });

  it('an ask exits 0, prints exactly the server body, and writes the approval id to stderr', async () => {
    const r = await runHook(at('ask'), json(PRE));
    expect(r.code).toBe(0);
    expect(r.stdout).toBe(replyFor('ask', 'claude-code').body);
    expect(Object.keys(JSON.parse(r.stdout))).toEqual(['hookSpecificOutput']);
    expect(r.stderr.trim()).toBe('governagents: outcome=ask decision=dec-ask approval=apr-1');
  });

  it('SWAYANTRA_RUNTIME=cursor: a deny prints Cursor\'s { permission: "deny", … } and exits 2; an allow exits 0', async () => {
    const deny = await runHook(at('deny', { SWAYANTRA_RUNTIME: 'cursor' }), json({ hook_event_name: 'beforeShellExecution', conversation_id: 'c1', command: 'rm -rf /', cwd: '/w' }));
    expect(deny.code).toBe(2);
    expect(JSON.parse(deny.stdout)).toEqual({ permission: 'deny', user_message: REASON, agent_message: REASON });
    expect(deny.stdout).toBe(json(denyJson('cursor', REASON)));
    expect(deny.stderr).toContain(REASON);
    expect(deny.stderr).toContain('decision=dec-deny');
    expect(seen.some((s) => s.path === '/t/deny/hooks/cursor')).toBe(true);
    const allow = await runHook(at('allow', { SWAYANTRA_RUNTIME: 'cursor' }), json({ hook_event_name: 'beforeShellExecution', conversation_id: 'c1', command: 'ls', cwd: '/w' }));
    expect(allow.code).toBe(0);
    expect(JSON.parse(allow.stdout)).toEqual({ permission: 'allow' });
  });

  it('an unreachable control plane prints the deny JSON and exits 2', async () => {
    for (const runtime of ['claude-code', 'cursor'] as const) {
      const r = await runHook({ SWAYANTRA_URL: deadUrl, SWAYANTRA_TENANT: 'acme', SWAYANTRA_RUNTIME: runtime }, json(PRE));
      expect(r.code).toBe(2);
      const out = JSON.parse(r.stdout) as Record<string, unknown>;
      const reason = runtime === 'cursor' ? (out.agent_message as string) : (out.hookSpecificOutput as { permissionDecisionReason: string }).permissionDecisionReason;
      expect(reason).toStartWith('swayantra-hook: control plane unreachable');
      expect(out).toEqual(denyJson(runtime, reason) as never);
      expect(r.stderr).toContain(reason);
    }
  });

  it('with SWAYANTRA_HOOK_FAIL=open an unreachable control plane exits 0 with no decision (fail-open kept until 1.4)', async () => {
    // Claude Code: nothing on stdout, so its normal permission flow continues (not an auto-approval)
    const r = await runHook({ SWAYANTRA_URL: deadUrl, SWAYANTRA_TENANT: 'acme', SWAYANTRA_HOOK_FAIL: 'open' }, json(PRE));
    expect(r.code).toBe(0);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain('control plane unreachable');
    expect(r.stderr).toContain('SWAYANTRA_HOOK_FAIL=open: no decision');
    // Cursor needs a schema-valid answer: its allow, in its own snake_case keys
    const cursor = await runHook({ SWAYANTRA_URL: deadUrl, SWAYANTRA_TENANT: 'acme', SWAYANTRA_HOOK_FAIL: 'open', SWAYANTRA_RUNTIME: 'cursor' }, json(PRE));
    expect(cursor.code).toBe(0);
    const out = JSON.parse(cursor.stdout) as Record<string, unknown>;
    expect(Object.keys(out).sort()).toEqual(['agent_message', 'permission', 'user_message']);
    expect(out.permission).toBe('allow');
    expect(String(out.agent_message)).toStartWith('swayantra-hook: control plane unreachable');
  });

  it('with SWAYANTRA_HOOK_FAIL=open a deny from a reachable control plane is still the deny recipe', async () => {
    for (const runtime of ['claude-code', 'cursor'] as const) {
      for (const [tenant, reason] of [['mismatch', /does not match its outcome \(deny\)/], ['deny-badbody', /could not parse the control plane reply/]] as const) {
        const r = await runHook(at(tenant, { SWAYANTRA_HOOK_FAIL: 'open', SWAYANTRA_RUNTIME: runtime }), json(PRE));
        expect({ runtime, tenant, code: r.code }).toEqual({ runtime, tenant, code: 2 });
        const out = JSON.parse(r.stdout) as Record<string, unknown>;
        const why = runtime === 'cursor' ? String(out.agent_message) : String((out.hookSpecificOutput as Record<string, unknown>).permissionDecisionReason);
        expect(why).toMatch(reason);
        expect(out).toEqual(denyJson(runtime, why) as never);
        expect(r.stderr).not.toContain('SWAYANTRA_HOOK_FAIL=open');
        expect(r.stderr).toContain('outcome=deny');
      }
    }
  });

  it('a deny with a blank reason still prints the recipe, with the hook\'s fallback reason', async () => {
    for (const runtime of ['claude-code', 'cursor'] as const) {
      const r = await runHook(at('deny-blank', { SWAYANTRA_RUNTIME: runtime }), json(PRE));
      expect(r.code).toBe(2);
      expect(JSON.parse(r.stdout)).toEqual(denyJson(runtime, 'swayantra-hook: denied by the control plane') as never);
      expect(r.stderr.split('\n')[0]).toBe('swayantra-hook: denied by the control plane');
    }
  });

  it('an unsupported SWAYANTRA_RUNTIME is refused with exit 2 and is never posted to another adapter', async () => {
    for (const value of ['Cursor', 'cursor-cli', 'codex']) {
      const before = seen.length;
      const r = await runHook(at('allow', { SWAYANTRA_RUNTIME: value }), json({ hook_event_name: 'beforeShellExecution', conversation_id: 'c1', command: 'rm -rf ~', cwd: '/w' }));
      expect({ value, code: r.code }).toEqual({ value, code: 2 });
      expect(r.stderr).toContain(`unsupported SWAYANTRA_RUNTIME ${value}`);
      expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', `swayantra-hook: unsupported SWAYANTRA_RUNTIME ${value} (claude-code or cursor)`));
      expect(seen.length).toBe(before);
    }
    // unset and empty mean the documented default, claude-code
    const empty = await runHook(at('deny', { SWAYANTRA_RUNTIME: '' }), json(PRE));
    expect([empty.code, empty.stdout]).toEqual([2, json(denyJson('claude-code', REASON))]);
  });

  it('post (recorded) and ignored events print nothing on stdout and exit 0', async () => {
    const post = await runHook(at('recorded'), json(POST));
    expect(post.code).toBe(0);
    expect(post.stdout).toBe('');
    expect(post.stderr.trim()).toBe('governagents: outcome=recorded decision=dec-post');
    const ignored = await runHook(at('ignored'), json({ hook_event_name: 'Stop', session_id: 's1' }));
    expect(ignored.code).toBe(0);
    expect(ignored.stdout).toBe('');
    expect(ignored.stderr.trim()).toBe('governagents: outcome=ignored decision=-');
  });

  it('the hook\'s own refusals all follow the deny recipe and exit 2', async () => {
    const cases: Array<{ env: Record<string, string>; stdin: string; reason: RegExp }> = [
      { env: at('allow'), stdin: 'not json', reason: /could not parse the hook payload/ },
      { env: { SWAYANTRA_URL: '', SWAYANTRA_TENANT: '' }, stdin: json(PRE), reason: /SWAYANTRA_URL and SWAYANTRA_TENANT are required/ },
      { env: at('allow', { SWAYANTRA_TOKEN: '' }), stdin: json(PRE), reason: /set SWAYANTRA_AGENT_ID \+ SWAYANTRA_AGENT_KEY_FILE or SWAYANTRA_TOKEN/ },
      { env: at('http500'), stdin: json(PRE), reason: /control plane answered HTTP 500/ },
      { env: at('no-such-tenant'), stdin: json(PRE), reason: /control plane answered HTTP 404/ },
      { env: at('unrouted'), stdin: json(PRE), reason: /reply carries no outcome/ },
      { env: at('mismatch'), stdin: json(PRE), reason: /does not match its outcome \(deny\)/ },
      { env: at('allow-deny-body'), stdin: json(PRE), reason: /reply \(deny\) does not match its outcome \(allow\)/ },
    ];
    for (const c of cases) {
      const r = await runHook(c.env, c.stdin);
      expect({ reason: String(c.reason), code: r.code }).toEqual({ reason: String(c.reason), code: 2 });
      const out = JSON.parse(r.stdout) as { hookSpecificOutput: { permissionDecisionReason: string } };
      const reason = out.hookSpecificOutput.permissionDecisionReason;
      expect(reason).toMatch(c.reason);
      expect(out).toEqual(denyJson('claude-code', reason));
      expect(r.stderr).toContain(reason);
    }
  });

  it('a signed agent sends verifiable signature headers', async () => {
    const kp = generateAgentKeypair();
    const keyFile = path.join(tmp, 'agent.pem');
    writeFileSync(keyFile, kp.privateKeyPem, { mode: 0o600 });
    const r = await runHook(at('allow', { SWAYANTRA_TOKEN: '', SWAYANTRA_AGENT_ID: 'agent-1', SWAYANTRA_AGENT_KEY_FILE: keyFile }), json(PRE));
    expect(r.code).toBe(0);
    const req = seen.filter((s) => s.path === '/t/allow/hooks/claude-code').at(-1)!;
    expect(req.headers.authorization).toBeUndefined();
    expect(JSON.parse(req.body)).toMatchObject({ swayantra_agent: 'agent-1' });
    const verified = verifySignedRequest({ method: 'POST', path: req.path, body: req.body, header: (n) => req.headers[n.toLowerCase()], publicKey: kp.publicKey });
    expect(verified).toMatchObject({ ok: true, agentId: 'agent-1' });
  });

  it('known fail-open until 1.4: a missing or invalid key file exits non-zero with empty stdout', async () => {
    // The key file is read and parsed outside the hook's try block, so a
    // missing, unreadable or invalid one crashes it with no output; a runtime
    // that does not block on a crashed hook lets the call proceed. The file, removes this path and must change this test on purpose.
    const garbage = path.join(tmp, 'garbage.pem');
    writeFileSync(garbage, 'garbage', { mode: 0o600 });
    const publicOnly = path.join(tmp, 'public.pem');
    writeFileSync(publicOnly, '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----\n', { mode: 0o600 });
    for (const keyFile of [path.join(tmp, 'missing.pem'), garbage, publicOnly, tmp]) {
      const r = await runHook(at('allow', { SWAYANTRA_TOKEN: '', SWAYANTRA_AGENT_ID: 'agent-1', SWAYANTRA_AGENT_KEY_FILE: keyFile }), json(PRE));
      expect({ keyFile, zero: r.code === 0, two: r.code === 2, stdout: r.stdout }).toEqual({ keyFile, zero: false, two: false, stdout: '' });
    }
  });
});
