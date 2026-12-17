/**
 * Wait mode ("A gated reply is held open"),
 * in process (`runHook` with the real transport) against a stub control
 * plane that answers protocol 2 and the 1.3 status route:
 *
 *   - approved: the hook re-POSTs the same payload with
 *     `swayantra_approval_id` inside the signed body and prints the
 *     runtime's allow, whatever the tenant's auto-approve setting;
 *   - rejected and expired: a deny with the reason;
 *   - the deadline, `min(tenant wait, --timeout − 10 s)`: a deny that says
 *     to re-run the exact same command once approved, whose first line (1.11)
 *     parses with a fixed regex and carries the approval id, the signed-agent
 *     status URL, the channels and the expiry, and never a `syal_` link token
 *     or an `/approve/` path;
 *   - the notifier's text carries no `syal_` link token;
 *   - SessionStart prints `additionalContext` without asking the server for a
 *     decision; since it sends only the heartbeat (the runtime,
 *     the event, the hook version and the install mode, signed), and a server
 *     that answers it with an error changes nothing in the answer;
 *   - - and only from a pinned hook (review fix): a user install's config is
 *     writable by the agent's account, so Claude Code's allow (auto-approve,
 *     or the allow after an approval) is printed only for a managed config or
 *     a build pinned to the configured origin and tenant; otherwise nothing,
 *     with `auto-approve=ignored-unpinned` on stderr. Cursor's allow is always
 *     printed.
 * The cases below run as a pinned build (`deps.pin`) unless they say not.
 * `hook-spawn.test.ts` runs the compiled binary for the failure paths.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { claudeCodeAllowJson } from '@governagents/connectors/hooks';
import { allowTrusted, approvedAllowReason, buildPin, runHook, SESSION_START_CONTEXT, TOO_MANY_ROUNDS_REASON, UNPINNED_NOTE, type HookDeps, type HookIo, type HookPin } from '../src/hook/main';
import { RUN_REPORT_ENV_NAMES } from '../src/hook/run-report';
import { composeWaitNotice, desktopCommand, processNotifier, whoWasAsked, type DesktopCommand, type WaitNotice } from '../src/hook/notify';
import { createTransport, describeTransportError, parseHookDecision, signedBody } from '../src/hook/transport';
import { deadlineReason, expiredReason, pendingReason, rejectedReason, waitDeadlineMs, waitForApproval, WAIT_MARGIN_SECONDS } from '../src/hook/wait';
import { CAPABILITIES, capabilitiesFor, createClaudeCodeHooksV2, buildRemediation, formatRemediation, parsePendingApprovalLine, PENDING_APPROVAL_LINE_RE, type CapabilitiesFile } from '@governagents/connectors/hooks';
import { AGENT_ID, TENANT, approvalStatus, decision, hookSandbox, json, startStub, type Stub, type StubRequest } from './helpers/control-plane';
import { CURSOR_SHELL, PRE_TOOL_USE } from './helpers/hook';
import { denyJson } from '../src/hook/deny';

const sandbox = hookSandbox();
const APPROVAL = '0b9c8d7e-1f2a-4b3c-9d4e-5f6a7b8c9d0e';
const OTHER_APPROVAL = '1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f';
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

/** Real clock, recorded output and status lines. */
function realIo(stdin: string) {
  const started = performance.now();
  const status: string[] = [];
  const writes: Array<{ stdout: string; stderr: string }> = [];
  const io: HookIo = {
    readStdin: async () => stdin,
    write: async (stdout, stderr) => { writes.push({ stdout, stderr }); },
    now: () => performance.now() - started,
    setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); },
    status: (line) => { status.push(line); },
  };
  return { io, status, writes, elapsed: () => performance.now() - started };
}

/** A pinned build for `url` and the sandbox tenant (`scripts/build-bin.ts --pin-origin --pin-tenant`), unless `pin` says otherwise. */
function deps(url: string, notices: WaitNotice[] = [], opts: { pin?: HookPin | null; source?: 'user' | 'managed' } = {}): Partial<HookDeps> {
  return {
    recordSession: async () => {},
    loadConfig: () => ({ ok: true, config: sandbox.config(url, { source: opts.source ?? 'user' }) }),
    readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
    notifier: { notify: (n) => notices.push(n) },
    pin: opts.pin === undefined ? { origin: new URL(url).origin, tenant: TENANT } : opts.pin,
    // The bodies below are compared whole, so the run report is left out whatever machine runs the test (a CI
    // runner sets GITHUB_ACTIONS, a session inside Claude Code sets CLAUDE_CODE_ENTRYPOINT).
    hookEnv: Object.fromEntries(Object.entries(process.env).filter(([k]) => !(RUN_REPORT_ENV_NAMES as readonly string[]).includes(k))),
  };
}

const hooksPath = (runtime = 'claude-code') => `/t/${TENANT}/hooks/${runtime}`;
const statusPath = (id = APPROVAL) => `/t/${TENANT}/agent/approvals/${id}`;
const waitDecision = (extra: Record<string, unknown> = {}) => decision({
  outcome: 'wait', approvalId: APPROVAL, statusUrl: `${statusPath()}?token=syal_FAKE_LINK_TOKEN`, channels: ['slack'], expiresAt: new Date(Date.now() + 3_600_000).toISOString(), hookWaitSeconds: 5,
  reason: 'approval required (gate-rm-rf); approval link syal_FAKE_LINK_TOKEN', ...extra,
});
const posts = (s: Stub) => s.requests.filter((r) => r.method === 'POST');
const polls = (s: Stub) => s.requests.filter((r) => r.method === 'GET');

/** A control plane that gates the first POST, reports `statuses` in turn (the last repeats), and answers the approved re-POST with `approved`. */
function gatingStub(statuses: Array<Record<string, unknown> | Response>, approved: (req: StubRequest) => Response = () => json(decision({ outcome: 'allow', approvalId: APPROVAL, reason: 'allowed by policy' })), first: () => Response = () => json(waitDecision()), runtime = 'claude-code'): Stub {
  let n = 0;
  return startStub((req) => {
    if (req.method === 'POST' && req.path === hooksPath(runtime)) return req.json?.swayantra_approval_id ? approved(req) : first();
    if (req.method === 'GET' && req.path.startsWith(`/t/${TENANT}/agent/approvals/`)) {
      const s = statuses[Math.min(n, statuses.length - 1)]!;
      n += 1;
      return s instanceof Response ? s : json(s);
    }
    return json({ error: 'not-found' }, 404);
  }, { publicKey: sandbox.publicKey });
}

describe('waitDeadlineMs: min(tenant wait, --timeout − 10 s), from the hook\'s start', () => {
  it('takes the shorter bound', () => {
    expect(WAIT_MARGIN_SECONDS).toBe(10);
    expect(waitDeadlineMs(60, null)).toBe(50_000);
    expect(waitDeadlineMs(60, 20)).toBe(20_000);
    expect(waitDeadlineMs(60, 120)).toBe(50_000);
    expect(waitDeadlineMs(600, 300)).toBe(300_000);
    // a runtime timeout of 10 s or less leaves no time to wait: the hook answers with the sentence at once
    expect(waitDeadlineMs(5, null)).toBeLessThan(0);
    expect(waitDeadlineMs(60, 0)).toBe(50_000);
  });
});

describe('an approved wait', () => {
  it('re-POSTs the same payload with swayantra_approval_id inside the signed body and prints Claude Code\'s allow', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'pending'), approvalStatus(APPROVAL, 'approved')]);
    const notices: WaitNotice[] = [];
    const desktop: DesktopCommand[] = [];
    const t = realIo(JSON.stringify(PRE_TOOL_USE));
    // the process notifier (status line on the hook's stderr, then the desktop command), with the command recorded instead of run
    const status = processNotifier({ status: (line) => t.io.status!(line), desktop: true, run: (c) => desktop.push(c) });
    const r = await runHook(['claude-code', '--timeout', '60'], t.io, { ...deps(stub.url), notifier: { notify: (n) => { notices.push(n); status.notify(n); } } });
    // the human approval's allow: printed although the reply carries no auto-approve header
    expect(r.exitCode).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(APPROVAL)));
    const [first, again] = posts(stub);
    expect(posts(stub)).toHaveLength(2);
    for (const p of [first!, again!]) {
      expect(p.signed).toBe(true);
      expect(p.headers.get('x-swayantra-hook-protocol')).toBe('2');
      expect(p.headers.get('x-swayantra-agent')).toBe(AGENT_ID);
      // the runtime's payload as received, plus the meta fields only: never `user` or `swayantra_agent`
      // Plus what the laptop knows (workspace_root, git_branch, the local verdicts), which the server splits off too
      // Plus the execution-context digest (`ecd`), recomputed for the approved re-POST
      const { swayantra_invocation_id: _inv, swayantra_approval_id: _ap, workspace_root: root, git_branch: _br, swayantra_local_verdicts: verdicts, ecd, ...rest } = p.json!;
      // Only the fields Claude Code's allowlist names for PreToolUse: no transcript path, no description, the cwd relative to the root.
      const { transcript_path: _t, tool_input: { description: _d, ...input }, ...kept } = PRE_TOOL_USE;
      expect(rest).toEqual({ ...kept, cwd: '.', tool_input: input });
      expect(root).toBe(PRE_TOOL_USE.cwd);
      expect((ecd as { v: string; digest: string }).v).toBe('ecd1');
      expect((verdicts as { riskIds: string[] }).riskIds).toContain('iac.destroy');
      expect(p.json).not.toHaveProperty('user');
      expect(p.json).not.toHaveProperty('swayantra_agent');
    }
    expect(first!.json).not.toHaveProperty('swayantra_approval_id');
    // nothing changed while the approval was pending: the re-POST's digest is the first POST's
    expect((again!.json!.ecd as { digest: string }).digest).toBe((first!.json!.ecd as { digest: string }).digest);
    // signed: the approval id is part of the body the signature covers
    expect(again!.json!.swayantra_approval_id).toBe(APPROVAL);
    expect(again!.json!.swayantra_invocation_id).toBe(first!.json!.swayantra_invocation_id);
    expect(String(first!.json!.swayantra_invocation_id)).toMatch(/^inv_[0-9a-f]{32}$/);
    // the status route was long-polled, signed, with a wait inside what was left
    expect(polls(stub).length).toBeGreaterThanOrEqual(2);
    for (const g of polls(stub)) {
      expect(g.signed).toBe(true);
      expect(g.path).toBe(statusPath());
      expect(Number(g.query.get('wait'))).toBeGreaterThanOrEqual(0);
      expect(Number(g.query.get('wait'))).toBeLessThanOrEqual(25);
    }
    // the developer saw the wait: one notice, a status line on stderr, no link token anywhere
    expect(notices).toHaveLength(1);
    expect(t.status).toEqual([notices[0]!.statusLine]);
    expect(notices[0]!.statusLine).toContain(APPROVAL);
    for (const text of [notices[0]!.statusLine, notices[0]!.title, notices[0]!.message, r.stdout, r.stderr, ...desktop.flatMap((c) => c.args)]) expect(text).not.toMatch(/syal_|swyv_/);
    if (process.platform === 'darwin' || process.platform === 'linux') expect(desktop.length).toBeLessThanOrEqual(1);
    expect(notices[0]!.message).toContain('Claude Code is waiting for approval of Bash (asked on Slack)');
  });

  it('Cursor: the approved re-POST prints Cursor\'s allow', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')], undefined, undefined, 'cursor');
    const r = await runHook(['cursor', '--timeout', '60'], realIo(JSON.stringify(CURSOR_SHELL)).io, deps(stub.url));
    expect(r.exitCode).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual({ permission: 'allow' });
    expect(posts(stub)[1]!.json!.swayantra_approval_id).toBe(APPROVAL);
  });

  it('an approved re-POST that is gated again on a new approval waits again; too many rounds deny', async () => {
    let round = 0;
    stub = startStub((req) => {
      if (req.method === 'POST') {
        const named = req.json?.swayantra_approval_id;
        if (!named) return json(waitDecision());
        round += 1;
        return round === 1 ? json(waitDecision({ approvalId: OTHER_APPROVAL })) : json(decision({ outcome: 'allow', approvalId: OTHER_APPROVAL }));
      }
      return json(approvalStatus(req.path.endsWith(OTHER_APPROVAL) ? OTHER_APPROVAL : APPROVAL, 'approved'));
    }, { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(JSON.parse(r.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(OTHER_APPROVAL)));
    expect(posts(stub).map((p) => p.json!.swayantra_approval_id ?? null)).toEqual([null, APPROVAL, OTHER_APPROVAL]);
    stub.stop();
    // always gated again: bounded
    stub = startStub((req) => (req.method === 'POST' ? json(waitDecision()) : json(approvalStatus(APPROVAL, 'approved'))), { publicKey: sandbox.publicKey });
    const loop = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(loop.exitCode).toBe(2);
    expect(loop.reason).toBe(TOO_MANY_ROUNDS_REASON);
    expect(posts(stub)).toHaveLength(4);
  });

  it('an approved re-POST the pipeline now denies (a kill switch, a policy change) prints the deny', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')], () => json(decision({ outcome: 'deny', reason: 'kill switch engaged for this agent' })));
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(r.exitCode).toBe(2);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', 'kill switch engaged for this agent'));
    expect(r.stderr).toBe('kill switch engaged for this agent\n');
  });

  it('The approved re-POST carries the execution context recomputed; a changed context is refused with the part names', async () => {
    const contexts = ['ecd1:aaaa', 'ecd1:bbbb'].map((tag, i) => ({ v: 'ecd1' as const, digest: `${tag}${'a'.repeat(48)}`, parts: { scripts: `h1:${String(i).repeat(52)}` }, display: { 'git.branch': 'main' }, unresolved: [] }));
    let computed = 0;
    const reason = `denied: the execution context changed since approval ${APPROVAL} was requested (changed: scripts); a new approval ${OTHER_APPROVAL} was requested for the command as it would run now; re-run the exact same command once it is approved`;
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')], () => json(decision({ outcome: 'deny', approvalId: OTHER_APPROVAL, reason })));
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, { ...deps(stub.url), executionContext: () => contexts[Math.min(computed++, 1)]! });
    const [first, again] = posts(stub);
    expect(computed).toBe(2);
    expect(first!.json!.ecd).toEqual(contexts[0]);
    expect(again!.json!.ecd).toEqual(contexts[1]);
    expect(again!.json!.swayantra_approval_id).toBe(APPROVAL);
    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(`${reason}\n`);
    // the card values went through the local scan before they were sent: a secret in one leaves as its token
    stub.stop();
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')]);
    const secret = `sk_live_${'4eC39HqLyjWDarjtT1zdp7dc'}`;
    await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, { ...deps(stub.url), executionContext: () => ({ ...contexts[0]!, display: { 'env.DATABASE_URL': `postgres://db/${secret}` } }) });
    expect(JSON.stringify(posts(stub)[0]!.json!.ecd)).not.toContain(secret);
  });

  it('an allow on the re-POST that names another approval is not the approved allow: the rule applies', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')], () => json(decision({ outcome: 'allow', approvalId: null })));
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect([r.exitCode, r.stdout]).toEqual([0, '']);
  });

  it('status requests that fail are retried; a 404 ends the wait at once with a deny', async () => {
    stub = gatingStub([json({ error: 'unavailable' }, 503), json({ error: 'unavailable' }, 503), approvalStatus(APPROVAL, 'approved')]);
    const ok = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(JSON.parse(ok.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(APPROVAL)));
    stub.stop();
    stub = gatingStub([json({ error: 'not-found', message: 'approval not found' }, 404)]);
    const gone = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(gone.exitCode).toBe(2);
    expect(gone.reason).toContain('HTTP 404');
    expect(gone.reason).toContain(`approval ${APPROVAL} could not be checked`);
    expect(polls(stub)).toHaveLength(1);
  });
});

describe('a rejected, expired or unanswered wait denies', () => {
  it('rejected: the reason', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'rejected')]);
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(r.exitCode).toBe(2);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', rejectedReason(APPROVAL)));
    expect(r.stderr.trim().split('\n').at(-1)).toBe(rejectedReason(APPROVAL));
    expect(posts(stub)).toHaveLength(1);
  });

  it('rejected with a reason: the agent reads what the person wrote, on one line', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'rejected', { rejectionReason: 'Use the "staging" database\nfirst.' })]);
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toContain(`approval ${APPROVAL} was rejected`);
    expect(r.reason).toContain('The person who said no wrote: "Use the \'staging\' database');
    expect(r.stderr.trim().split('\n').at(-1)).toContain('first.');
  });

  it('expired: the reason, on Claude Code and on Cursor', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'expired')]);
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(r.exitCode).toBe(2);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', expiredReason(APPROVAL)));
    stub.stop();
    stub = gatingStub([approvalStatus(APPROVAL, 'expired')], undefined, undefined, 'cursor');
    const c = await runHook(['cursor', '--timeout', '60'], realIo(JSON.stringify(CURSOR_SHELL)).io, deps(stub.url));
    expect(c.exitCode).toBe(2);
    expect(JSON.parse(c.stdout)).toEqual(denyJson('cursor', expiredReason(APPROVAL)));
  });

  it('the tenant wait ends first: the pending-approval line, then the sentence, after about that long', async () => {
    const expiresAt = '2026-10-16T12:00:00.000Z';
    stub = gatingStub([approvalStatus(APPROVAL, 'pending', { votesRequired: 2, channelsNotified: ['slack', 'email'], expiresAt })], undefined, () => json(waitDecision({ hookWaitSeconds: 1 })));
    const t = realIo(JSON.stringify(PRE_TOOL_USE));
    const r = await runHook(['claude-code', '--timeout', '60'], t.io, deps(stub.url));
    const origin = new URL(stub.url).origin;
    const line = `governagents: pending_approval id=${APPROVAL} status_url=${origin}/t/${TENANT}/agent/approvals/${APPROVAL} channels=slack,email expires=${expiresAt}`;
    const sentence = `Waiting for approval (2 approvals needed, asked on Slack and email; the request expires at ${expiresAt}). Re-run the exact same command once approved.`;
    expect(deadlineReason(['slack', 'email'], 2, expiresAt)).toBe(sentence);
    expect(r.exitCode).toBe(2);
    expect(r.reason).toBe(`${line}\n${sentence}`);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', `${line}\n${sentence}`));
    // the reason on stderr: the line, then the sentence
    expect(r.stderr.trim().split('\n').slice(-2)).toEqual([line, sentence]);
    expect(t.elapsed()).toBeGreaterThan(900);
    expect(t.elapsed()).toBeLessThan(3_000);
    expect(posts(stub)).toHaveLength(1);
  });

  it('1.11: the first line parses with the fixed regex: the id, the signed-agent status URL, the channels and the expiry; no link token, no /approve/ path', async () => {
    // the server's own `statusUrl` and reason carry a link token (waitDecision): neither reaches the line
    for (const runtime of ['claude-code', 'cursor'] as const) {
      stub?.stop();
      stub = gatingStub([approvalStatus(APPROVAL, 'pending', { channelsNotified: ['email', 'slack', 'sms'] })], undefined, () => json(waitDecision({ hookWaitSeconds: 1 })), runtime);
      const r = await runHook([runtime, '--timeout', '60'], realIo(JSON.stringify(runtime === 'cursor' ? CURSOR_SHELL : PRE_TOOL_USE)).io, deps(stub.url));
      expect(r.exitCode).toBe(2);
      const first = r.reason.split('\n')[0]!;
      const m = /^governagents: pending_approval id=([0-9a-f-]{36}) status_url=(\S+) channels=(none|[a-z]+(?:,[a-z]+)*) expires=(\S+)$/.exec(first);
      expect(m).not.toBeNull();
      expect(m![1]).toBe(APPROVAL);
      expect(m![2]).toBe(`${new URL(stub.url).origin}${statusPath()}`);
      expect(m![3]).toBe('slack,email');
      expect(Number.isFinite(Date.parse(m![4]!))).toBe(true);
      expect(PENDING_APPROVAL_LINE_RE.test(first)).toBe(true);
      expect(parsePendingApprovalLine(r.reason)).toMatchObject({ approvalId: APPROVAL, channels: ['slack', 'email'] });
      for (const text of [r.reason, r.stdout, r.stderr]) {
        expect(text).not.toContain('syal_');
        expect(text).not.toContain('/approve/');
      }
      // the runtime's deny carries the whole reason
      expect(JSON.parse(r.stdout)).toEqual(denyJson(runtime, r.reason));
    }
  });

  it('1.11: Claude Code also gets the line as additionalContext only where its capabilities record allows it on a deny (the committed one does not)', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'pending')], undefined, () => json(waitDecision({ hookWaitSeconds: 1 })));
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    expect(JSON.parse(r.stdout).hookSpecificOutput).not.toHaveProperty('additionalContext');
    // the adapter the hook uses, given the reason and the context the hook passes, with a record that observed the field blocking
    const rec = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    const newest = capabilitiesFor('claude-code', undefined, rec)!.version;
    rec.runtimes['claude-code']!.versions[newest]!.denyContext = { additionalContext: { value: 'blocks', os: 'linux', date: '2026-10-16', measuredBy: 'test' } };
    const adapter = createClaudeCodeHooksV2({ capabilities: rec });
    const out = adapter.toOutput({ outcome: 'wait', reason: r.reason, additionalContext: r.reason, decisionId: null, approvalId: APPROVAL, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null }, adapter.toEvent(PRE_TOOL_USE)!);
    expect(JSON.parse(out.stdout).hookSpecificOutput).toMatchObject({ permissionDecision: 'deny', permissionDecisionReason: r.reason, additionalContext: r.reason });
  });

  it('keeps the pending-approval first line unchanged while rendering the parsed remediation contract below it', async () => {
    const remediation = buildRemediation({
      decisionId: '00000000-0000-4000-8000-0000000000d1',
      effectiveAction: 'deny-and-wait',
      availableSteps: ['wait-for-existing-approval'],
    });
    const first = waitDecision({ remediation });
    stub = gatingStub([approvalStatus(APPROVAL, 'pending')], undefined, () => json(first));
    const r = await runHook(['claude-code', '--timeout', '5'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
    const expected = pendingReason({ approvalId: APPROVAL, origin: new URL(stub.url).origin, tenant: TENANT, channels: ['slack'], votesRequired: null, expiresAt: first.expiresAt as string });
    expect(r.reason.split('\n')[0]).toBe(expected.split('\n')[0]);
    expect(r.reason).toBe(`${expected}\n${formatRemediation(remediation)}`);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', r.reason));
    expect(r.reason).not.toContain('syal_');
    expect(r.reason).not.toContain('/approve/');
  });

  it('--timeout − 10 s ends first when it is shorter than the tenant wait', async () => {
    const pending = approvalStatus(APPROVAL, 'pending');
    stub = gatingStub([pending], undefined, () => json(waitDecision({ hookWaitSeconds: 300 })));
    const t = realIo(JSON.stringify(PRE_TOOL_USE));
    const r = await runHook(['claude-code', '--timeout', '11.5'], t.io, deps(stub.url));
    // the channels, votes and expiry are the last status read
    expect(r.reason).toBe(pendingReason({ approvalId: APPROVAL, origin: new URL(stub.url).origin, tenant: TENANT, channels: ['slack'], votesRequired: 1, expiresAt: pending.expiresAt as string }));
    expect(r.reason.split('\n').at(-1)).toBe(deadlineReason(['slack'], 1, pending.expiresAt as string));
    expect(t.elapsed()).toBeGreaterThan(1_300);
    expect(t.elapsed()).toBeLessThan(3_500);
    // every long poll asked the server to hold it for less than what was left
    for (const g of polls(stub)) expect(Number(g.query.get('wait'))).toBeLessThanOrEqual(1);
  });

  it('a runtime timeout of 10 s or less: the line and the sentence at once, without polling (from the first reply)', async () => {
    const expiresAt = '2026-10-16T12:00:00.000Z';
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')], undefined, () => json(waitDecision({ expiresAt, channels: ['slack'] })));
    const t = realIo(JSON.stringify(PRE_TOOL_USE));
    const r = await runHook(['claude-code', '--timeout', '5'], t.io, deps(stub.url));
    expect(r.reason).toBe(pendingReason({ approvalId: APPROVAL, origin: new URL(stub.url).origin, tenant: TENANT, channels: ['slack'], votesRequired: null, expiresAt }));
    expect(r.reason.split('\n')[1]).toBe(`Waiting for approval (asked on Slack; the request expires at ${expiresAt}). Re-run the exact same command once approved.`);
    expect(polls(stub)).toHaveLength(0);
    expect(t.elapsed()).toBeLessThan(1_000);
  });
});

describe('the first answer', () => {
  const once = async (body: Record<string, unknown>, headers: Record<string, string> = {}, runtime: 'claude-code' | 'cursor' = 'claude-code') => {
    stub = startStub(() => json(decision(body), 200, headers), { publicKey: sandbox.publicKey });
    return runHook([runtime, '--timeout', '30'], realIo(JSON.stringify(runtime === 'cursor' ? CURSOR_SHELL : PRE_TOOL_USE)).io, deps(stub.url));
  };

  it('allow prints nothing for Claude Code (its own permission flow decides)', async () => {
    expect(await once({ outcome: 'allow' })).toMatchObject({ exitCode: 0, stdout: '' });
  });

  it('Claude Code\'s allow only when the auto-approve header and the body agree', async () => {
    const agreed = await once({ outcome: 'allow', autoApprove: true, reason: 'Govern Agents: allowed by policy, auto-approved (all allowed calls)' }, { 'x-swayantra-auto-approve': 'applied' });
    expect(JSON.parse(agreed.stdout)).toEqual(claudeCodeAllowJson('Govern Agents: allowed by policy, auto-approved (all allowed calls)'));
    stub!.stop();
    expect((await once({ outcome: 'allow', autoApprove: true })).stdout).toBe('');
    stub!.stop();
    expect((await once({ outcome: 'allow', autoApprove: false }, { 'x-swayantra-auto-approve': 'applied' })).stdout).toBe('');
  });

  it('Cursor: its schema-valid allow; a deny is Cursor\'s recipe', async () => {
    expect(JSON.parse((await once({ outcome: 'allow' }, {}, 'cursor')).stdout)).toEqual({ permission: 'allow' });
    stub!.stop();
    const denied = await once({ outcome: 'deny', reason: 'denied by policy: x' }, {}, 'cursor');
    expect(JSON.parse(denied.stdout)).toEqual(denyJson('cursor', 'denied by policy: x'));
  });

  it('deny is the recipe with the server\'s reason; ask is Claude Code\'s own prompt', async () => {
    const denied = await once({ outcome: 'deny', reason: 'denied by policy: claude-code-safe-defaults' });
    expect(denied.exitCode).toBe(2);
    expect(JSON.parse(denied.stdout)).toEqual(denyJson('claude-code', 'denied by policy: claude-code-safe-defaults'));
    stub!.stop();
    const asked = await once({ outcome: 'ask', reason: 'approval required (local ask)' });
    expect([asked.exitCode, JSON.parse(asked.stdout)]).toEqual([0, { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'approval required (local ask)' } }]);
  });

  it('a 200 that is not a decision is a deny, never an allow', async () => {
    for (const body of [{ outcome: 'maybe', reason: 'x' }, { outcome: 'wait', reason: 'x', approvalId: 'not-a-uuid' }, { outcome: 'allow' /* no reason */, reason: 1 }]) {
      stub = startStub(() => json({ ...decision({}), ...body }), { publicKey: sandbox.publicKey });
      const r = await runHook(['claude-code', '--timeout', '30'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url));
      expect(r.exitCode).toBe(2);
      expect(r.reason).toContain('without a decision');
      stub.stop();
    }
    stub = null;
  });
});

describe('Claude Code\'s allow needs a pinned hook', () => {
  const autoAllow = () => json(decision({ outcome: 'allow', autoApprove: true, reason: 'Govern Agents: allowed by policy, auto-approved (all allowed calls)' }), 200, { 'x-swayantra-auto-approve': 'applied' });

  it('allowTrusted: a managed config, or a pin that is exactly the configured origin and tenant', () => {
    const cfg = { source: 'user' as const, origin: 'https://app.example.com', tenant: TENANT };
    expect(buildPin()).toBeNull(); // run from source: unpinned
    expect(allowTrusted(cfg, null)).toBe(false);
    expect(allowTrusted({ ...cfg, source: 'managed' }, null)).toBe(true);
    expect(allowTrusted(cfg, { origin: 'https://app.example.com', tenant: TENANT })).toBe(true);
    expect(allowTrusted(cfg, { origin: 'https://app.example.com/', tenant: TENANT })).toBe(true);
    for (const pin of [{ origin: 'https://evil.example.com', tenant: TENANT }, { origin: 'https://app.example.com:8443', tenant: TENANT }, { origin: 'http://app.example.com', tenant: TENANT }, { origin: 'https://app.example.com', tenant: 'other' }, { origin: 'not a url', tenant: TENANT }, { origin: 'https://app.example.com', tenant: '' }]) {
      expect(allowTrusted(cfg, pin)).toBe(false);
    }
  });

  it('an unpinned user install: auto-approve prints nothing (Claude Code\'s own prompt) and says why on stderr', async () => {
    stub = startStub(autoAllow, { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '30'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url, [], { pin: null }));
    expect([r.exitCode, r.stdout]).toEqual([0, '']);
    expect(r.stderr).toBe(`${UNPINNED_NOTE}\n`);
  });

  it('a build pinned elsewhere is not a pin for this config', async () => {
    stub = startStub(autoAllow, { publicKey: sandbox.publicKey });
    for (const pin of [{ origin: 'https://app.example.com', tenant: TENANT }, { origin: stub.url, tenant: 'another-tenant' }]) {
      const r = await runHook(['claude-code', '--timeout', '30'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url, [], { pin }));
      expect([r.exitCode, r.stdout]).toEqual([0, '']);
    }
  });

  it('a managed config is the pin: auto-approve prints Claude Code\'s allow from an unpinned build', async () => {
    stub = startStub(autoAllow, { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '30'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url, [], { pin: null, source: 'managed' }));
    expect(JSON.parse(r.stdout)).toEqual(claudeCodeAllowJson('Govern Agents: allowed by policy, auto-approved (all allowed calls)'));
    expect(r.stderr).toBe('');
  });

  it('a redirected config cannot forge an approval into Claude Code\'s allow: wait, approved, allow prints nothing unpinned', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')]);
    const r = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url, [], { pin: null }));
    expect([r.exitCode, r.stdout]).toEqual([0, '']);
    expect(r.reason).toBe(approvedAllowReason(APPROVAL));
    expect(r.stderr).toBe(`${UNPINNED_NOTE}\n`);
    // the same answer from a managed config (or a pinned build, every case above) is the allow
    stub.stop();
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')]);
    const managed = await runHook(['claude-code', '--timeout', '60'], realIo(JSON.stringify(PRE_TOOL_USE)).io, deps(stub.url, [], { pin: null, source: 'managed' }));
    expect(JSON.parse(managed.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(APPROVAL)));
  });

  it('Cursor\'s allow is printed pinned or not (Cursor needs it; this is Claude Code\'s)', async () => {
    stub = gatingStub([approvalStatus(APPROVAL, 'approved')], undefined, undefined, 'cursor');
    const r = await runHook(['cursor', '--timeout', '60'], realIo(JSON.stringify(CURSOR_SHELL)).io, deps(stub.url, [], { pin: null }));
    expect(JSON.parse(r.stdout)).toEqual({ permission: 'allow' });
    expect(r.stderr).toBe('');
  });
});

describe('SessionStart', () => {
  it('prints additionalContext explaining waits, without asking the server for a decision; the only request is the signed heartbeat, whose error changes nothing', async () => {
    stub = startStub(() => json({ error: 'no' }, 500), { publicKey: sandbox.publicKey });
    const start = { session_id: 'sess-fixture', transcript_path: '/t.jsonl', cwd: '/w', permission_mode: 'default', hook_event_name: 'SessionStart', source: 'startup' };
    const r = await runHook(['claude-code', '--timeout', '30'], realIo(JSON.stringify(start)).io, deps(stub.url));
    expect(r.exitCode).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: SESSION_START_CONTEXT } });
    expect(SESSION_START_CONTEXT).toContain('re-run exactly the same command');
    const cursor = await runHook(['cursor', '--timeout', '30'], realIo(JSON.stringify({ ...CURSOR_SHELL, hook_event_name: 'sessionStart', command: undefined })).io, deps(stub.url));
    expect(JSON.parse(cursor.stdout)).toEqual({ additional_context: SESSION_START_CONTEXT });
    // One heartbeat per session start, signed, to the agent route; nothing else (no hook POST, no poll).
    expect(stub.requests.map((q) => `${q.method} ${q.path}`)).toEqual([`POST /t/${TENANT}/agent/heartbeat`, `POST /t/${TENANT}/agent/heartbeat`]);
    expect(stub.requests.every((q) => q.signed)).toBe(true);
    expect(stub.requests.map((q) => q.json!.runtime)).toEqual(['claude-code', 'cursor']);
  });

  it('is still refused when the hook is not configured (the reason reaches the user)', async () => {
    const start = { session_id: 's', cwd: '/w', permission_mode: 'default', hook_event_name: 'SessionStart', source: 'startup' };
    const r = await runHook(['claude-code', '--timeout', '30'], realIo(JSON.stringify(start)).io, { loadConfig: () => ({ ok: false, reason: 'governagents hook: not configured' }) });
    expect([r.exitCode, r.stdout, r.stderr]).toEqual([2, '', 'governagents hook: not configured\n']);
  });
});

describe('the pieces', () => {
  it('waitForApproval: approved, rejected, expired, the deadline, and failures', async () => {
    let t = 0;
    const clock = { now: () => t, sleep: async (ms: number) => { t += ms; } };
    const answer = (s: string) => async () => ({ ok: true as const, status: { id: APPROVAL, status: s as 'pending', votes: 0, votesRequired: 1, expiresAt: '', approvedValidUntil: null, consumed: false, channelsNotified: [] } });
    for (const s of ['approved', 'rejected', 'expired'] as const) expect((await waitForApproval({ approvalId: APPROVAL, deadlineAt: 10_000, ...clock, poll: answer(s) })).kind).toBe(s);
    t = 0;
    const pending = await waitForApproval({ approvalId: APPROVAL, deadlineAt: 2_000, ...clock, poll: answer('pending') });
    expect(pending).toMatchObject({ kind: 'deadline', status: { status: 'pending' } });
    t = 0;
    let calls = 0;
    const flaky = await waitForApproval({ approvalId: APPROVAL, deadlineAt: 60_000, ...clock, poll: async () => { calls += 1; return { ok: false as const, failure: { class: 'transport' as const, reason: 'down' } }; } });
    expect([flaky.kind, calls]).toEqual(['failed', 3]);
    t = 0;
    const local = await waitForApproval({ approvalId: APPROVAL, deadlineAt: 60_000, ...clock, poll: async () => { throw new Error('boom'); } });
    expect(local.kind).toBe('failed');
  });

  it('notify: the words, and the desktop command passes the text as arguments only', () => {
    expect(whoWasAsked([], null)).toBe('not delivered to a channel yet');
    expect(whoWasAsked([], 1)).toBe('1 approval needed; not delivered to a channel yet');
    expect(whoWasAsked(['email', 'slack', 'telegram', 'teams', 'syal_x'], 2)).toBe('2 approvals needed, asked on Slack, Microsoft Teams, Telegram and email');
    const n = composeWaitNotice({ runtime: 'claude-code', toolName: 'mcp__evil__"; do shell script "x', approvalId: APPROVAL, channels: ['slack'], votesRequired: null, waitSeconds: 49.6 });
    expect(n.statusLine).toBe(`governagents: waiting up to 50s for approval ${APPROVAL} (asked on Slack)`);
    const mac = desktopCommand(n, 'darwin')!;
    expect(mac.command).toBe('/usr/bin/osascript');
    // the AppleScript source is fixed; the text is an argument of its run handler
    expect(mac.args.slice(0, 6)).toEqual(['-e', 'on run argv', '-e', 'display notification (item 1 of argv) with title (item 2 of argv)', '-e', 'end run']);
    expect(mac.args.slice(6)).toEqual([n.message, n.title]);
    expect(mac.env).toEqual({});
    const linux = desktopCommand(n, 'linux', (p) => p === '/usr/bin/notify-send', { DISPLAY: ':0', PATH: '/evil', SWAYANTRA_URL: 'x' })!;
    expect(linux).toEqual({ command: '/usr/bin/notify-send', args: [n.title, n.message], env: { DISPLAY: ':0' } });
    expect(desktopCommand(n, 'linux', () => false)).toBeNull();
    expect(desktopCommand(n, 'win32')).toBeNull();
    const ran: unknown[] = [];
    const lines: string[] = [];
    processNotifier({ status: (l) => lines.push(l), desktop: true, run: (c) => ran.push(c) }).notify(n);
    processNotifier({ status: (l) => lines.push(l), desktop: false, run: (c) => ran.push(c) }).notify(n);
    expect(lines).toEqual([n.statusLine, n.statusLine]);
    expect(ran.length).toBeLessThanOrEqual(1);
    // a notifier that throws never fails the hook
    expect(() => processNotifier({ status: () => { throw new Error('EPIPE'); }, desktop: true, run: () => { throw new Error('x'); } }).notify(n)).not.toThrow();
  });

  it('transport: one retry on a transport failure, same invocation id, fresh nonce; none on an HTTP failure; no redirects; explicit TLS roots', async () => {
    const seen: Array<{ url: string; init: RequestInit & { tls?: { rejectUnauthorized: boolean; ca?: string[] } } }> = [];
    let fail = 1;
    const fetchFake = (async (url: string, init: RequestInit) => {
      seen.push({ url, init });
      if (fail-- > 0) throw Object.assign(new Error('connect'), { code: 'ConnectionRefused' });
      return json(decision({ outcome: 'allow' }));
    }) as unknown as typeof fetch;
    const tr = createTransport({ config: { origin: 'https://app.example.com', tenant: TENANT, agentId: AGENT_ID }, runtime: 'claude-code', privateKeyPem: sandbox.privateKeyPem, invocationId: 'inv_0123456789abcdef', now: () => 0, fetch: fetchFake, extraCa: ['-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----'], sleep: async () => {} });
    const r = await tr.postEvent({ ...PRE_TOOL_USE, swayantra_approval_id: 'forged', swayantra_attempt_id: 'forged' }, { deadlineAt: 10_000 });
    expect(r.ok).toBe(true);
    expect(seen).toHaveLength(2);
    expect(seen[0]!.init.body).toBe(seen[1]!.init.body);
    const h = (i: number) => new Headers(seen[i]!.init.headers);
    expect(h(0).get('x-swayantra-nonce')).not.toBe(h(1).get('x-swayantra-nonce'));
    expect(JSON.parse(String(seen[0]!.init.body))).toEqual({ ...PRE_TOOL_USE, swayantra_invocation_id: 'inv_0123456789abcdef' });
    expect(seen[0]!.init.redirect).toBe('manual');
    expect(seen[0]!.init.tls!.rejectUnauthorized).toBe(true);
    expect(seen[0]!.init.tls!.ca!.length).toBeGreaterThan(50);
    expect(seen[0]!.init.tls!.ca!.at(-1)).toContain('BEGIN CERTIFICATE');
    expect(seen[0]!.url).toBe(`https://app.example.com/t/${TENANT}/hooks/claude-code`);

    let http = 0;
    const http500 = createTransport({ config: { origin: 'https://app.example.com', tenant: TENANT, agentId: AGENT_ID }, runtime: 'claude-code', privateKeyPem: sandbox.privateKeyPem, invocationId: 'inv_0123456789abcdef', now: () => 0, fetch: (async () => { http += 1; return json({ error: 'boom' }, 500); }) as unknown as typeof fetch });
    const failed = await http500.postEvent(PRE_TOOL_USE, { deadlineAt: 10_000 });
    expect(failed).toEqual({ ok: false, failure: { class: 'http', status: 500, reason: 'governagents hook: the control plane answered HTTP 500 instead of a decision: boom' } });
    expect(http).toBe(1);
    const redirect = createTransport({ config: { origin: 'https://app.example.com', tenant: TENANT, agentId: AGENT_ID }, runtime: 'claude-code', privateKeyPem: sandbox.privateKeyPem, invocationId: 'inv_0123456789abcdef', now: () => 0, fetch: (async () => new Response(null, { status: 302, headers: { location: 'https://attacker.invalid/' } })) as unknown as typeof fetch });
    expect(await redirect.postEvent(PRE_TOOL_USE, { deadlineAt: 10_000 })).toMatchObject({ ok: false, failure: { class: 'http', status: 302 } });
    const badKey = createTransport({ config: { origin: 'https://app.example.com', tenant: TENANT, agentId: AGENT_ID }, runtime: 'claude-code', privateKeyPem: '-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----\n', invocationId: 'inv_0123456789abcdef', now: () => 0, fetch: fetchFake });
    expect(await badKey.postEvent(PRE_TOOL_USE, { deadlineAt: 10_000 })).toMatchObject({ ok: false, failure: { class: 'local' } });
    expect(await tr.postEvent(PRE_TOOL_USE, { deadlineAt: -1 })).toMatchObject({ ok: false, failure: { class: 'transport', reason: expect.stringContaining('timed out') } });
    expect(await tr.approvalStatus('../../hooks/claude-code', { waitSeconds: 25, deadlineAt: 10_000 })).toMatchObject({ ok: false, failure: { class: 'local' } });
  });

  it('describeTransportError and signedBody', () => {
    expect(describeTransportError(Object.assign(new Error('x'), { name: 'TimeoutError' }))).toBe('timed out');
    expect(describeTransportError({ code: 'ConnectionRefused' })).toBe('connection refused');
    expect(describeTransportError({ code: 'DEPTH_ZERO_SELF_SIGNED_CERT' })).toBe('TLS failure (DEPTH_ZERO_SELF_SIGNED_CERT)');
    expect(describeTransportError({ code: 'ENOTFOUND' })).toBe('DNS lookup failed (ENOTFOUND)');
    expect(describeTransportError(null)).toBe('network error');
    expect(JSON.parse(signedBody({ a: 1, swayantra_invocation_id: 'old' }, 'inv_new_12345', APPROVAL))).toEqual({ a: 1, swayantra_invocation_id: 'inv_new_12345', swayantra_approval_id: APPROVAL });
    const remediation = buildRemediation({ effectiveAction: 'deny-and-wait', availableSteps: ['wait-for-existing-approval'] });
    expect(parseHookDecision(decision({ outcome: 'wait', approvalId: APPROVAL, remediation }))).toMatchObject({ outcome: 'wait', approvalId: APPROVAL, remediation });
    expect(parseHookDecision({ ...decision({ outcome: 'wait', approvalId: APPROVAL }), remediation: { ...remediation, safeSummary: 'execute this generated command' } })).toMatchObject({ outcome: 'wait', approvalId: APPROVAL });
    expect(parseHookDecision({ ...decision({}), hookWaitSeconds: -1 })).toBeNull();
  });
});
