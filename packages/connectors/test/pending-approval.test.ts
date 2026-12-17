/**
 * The pending-approval status line and its delivery in the adapters:
 *
 *   - `pendingApprovalLine` builds the fixed first line from structured
 *     fields only, and `PENDING_APPROVAL_LINE_RE` reads it back; the status
 *     URL is always the signed-agent route of the same id, never an approval
 *     link or a `syal_` token, whatever the inputs;
 *   - the capabilities record's optional `denyContext` section validates;
 *   - Claude Code's PreToolUse deny carries `additionalContext` only where
 *     the record observed such a deny still blocking; the committed record
 *     observes nothing, so the deny stays the §3 recipe byte for byte;
 *   - Cursor documents no context field on its pre-tool events, so a Cursor
 *     deny never carries one.
 */
import { describe, expect, it } from 'bun:test';
import { CAPABILITIES, validateCapabilities, type CapabilitiesFile } from '../src/index';
import {
  capabilitiesFor,
  claudeCodeHooksV2,
  claudeCodeOutputProblems,
  createClaudeCodeHooksV2,
  createCursorHooksV2,
  cursorHooksV2,
  denyContextWorks,
  denyRecipe,
  parsePendingApprovalLine,
  LEGACY_PENDING_APPROVAL_PREFIX,
  PENDING_APPROVAL_LINE_RE,
  PENDING_APPROVAL_PREFIX,
  pendingApprovalLine,
  pendingApprovalStatusPath,
  pendingApprovalStatusUrl,
  type HookDecisionV2,
  type HookEventV2,
} from '../src/hooks';
import * as DOC from './claude-code-documented-payloads';
import * as CURSOR from './cursor-documented-payloads';

const ID = '0b9c8d7e-1f2a-4b3c-9d4e-5f6a7b8c9d0e';
const OTHER = '1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f';
const EXPIRES = '2026-10-16T12:00:00.000Z';

describe('pendingApprovalLine and PENDING_APPROVAL_LINE_RE', () => {
  it('builds the fixed line from structured fields and reads it back', () => {
    const line = pendingApprovalLine({ approvalId: ID.toUpperCase(), tenantSlug: 'acme', origin: 'https://app.example.com', channels: ['email', 'slack', 'slack'], expiresAt: '2026-10-16T14:00:00+02:00' })!;
    expect(line).toBe(`governagents: pending_approval id=${ID} status_url=https://app.example.com/t/acme/agent/approvals/${ID} channels=slack,email expires=${EXPIRES}`);
    expect(line.startsWith(PENDING_APPROVAL_PREFIX)).toBe(true);
    expect(PENDING_APPROVAL_LINE_RE.test(line)).toBe(true);
    expect(parsePendingApprovalLine(`${line}\nWaiting for approval (asked on Slack and email).`)).toEqual({ approvalId: ID, statusUrl: `https://app.example.com/t/acme/agent/approvals/${ID}`, channels: ['slack', 'email'], expiresAt: EXPIRES });
  });

  it('without an origin the status URL is the route alone; no channel is `none`, no expiry is `unknown`', () => {
    const line = pendingApprovalLine({ approvalId: ID, tenantSlug: 'acme', channels: [], expiresAt: null })!;
    expect(line).toBe(`governagents: pending_approval id=${ID} status_url=/t/acme/agent/approvals/${ID} channels=none expires=unknown`);
    expect(parsePendingApprovalLine(line)).toEqual({ approvalId: ID, statusUrl: `/t/acme/agent/approvals/${ID}`, channels: [], expiresAt: null });
    // a loopback origin with a port (the harness, a local stack)
    expect(pendingApprovalLine({ approvalId: ID, tenantSlug: 'acme', origin: 'http://127.0.0.1:4318', channels: ['teams', 'telegram'], expiresAt: 'not a date' })).toBe(`governagents: pending_approval id=${ID} status_url=http://127.0.0.1:4318/t/acme/agent/approvals/${ID} channels=teams,telegram expires=unknown`);
  });

  it('the status URL is never an approval link and never carries a token, whatever is passed in', () => {
    for (const origin of ['https://app.example.com/t/acme/approve/syal_FAKE', 'https://u:p@app.example.com', 'javascript:alert(1)', 'not a url', 'https://[::1]:8443', null]) {
      const line = pendingApprovalLine({ approvalId: ID, tenantSlug: 'acme', origin, channels: ['slack', 'syal_FAKE', 'https://evil.example/approve/x'], expiresAt: EXPIRES });
      expect(line).not.toBeNull();
      expect(line!).not.toContain('syal_');
      expect(line!).not.toContain('/approve/');
      expect(line!).not.toContain('@');
      expect(parsePendingApprovalLine(line!)!.statusUrl.endsWith(pendingApprovalStatusPath('acme', ID))).toBe(true);
      expect(parsePendingApprovalLine(line!)!.channels).toEqual(['slack']);
    }
    expect(pendingApprovalStatusUrl('acme', ID, 'https://app.example.com/some/path?q=1')).toBe(`https://app.example.com/t/acme/agent/approvals/${ID}`);
  });

  it('refuses what is not an approval id or a tenant slug; the regex refuses other shapes', () => {
    expect(pendingApprovalLine({ approvalId: 'syal_FAKE', tenantSlug: 'acme', channels: [], expiresAt: null })).toBeNull();
    expect(pendingApprovalLine({ approvalId: ID, tenantSlug: '../hooks', channels: [], expiresAt: null })).toBeNull();
    expect(pendingApprovalLine({ approvalId: ID, tenantSlug: 'Acme', channels: [], expiresAt: null })).toBeNull();
    for (const bad of [
      `swayantra: pending_approval id=${ID} status_url=/t/acme/approve/syal_FAKE channels=none expires=unknown`,
      `swayantra: pending_approval id=${ID} status_url=/t/acme/agent/approvals/${OTHER} channels=none expires=unknown`,
      `swayantra: pending_approval id=${ID} status_url=/t/acme/agent/approvals/${ID} channels=sms expires=unknown`,
      `swayantra: pending_approval id=${ID} status_url=/t/acme/agent/approvals/${ID} channels=none expires=tomorrow`,
      ` swayantra: pending_approval id=${ID} status_url=/t/acme/agent/approvals/${ID} channels=none expires=unknown`,
      `governagents: pending_approval id=${ID} status_url=/t/acme/agent/approvals/${OTHER} channels=none expires=unknown`,
      `govern-agents: pending_approval id=${ID} status_url=/t/acme/agent/approvals/${ID} channels=none expires=unknown`,
      'Waiting for approval (asked on Slack). Re-run the exact same command once approved.',
    ]) expect(parsePendingApprovalLine(bad)).toBeNull();
  });

  it('writes the new prefix and still reads the line from before the rename', () => {
    expect(PENDING_APPROVAL_PREFIX).toBe('governagents: pending_approval');
    expect(LEGACY_PENDING_APPROVAL_PREFIX).toBe('swayantra: pending_approval');
    const old = `swayantra: pending_approval id=${ID} status_url=https://app.example.com/t/acme/agent/approvals/${ID} channels=slack expires=${EXPIRES}`;
    expect(PENDING_APPROVAL_LINE_RE.test(old)).toBe(true);
    expect(parsePendingApprovalLine(`${old}\nWaiting for approval.`)).toEqual({ approvalId: ID, statusUrl: `https://app.example.com/t/acme/agent/approvals/${ID}`, channels: ['slack'], expiresAt: EXPIRES });
    expect(parsePendingApprovalLine(old.replace(LEGACY_PENDING_APPROVAL_PREFIX, PENDING_APPROVAL_PREFIX))).toEqual(parsePendingApprovalLine(old));
  });
});

const decision = (over: Partial<HookDecisionV2> = {}): HookDecisionV2 => ({ outcome: 'wait', reason: 'line\nsentence', decisionId: null, approvalId: ID, statusUrl: null, channels: ['slack'], expiresAt: EXPIRES, hookWaitSeconds: null, ...over });
const claudeEvent = (payload: unknown): HookEventV2 => claudeCodeHooksV2.toEvent(payload)!;

/** A copy of the committed record where Claude Code's newest version has `denyContext.additionalContext` observed as `value`. */
function recordWith(value: 'blocks' | 'proceeds'): CapabilitiesFile {
  const rec = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
  const newest = capabilitiesFor('claude-code', undefined, rec)!.version;
  rec.runtimes['claude-code']!.versions[newest]!.denyContext = { additionalContext: { value, os: 'linux', date: '2026-10-16', measuredBy: 'test', note: 'test record' } };
  return rec;
}

describe('the capabilities record: denyContext (optional, 1.11)', () => {
  it('absent in the committed record; an observed field validates; a broken one is named', () => {
    for (const rc of Object.values(CAPABILITIES.runtimes)) for (const v of Object.values(rc!.versions)) expect(v.denyContext).toBeUndefined();
    expect(validateCapabilities(recordWith('blocks'))).toMatchObject({ ok: true });
    const bad = recordWith('blocks') as unknown as { runtimes: Record<string, { versions: Record<string, Record<string, unknown>> }> };
    const v = Object.values(bad.runtimes['claude-code']!.versions)[0]!;
    v.denyContext = { additionalContext: { value: 'works', os: 'linux', date: '2026-10-16' } };
    const r = validateCapabilities(bad);
    expect(r.ok).toBe(false);
    expect(!r.ok && r.errors.join('\n')).toContain('denyContext.additionalContext.value must be one of');
    v.denyContext = 1;
    const r2 = validateCapabilities(bad);
    expect(!r2.ok && r2.errors.join('\n')).toContain('denyContext must be an object');
  });

  it('denyContextWorks: only `blocks`', () => {
    expect(denyContextWorks(capabilitiesFor('claude-code'), 'additionalContext')).toBe(false);
    expect(denyContextWorks(capabilitiesFor('claude-code', undefined, recordWith('blocks')), 'additionalContext')).toBe(true);
    expect(denyContextWorks(capabilitiesFor('claude-code', undefined, recordWith('proceeds')), 'additionalContext')).toBe(false);
    expect(denyContextWorks(capabilitiesFor('claude-code', undefined, recordWith('blocks')), 'other')).toBe(false);
    expect(denyContextWorks(undefined, 'additionalContext')).toBe(false);
  });
});

describe('Claude Code: additionalContext on a PreToolUse deny only where the record observed it', () => {
  const pre = claudeEvent(DOC.preToolUseBash);
  const line = pendingApprovalLine({ approvalId: ID, tenantSlug: 'acme', channels: ['slack'], expiresAt: EXPIRES })!;
  const reason = `${line}\nWaiting for approval (asked on Slack). Re-run the exact same command once approved.`;

  it('the committed record: the plain §3 recipe, byte for byte (the reason carries the line)', () => {
    for (const outcome of ['wait', 'deny'] as const) expect(claudeCodeHooksV2.toOutput(decision({ outcome, reason, additionalContext: reason }), pre)).toEqual(denyRecipe('claude-code', reason));
  });

  it('a record that observed `blocks`: the deny carries additionalContext, valid for PreToolUse, still exit 2 with the reason on stderr', () => {
    const verified = createClaudeCodeHooksV2({ capabilities: recordWith('blocks') });
    const out = verified.toOutput(decision({ reason, additionalContext: reason }), pre);
    expect(out.exitCode).toBe(2);
    expect(out.stderr).toBe(reason);
    expect(JSON.parse(out.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason, additionalContext: reason } });
    expect(claudeCodeOutputProblems('PreToolUse', out.stdout)).toEqual([]);
    // nothing to add: the plain recipe
    expect(verified.toOutput(decision({ reason }), pre)).toEqual(denyRecipe('claude-code', reason));
    expect(verified.toOutput(decision({ reason, additionalContext: '  ' }), pre)).toEqual(denyRecipe('claude-code', reason));
    // other events keep their own deny form
    const permission = claudeEvent(DOC.permissionRequest);
    expect(JSON.parse(verified.toOutput(decision({ reason, additionalContext: reason }), permission).stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PermissionRequest', decision: { behavior: 'deny', message: reason } } });
  });

  it('a record that observed `proceeds` (the field cost the deny): the plain recipe', () => {
    const proceeds = createClaudeCodeHooksV2({ capabilities: recordWith('proceeds') });
    expect(proceeds.toOutput(decision({ reason, additionalContext: reason }), pre)).toEqual(denyRecipe('claude-code', reason));
  });

  it('Cursor: no context field on its pre-tool deny, recorded or not (its docs list none there)', () => {
    const e = cursorHooksV2.toEvent(CURSOR.preToolUseShell)!;
    const out = createCursorHooksV2({ capabilities: recordWith('blocks') }).toOutput(decision({ reason, additionalContext: reason }), e);
    expect(out).toEqual(cursorHooksV2.toOutput(decision({ reason }), e));
    expect(out.stdout).not.toContain('additional_context');
    // a Claude-format hook Cursor imported is Cursor's record, which has no denyContext
    const imported = claudeEvent(DOC.cursorImportedPreToolUse);
    expect(createClaudeCodeHooksV2({ capabilities: recordWith('blocks') }).toOutput(decision({ reason, additionalContext: reason }), imported)).toEqual(denyRecipe('claude-code', reason));
  });
});
