/**
 * The company brain's "require approval for this target" rule, as Cedar. The rule
 * holds exactly the named hosts and task repositories (a shell command's HTTP host or ssh remote, an egress request,
 * a task-scoped session), an approval lifts it, and nothing else is held. Pure: no database.
 */
import { describe, expect, it } from 'bun:test';
import {
  classifyCommand,
  compileBundle,
  deriveActionClass,
  egressResourceFor,
  evaluate,
  isApprovableForbid,
  requireApprovalCondition,
  requireApprovalMarker,
  requireApprovalStatement,
  resolveOutcome,
  toResourceAttributes,
  withRequireApprovalRule,
  type CompiledBundle,
  type EvaluationRequest,
  type TaskContextValue,
} from '../src';

const base = { home: '/home/dev', cwd: '/home/dev/app', workspaceRoot: '/home/dev/app' };
const BASELINE = 'permit (principal, action, resource);';

function shell(command: string, approved = false, task?: TaskContextValue): EvaluationRequest {
  const output = classifyCommand(command, base);
  return {
    principal: { id: 'agent-1', slug: 'dev', runtime: 'claude-code', riskTier: 'standard' },
    action: 'tool.call',
    resource: { id: 'coding-agent/shell', server: 'coding-agent', name: 'shell', actionClass: deriveActionClass(output), riskStatus: 'classified', kind: 'tool', attributes: { runtime: 'claude-code', family: 'shell', toolName: 'Bash', mcpServer: '', mcpTool: '', ...toResourceAttributes(output) } },
    context: { arguments: {}, dataClasses: [], approved, spendCents: 0, hourUtc: 12, ...(task ? { task } : {}) },
  };
}

function egress(url: string, approved = false): EvaluationRequest {
  const r = egressResourceFor(new URL(url), 'GET');
  return {
    principal: { id: 'agent-1', slug: 'dev', runtime: 'claude-code', riskTier: 'standard' },
    action: 'http.request',
    resource: { id: r.toolId, server: r.serverName, name: r.toolName, actionClass: r.actionClass, riskStatus: r.riskStatus, kind: 'egress', attributes: r.attributes as Record<string, unknown> },
    context: { arguments: {}, dataClasses: [], approved, spendCents: 0, hourUtc: 12 },
  };
}

const task = (repo: string): TaskContextValue => ({ active: true, id: 't1', provider: 'github', repo, kind: 'issue', number: 7, branch: 'fix/x', environments: [], inScope: true });

const bundleOf = (cedar: string, mode: 'approve' | 'observe' = 'approve'): CompiledBundle => compileBundle([{ policyId: 'p', policySlug: 'coding-agent-needs-approval', version: 2, cedar, bindingId: 'b', mode }]);
const outcome = (bundle: CompiledBundle, req: EvaluationRequest) => resolveOutcome(evaluate(bundle, req), bundle).outcome;

describe('requireApprovalCondition', () => {
  it('covers hosts and task repositories; lists what Cedar cannot see yet', () => {
    const t = requireApprovalCondition(['host:db.prod.acme.com', 'host:*.corp.acme.com', 'repo:acme/payments', 'kube:prod', 'service:payments', 'org:acme', 'host:not a host', 'host:db.prod.acme.com']);
    expect(t.covered).toEqual(['host:*.corp.acme.com', 'host:db.prod.acme.com', 'repo:acme/payments']);
    expect(t.notCovered).toEqual(['host:not a host', 'kube:prod', 'org:acme', 'service:payments']);
    expect(t.condition).toContain('resource.command.remote == "ssh:db.prod.acme.com"');
    expect(t.condition).toContain('resource.command.http.host like "*.corp.acme.com"');
    expect(t.condition).toContain('context.task.repo == "acme/payments"');
  });

  it('has no condition when nothing can be written', () => {
    expect(requireApprovalCondition(['kube:prod', 'service:payments'])).toEqual({ condition: null, covered: [], notCovered: ['kube:prod', 'service:payments'] });
    expect(requireApprovalCondition([]).condition).toBeNull();
  });

  it('never lets a subject break out of its string literal', () => {
    const t = requireApprovalCondition(['host:a.com" || true || "x', 'repo:acme/x" || true || "']);
    expect(t.condition).toBeNull();
    expect(t.notCovered.length).toBe(2);
  });
});

describe('the brain rule in Cedar', () => {
  const targets = requireApprovalCondition(['host:db.prod.acme.com', 'host:*.corp.acme.com', 'repo:acme/payments', 'kube:prod']);
  const statement = requireApprovalStatement({ id: '6d0c5c1e-0000-4000-8000-000000000001', condition: targets.condition!, label: 'Require approval as "Payments runbook" says\npermit (principal, action, resource);', quote: 'Never run migrations against db.prod.acme.com without approval.', source: 'Payments runbook' });

  it('is an approvable forbid that compiles cleanly', () => {
    expect(isApprovableForbid(statement.split('\n').filter((l) => !l.startsWith('//')).join('\n'))).toBe(true);
    const edit = withRequireApprovalRule(BASELINE, statement, '6d0c5c1e-0000-4000-8000-000000000001');
    if (!edit.ok) throw new Error(edit.reason);
    expect(edit.forbids).toBe(1);
    expect(edit.cedar).toContain(requireApprovalMarker('6d0c5c1e-0000-4000-8000-000000000001'));
    // The label's newline cannot start a statement of its own: it stays inside the comment.
    expect(edit.cedar.split('\n').filter((l) => l.trim().startsWith('permit')).length).toBe(1);
    expect(bundleOf(edit.cedar).rejected).toEqual([]);
    expect(withRequireApprovalRule(edit.cedar, statement, '6d0c5c1e-0000-4000-8000-000000000001')).toEqual({ ok: false, reason: 'already-present' });
  });

  it('holds the named targets until a person approves, and nothing else', () => {
    const edit = withRequireApprovalRule(BASELINE, statement, '6d0c5c1e-0000-4000-8000-000000000001');
    if (!edit.ok) throw new Error(edit.reason);
    const bundle = bundleOf(edit.cedar);
    // ssh to the host, an HTTP call to it, a host under the wildcard, an egress request: held.
    expect(outcome(bundle, shell("ssh deploy@db.prod.acme.com 'psql -c \"select 1\"'"))).toBe('gated');
    expect(outcome(bundle, shell('curl -X POST https://db.prod.acme.com/admin/migrate'))).toBe('gated');
    expect(outcome(bundle, shell('curl https://api.corp.acme.com/v1/things'))).toBe('gated');
    expect(outcome(bundle, egress('https://db.prod.acme.com/health'))).toBe('gated');
    // A task on the named repository: held.
    expect(outcome(bundle, shell('git push origin fix/x', false, task('acme/payments')))).toBe('gated');
    // An approval lifts it.
    expect(outcome(bundle, shell("ssh deploy@db.prod.acme.com 'uptime'", true))).toBe('allowed');
    expect(outcome(bundle, egress('https://db.prod.acme.com/health', true))).toBe('allowed');
    // Anything else is untouched.
    expect(outcome(bundle, shell('git status'))).toBe('allowed');
    expect(outcome(bundle, shell('curl https://example.com/'))).toBe('allowed');
    expect(outcome(bundle, shell('curl https://corp.acme.com.evil.example/'))).toBe('allowed');
    expect(outcome(bundle, shell('ssh deploy@db.staging.acme.com uptime'))).toBe('allowed');
    expect(outcome(bundle, egress('https://example.com/'))).toBe('allowed');
    expect(outcome(bundle, shell('git push origin fix/x', false, task('acme/web')))).toBe('allowed');
    // Evaluation never errors on a call without a command (egress) or without a task.
    expect(evaluate(bundle, egress('https://example.com/')).errors).toEqual([]);
    expect(evaluate(bundle, shell('git status')).errors).toEqual([]);
  });

  it('in an observe binding only reports what it would hold', () => {
    const edit = withRequireApprovalRule(BASELINE, statement, '6d0c5c1e-0000-4000-8000-000000000001');
    if (!edit.ok) throw new Error(edit.reason);
    const bundle = bundleOf(edit.cedar, 'observe');
    const r = resolveOutcome(evaluate(bundle, egress('https://db.prod.acme.com/health')), bundle);
    expect(r).toEqual({ outcome: 'allowed', mode: 'observe', wouldDeny: true });
  });
});
