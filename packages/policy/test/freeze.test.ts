/**
 * Freeze windows at decision time.
 *
 *   - `freezeContext(windows, now)`: half-open windows, invalid ones ignored, the
 *     window that ends last reported, the sentinel otherwise;
 *   - `coding-agent-critical`'s `freeze` forbid reads the Cedar context attribute: with
 *     `context.freeze.active` every call that is not informational is denied on every
 *     surface (hook, MCP gateway, egress), reads, prompts and GETs still flow, and no
 *     approval lifts it; a call that carries the `freeze` risk id (what the pipeline's
 *     step adds) is denied without the context too, so replay agrees;
 *   - the pack still keeps the contract (`context.freeze` is in the entity model), and a
 *     policy reading a field `context.freeze` does not have is rejected.
 */
import { describe, expect, it } from 'bun:test';
import {
  CODING_AGENT_PACKS,
  EXAMPLE_FREEZE,
  INACTIVE_FREEZE,
  codingAgentPackCedar,
  compileBundle,
  egressResourceFor,
  evaluate,
  exampleCall,
  freezeContext,
  freezeTimeMs,
  resolveOutcome,
  toResourceAttributes,
  validatePackAgainstContract,
  type FreezeContextValue,
  type ToolResource,
} from '../src/index';
import { applySessionRisks } from '../src/commands';
import { emptyClassifierOutput } from '../src/contract';

const NOW = Date.parse('2026-12-20T12:00:00Z');
const HOUR = 3_600_000;
const iso = (ms: number) => new Date(ms).toISOString();

describe('freezeContext', () => {
  it('is the sentinel with no windows, and a fresh object each time', () => {
    expect(freezeContext([], NOW)).toEqual({ active: false, windowId: '', endsAt: '' });
    expect(freezeContext(undefined, NOW)).toEqual({ ...INACTIVE_FREEZE });
    expect(freezeContext(null, NOW)).not.toBe(INACTIVE_FREEZE);
    expect(Object.isFrozen(INACTIVE_FREEZE)).toBe(true);
  });

  it('a window is active from its start (inclusive) to its end (exclusive)', () => {
    const w = [{ id: 'release', startsAt: iso(NOW), endsAt: iso(NOW + HOUR) }];
    expect(freezeContext(w, NOW)).toEqual({ active: true, windowId: 'release', endsAt: iso(NOW + HOUR) });
    expect(freezeContext(w, NOW + HOUR - 1).active).toBe(true);
    expect(freezeContext(w, NOW + HOUR).active).toBe(false);
    expect(freezeContext(w, NOW - 1).active).toBe(false);
    // a Date works as well as epoch ms
    expect(freezeContext(w, new Date(NOW + 1))).toMatchObject({ active: true, windowId: 'release' });
  });

  it('accepts ISO strings, epoch ms and Dates as bounds; ignores windows that are not times or end before they start', () => {
    expect(freezeContext([{ id: 'ms', startsAt: NOW - HOUR, endsAt: NOW + HOUR }], NOW)).toMatchObject({ active: true, windowId: 'ms' });
    expect(freezeContext([{ id: 'date', startsAt: new Date(NOW - HOUR), endsAt: new Date(NOW + HOUR) }], NOW)).toMatchObject({ active: true, windowId: 'date' });
    for (const bad of [
      { id: 'never', startsAt: 'never', endsAt: iso(NOW + HOUR) },
      { id: 'backwards', startsAt: iso(NOW + HOUR), endsAt: iso(NOW - HOUR) },
      { id: 'empty', startsAt: iso(NOW), endsAt: iso(NOW) },
      { id: 'blank', startsAt: '', endsAt: iso(NOW + HOUR) },
      { id: 'nan', startsAt: Number.NaN, endsAt: NOW + HOUR },
      { id: 'invalid-date', startsAt: new Date('x'), endsAt: NOW + HOUR },
    ]) expect({ id: bad.id, active: freezeContext([bad], NOW).active }).toEqual({ id: bad.id, active: false });
    expect(freezeContext([{ startsAt: NOW - 1, endsAt: NOW + 1 } as never, null as never], NOW).active).toBe(false);
    expect(freezeTimeMs('2026-12-20T12:00:00Z')).toBe(NOW);
    expect(freezeTimeMs(NOW + 0.7)).toBe(NOW);
  });

  it('of several active windows, reports the one that ends last (ties: the smallest id)', () => {
    const windows = [
      { id: 'short', startsAt: iso(NOW - HOUR), endsAt: iso(NOW + HOUR) },
      { id: 'long-b', startsAt: iso(NOW - 2 * HOUR), endsAt: iso(NOW + 5 * HOUR) },
      { id: 'long-a', startsAt: iso(NOW - 3 * HOUR), endsAt: iso(NOW + 5 * HOUR) },
      { id: 'later', startsAt: iso(NOW + 6 * HOUR), endsAt: iso(NOW + 9 * HOUR) },
      { id: 'over', startsAt: iso(NOW - 9 * HOUR), endsAt: iso(NOW - 6 * HOUR) },
    ];
    expect(freezeContext(windows, NOW)).toEqual({ active: true, windowId: 'long-a', endsAt: iso(NOW + 5 * HOUR) });
    expect(freezeContext(windows, NOW + 7 * HOUR)).toEqual({ active: true, windowId: 'later', endsAt: iso(NOW + 9 * HOUR) });
    expect(freezeContext(windows, NOW + 10 * HOUR).active).toBe(false);
  });
});

describe('the freeze forbid in coding-agent-critical', () => {
  const bundle = compileBundle(CODING_AGENT_PACKS.map((p, i) => ({ policyId: `p-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: p.recommendedMode! })));
  const principal = { id: 'agent-1', slug: 'dev', runtime: 'claude-code', riskTier: 'standard' };
  const ACTIVE: FreezeContextValue = { ...EXAMPLE_FREEZE };
  const decide = (action: string, resource: ToolResource, ctx: { freeze?: FreezeContextValue; approved?: boolean } = {}) => {
    const ev = evaluate(bundle, { principal, action, resource, context: { arguments: {}, dataClasses: [], approved: ctx.approved ?? false, spendCents: 0, hourUtc: 12, ...(ctx.freeze ? { freeze: ctx.freeze } : {}) } });
    return { outcome: resolveOutcome(ev, bundle).outcome, errors: ev.errors, by: [...new Set(ev.determining.map((d) => d.policySlug))].sort() };
  };
  /** A coding-agent resource with the classifier's attributes and no risk id: only the context can freeze it. */
  const clean = (family: 'shell' | 'file.write' | 'file.read' | 'prompt', op: string, actionClass: string): ToolResource => {
    const out = emptyClassifierOutput();
    out.op = op;
    out.command.parsed = true;
    return { id: `coding-agent/${family}`, server: 'coding-agent', name: family, actionClass, riskStatus: 'classified', kind: 'tool', attributes: { runtime: 'claude-code', family, toolName: 'X', mcpServer: '', mcpTool: '', ...toResourceAttributes(out) } };
  };

  it('the example window is the one freezeContext computes', () => {
    expect(EXAMPLE_FREEZE).toEqual({ active: true, windowId: 'release-freeze', endsAt: '2027-01-04T00:00:00.000Z' });
  });

  it('context.freeze alone denies every call that is not informational, by coding-agent-critical, with no Cedar error', () => {
    for (const r of [clean('shell', 'shell.exec', 'reversible-write'), clean('file.write', 'file.write', 'reversible-write')]) {
      expect(decide('tool.call', r)).toEqual({ outcome: 'allowed', errors: [], by: ['coding-agent-baseline'] });
      expect(decide('tool.call', r, { freeze: ACTIVE })).toEqual({ outcome: 'denied', errors: [], by: ['coding-agent-critical'] });
      // the floor reads no approval: an approval for the exact request does not lift a freeze
      expect(decide('tool.call', r, { freeze: ACTIVE, approved: true }).outcome).toBe('denied');
    }
    // the sentinel freezes nothing
    expect(decide('tool.call', clean('shell', 'shell.exec', 'reversible-write'), { freeze: { active: false, windowId: '', endsAt: '' } }).outcome).toBe('allowed');
  });

  it('reads, prompts and other informational calls still flow during a freeze', () => {
    expect(decide('tool.call', clean('file.read', 'file.read', 'informational'), { freeze: ACTIVE })).toEqual({ outcome: 'allowed', errors: [], by: ['coding-agent-baseline'] });
    expect(decide('prompt.submit', clean('prompt', 'prompt.submit', 'informational'), { freeze: ACTIVE }).outcome).toBe('allowed');
  });

  it('a call carrying the freeze risk id is denied without the context, so a replay of the stored attributes agrees', () => {
    const out = emptyClassifierOutput();
    out.op = 'shell.exec';
    out.command.parsed = true;
    expect(applySessionRisks(out, { freezeActive: true })).toEqual(['freeze']);
    const resource: ToolResource = { ...clean('shell', 'shell.exec', 'reversible-write'), attributes: { runtime: 'claude-code', family: 'shell', toolName: 'Bash', mcpServer: '', mcpTool: '', ...toResourceAttributes(out) } };
    expect(decide('tool.call', resource)).toEqual({ outcome: 'denied', errors: [], by: ['coding-agent-critical'] });
  });

  it('covers MCP gateway tools and egress too: writes are denied, reads and GETs flow', () => {
    const mcp = (name: string, actionClass: string): ToolResource => ({ id: `github/${name}`, server: 'github', name, actionClass, riskStatus: 'classified', kind: 'tool', attributes: toResourceAttributes(emptyClassifierOutput()) });
    expect(decide('tool.call', mcp('create_issue', 'reversible-write'), { freeze: ACTIVE }).outcome).toBe('denied');
    expect(decide('tool.call', mcp('get_issue', 'informational'), { freeze: ACTIVE }).outcome).toBe('allowed');
    // egress: the packs permit no egress on their own, so bind allow-all beside them
    const withEgress = compileBundle([
      { policyId: 'base', policySlug: 'allow-all-baseline', version: 1, cedar: 'permit(principal, action, resource);', bindingId: 'b-base', mode: 'enforce' },
      { policyId: 'crit', policySlug: 'coding-agent-critical', version: 1, cedar: codingAgentPackCedar('coding-agent-critical'), bindingId: 'b-crit', mode: 'enforce' },
    ]);
    const egress = (method: string): ToolResource => {
      const r = egressResourceFor(new URL('https://api.example.com/v1/things'), method, method === 'GET' ? undefined : '{}');
      return { id: r.toolId, server: r.serverName, name: r.toolName, actionClass: r.actionClass, riskStatus: r.riskStatus, kind: r.kind, attributes: { ...r.attributes, ...toResourceAttributes(emptyClassifierOutput()) } };
    };
    const egressOutcome = (method: string, freeze?: FreezeContextValue) => resolveOutcome(evaluate(withEgress, { principal, action: 'http.request', resource: egress(method), context: freeze ? { freeze } : {} }), withEgress).outcome;
    expect(egressOutcome('POST')).toBe('allowed');
    expect(egressOutcome('POST', ACTIVE)).toBe('denied');
    expect(egressOutcome('DELETE', ACTIVE)).toBe('denied');
    expect(egressOutcome('GET', ACTIVE)).toBe('allowed');
  });

  it('the documented freeze examples run through the classifier and Cedar with the context', () => {
    const frozen = exampleCall({ title: 'x', runtime: 'claude-code', family: 'shell', input: { command: 'git status' }, expect: 'denied', freeze: true });
    expect(frozen.context.freeze).toEqual(ACTIVE);
    expect((frozen.resource.attributes!.command as { criticalRiskIds: string[] }).criticalRiskIds).toEqual(['freeze']);
    expect(decide(frozen.action, frozen.resource, frozen.context).outcome).toBe('denied');
    const read = exampleCall({ title: 'x', runtime: 'claude-code', family: 'file.read', input: { file_path: '/home/dev/app/README.md' }, expect: 'allowed', freeze: true });
    expect((read.resource.attributes!.command as { riskIds: string[] }).riskIds).toEqual([]);
    expect(decide(read.action, read.resource, read.context).outcome).toBe('allowed');
    // outside a freeze the same command is allowed
    const open = exampleCall({ title: 'x', runtime: 'claude-code', family: 'shell', input: { command: 'git status' }, expect: 'allowed' });
    expect(open.context.freeze).toBeUndefined();
    expect(decide(open.action, open.resource, open.context).outcome).toBe('allowed');
  });

  it('keeps the contract: context.freeze is in the entity model, an unknown freeze field is not', () => {
    expect(validatePackAgainstContract(codingAgentPackCedar('coding-agent-critical'))).toEqual([]);
    expect(codingAgentPackCedar('coding-agent-critical')).toContain('@riskId("freeze")');
    expect(codingAgentPackCedar('coding-agent-critical')).toContain('context.freeze.active && resource.actionClass != "informational"');
    expect(validatePackAgainstContract('forbid(principal, action, resource) when { context.freeze.active && context.freeze.windowId == "x" && context.freeze.endsAt != "" };')).toEqual([]);
    expect(validatePackAgainstContract('forbid(principal, action, resource) when { context.freeze.nope };')).toEqual(['statement 0: context.freeze.nope is not a classifier contract field or an entity-model attribute']);
  });
});
