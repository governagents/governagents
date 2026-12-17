import { describe, expect, it } from 'bun:test';
import {
  STARTER_PACKS,
  compileBundle,
  diffSimulation,
  evaluate,
  parsePolicySet,
  preparsedPolicySetId,
  resolveOutcome,
  simulate,
  starterPack,
  statementEffects,
  strictestMode,
  type EvaluationRequest,
  type PolicySource,
} from '../src/index';

const agent = { id: 'agt_1', slug: 'support-bot', runtime: 'claude-code', riskTier: 'standard', budgetCents: 500 };
const tool = (name: string, actionClass: string) => ({ id: `github/${name}`, server: 'github', name, actionClass });
const src = (slug: string, cedar: string, mode: PolicySource['mode'] = 'enforce', version = 1): PolicySource => ({
  policyId: `pol_${slug}`,
  policySlug: slug,
  version,
  cedar,
  bindingId: `bind_${slug}`,
  mode,
});
const baseline = () => src('allow-all-baseline', starterPack('allow-all-baseline')!.cedar, 'observe');

describe('policy — parsing + compilation', () => {
  it('parses valid Cedar into statements and rejects invalid text with a location', () => {
    const ok = parsePolicySet('permit(principal, action, resource);\nforbid(principal, action, resource) when { context.approved == false };');
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.statements.length).toBe(2);
    const bad = parsePolicySet('permit(principal action);');
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.errors[0]!.message).toContain('unexpected token');
      expect(typeof bad.errors[0]!.start).toBe('number');
    }
  });

  it('keys statements by policy@version#n and skips (but reports) unparseable sources', () => {
    const bundle = compileBundle([src('a', 'permit(principal, action, resource);\nforbid(principal, action, resource) when { context.spendCents > 10 };', 'enforce', 3), src('broken', 'permit(', 'enforce')]);
    expect(Object.keys(bundle.policies)).toEqual(['a@v3#0', 'a@v3#1']);
    expect(bundle.rejected.map((r) => r.policySlug)).toEqual(['broken']);
    expect(bundle.index.get('a@v3#1')!.mode).toBe('enforce');
  });

  it('every starter pack parses on its own', () => {
    for (const pack of STARTER_PACKS) {
      const r = parsePolicySet(pack.cedar);
      expect({ pack: pack.slug, ok: r.ok }).toEqual({ pack: pack.slug, ok: true });
    }
  });
});

describe('policy — evaluation + outcome resolution', () => {
  it('default-deny with an empty bundle; baseline permits; determining policies map back to bindings', () => {
    const empty = compileBundle([]);
    expect(evaluate(empty, { principal: agent, action: 'tool.call', resource: tool('get_issue', 'informational') }).decision).toBe('deny');
    const bundle = compileBundle([baseline()]);
    const ev = evaluate(bundle, { principal: agent, action: 'tool.call', resource: tool('get_issue', 'informational') });
    expect(ev.decision).toBe('allow');
    expect(ev.determining[0]).toMatchObject({ policySlug: 'allow-all-baseline', bindingId: 'bind_allow-all-baseline', version: 1 });
    expect(ev.durationMs).toBeLessThan(50);
  });

  it('forbids win, and the binding mode decides the outcome: enforce → denied, approve → gated, warn/observe → allowed + wouldDeny', () => {
    const req: EvaluationRequest = { principal: agent, action: 'tool.call', resource: tool('delete_repo', 'irreversible-write'), context: { approved: false } };
    const pack = starterPack('deny-irreversible-without-approval')!.cedar;
    for (const [mode, expected] of [['enforce', 'denied'], ['approve', 'gated'], ['warn', 'allowed'], ['observe', 'allowed']] as const) {
      const bundle = compileBundle([baseline(), src('irr', pack, mode)]);
      const ev = evaluate(bundle, req);
      expect(ev.decision).toBe('deny');
      expect(ev.determining.map((d) => d.policySlug)).toEqual(['irr']);
      const out = resolveOutcome(ev, bundle);
      expect({ mode, outcome: out.outcome, wouldDeny: out.wouldDeny }).toEqual({ mode, outcome: expected, wouldDeny: true });
    }
    // an approved retry passes the same policy
    const approved = evaluate(compileBundle([baseline(), src('irr', pack, 'enforce')]), { ...req, context: { approved: true } });
    expect(approved.decision).toBe('allow');
  });

  it('one policy version bound twice (to every agent and to this one): the strictest binding owns its statements, in either order', () => {
    // policy_bindings_unique_idx allows (policy, every agent) and (policy, this agent) side by side, and both rows
    // carry the same slug and version, so their statements share keys. The documented path: bind tenant-wide in
    // observe first, then tighten one agent to enforce. The row order is the plan's, so it must not decide.
    const req: EvaluationRequest = { principal: agent, action: 'tool.call', resource: tool('send', 'customer-facing'), context: { dataClasses: ['pii'] } };
    const pii = starterPack('no-pii-egress')!.cedar;
    const binding = (bindingId: string, mode: PolicySource['mode']): PolicySource => ({ ...src('pii', pii, mode), bindingId });
    for (const [weak, strong, expected] of [['observe', 'enforce', 'denied'], ['observe', 'approve', 'gated'], ['warn', 'enforce', 'denied'], ['approve', 'enforce', 'denied']] as const) {
      for (const order of ['strong-first', 'weak-first'] as const) {
        const pair = [binding('bind_agent', strong), binding('bind_all', weak)];
        const bundle = compileBundle([baseline(), ...(order === 'strong-first' ? pair : [...pair].reverse())]);
        const ev = evaluate(bundle, req);
        expect({ weak, strong, order, determining: ev.determining.map((d) => [d.bindingId, d.mode]) }).toEqual({ weak, strong, order, determining: [['bind_agent', strong]] });
        expect({ weak, strong, order, outcome: resolveOutcome(ev, bundle).outcome }).toEqual({ weak, strong, order, outcome: expected });
        expect(bundle.index.get('pii@v1#0')).toMatchObject({ bindingId: 'bind_agent', mode: strong });
        // Both bindings still count for a default deny's attribution (the baseline is the third, in observe).
        expect([...bundle.modes].sort()).toEqual(['observe', weak, strong].sort());
      }
    }
    // Equal modes: the first source keeps the key (loadPolicySources lists the agent's own binding first).
    const tie = compileBundle([baseline(), binding('bind_agent', 'enforce'), binding('bind_all', 'enforce')]);
    expect(tie.index.get('pii@v1#0')?.bindingId).toBe('bind_agent');
    expect(Object.keys(tie.policies).filter((k) => k.startsWith('pii@'))).toEqual(['pii@v1#0']);
  });

  it('starter packs behave: read-only, no-pii, budget-cap, high-risk', () => {
    const ro = compileBundle([src('ro', starterPack('read-only-by-default')!.cedar)]);
    expect(evaluate(ro, { principal: agent, action: 'tool.call', resource: tool('get_issue', 'informational') }).decision).toBe('allow');
    expect(evaluate(ro, { principal: agent, action: 'tool.call', resource: tool('create_issue', 'reversible-write') }).decision).toBe('deny');

    const pii = compileBundle([baseline(), src('pii', starterPack('no-pii-egress')!.cedar)]);
    expect(evaluate(pii, { principal: agent, action: 'tool.call', resource: tool('send', 'customer-facing'), context: { dataClasses: ['pii'] } }).decision).toBe('deny');
    expect(evaluate(pii, { principal: agent, action: 'tool.call', resource: tool('send', 'customer-facing'), context: { dataClasses: [] } }).decision).toBe('allow');

    const budget = compileBundle([baseline(), src('budget', starterPack('budget-cap')!.cedar)]);
    expect(evaluate(budget, { principal: agent, action: 'tool.call', resource: tool('x', 'informational'), context: { spendCents: 499 } }).decision).toBe('allow');
    expect(evaluate(budget, { principal: agent, action: 'tool.call', resource: tool('x', 'informational'), context: { spendCents: 501 } }).decision).toBe('deny');
    // an agent without a budget attribute is not capped (policy guards with `has`)
    expect(evaluate(budget, { principal: { ...agent, budgetCents: null }, action: 'tool.call', resource: tool('x', 'informational'), context: { spendCents: 9_999 } }).decision).toBe('allow');

    const hr = compileBundle([baseline(), src('hr', starterPack('high-risk-agents-read-only')!.cedar)]);
    expect(evaluate(hr, { principal: { ...agent, riskTier: 'high' }, action: 'tool.call', resource: tool('create_issue', 'reversible-write') }).decision).toBe('deny');
    expect(evaluate(hr, { principal: { ...agent, riskTier: 'high' }, action: 'tool.call', resource: tool('get_issue', 'informational') }).decision).toBe('allow');
  });

  it('a policy touching a missing attribute reports an error instead of throwing, and does not match', () => {
    const bundle = compileBundle([baseline(), src('typo', 'forbid(principal, action, resource) when { context.nope == 1 };')]);
    const ev = evaluate(bundle, { principal: agent, action: 'tool.call', resource: tool('x', 'informational') });
    expect(ev.decision).toBe('allow');
    expect(ev.errors[0]!.key).toBe('typo@v1#0');
    expect(ev.errors[0]!.message).toContain('nope');
  });

  it('arguments are exposed as a record + key set; nested values and non-integers are tolerated', () => {
    const bundle = compileBundle([baseline(), src('args', 'forbid(principal, action, resource) when { context.argumentKeys.contains("force") && context.arguments.force == true };')]);
    const base = { principal: agent, action: 'tool.call', resource: tool('rm', 'irreversible-write') };
    expect(evaluate(bundle, { ...base, context: { arguments: { force: true, ratio: 0.5, nested: { a: [1, 'x'] } } } }).decision).toBe('deny');
    expect(evaluate(bundle, { ...base, context: { arguments: { force: false } } }).decision).toBe('allow');
  });

  it('Context.freeze is always present, with sentinels when no window is active', () => {
    const bundle = compileBundle([
      baseline(),
      src('freeze', 'forbid(principal, action, resource) when { context.freeze.active && context.freeze.windowId != "" && context.freeze.endsAt != "" };'),
      src('reads-sentinels', 'forbid(principal, action, resource) when { !context.freeze.active && (context.freeze.windowId != "" || context.freeze.endsAt != "") };'),
    ]);
    const base = { principal: agent, action: 'tool.call', resource: tool('create_issue', 'reversible-write') };
    // no context at all, a context without freeze, and the sentinel itself: no error, nothing denied
    for (const req of [base, { ...base, context: {} }, { ...base, context: { dataClasses: [], approved: false } }, { ...base, context: { freeze: { active: false, windowId: '', endsAt: '' } } }] as EvaluationRequest[]) {
      const ev = evaluate(bundle, req);
      expect({ decision: ev.decision, errors: ev.errors }).toEqual({ decision: 'allow', errors: [] });
    }
    const frozen = evaluate(bundle, { ...base, context: { freeze: { active: true, windowId: 'release', endsAt: '2027-01-04T00:00:00.000Z' } } });
    expect({ decision: frozen.decision, errors: frozen.errors, by: frozen.determining.map((d) => d.policySlug) }).toEqual({ decision: 'deny', errors: [], by: ['freeze'] });
  });
});

describe('policy — simulation', () => {
  it('reports how many decisions a draft would change', () => {
    const samples: EvaluationRequest[] = [
      { principal: agent, action: 'tool.call', resource: tool('get', 'informational') },
      { principal: agent, action: 'tool.call', resource: tool('create', 'reversible-write') },
      { principal: agent, action: 'tool.call', resource: tool('delete', 'irreversible-write') },
    ];
    const current = simulate(compileBundle([baseline()]), samples);
    const draft = simulate(compileBundle([baseline(), src('irr', starterPack('deny-irreversible-without-approval')!.cedar)]), samples);
    expect(current.allow).toBe(3);
    expect(draft.deny).toBe(1);
    expect(diffSimulation(current, draft)).toEqual({ changed: 1, newlyDenied: 1, newlyAllowed: 0 });
  });

  it('strictest mode ordering', () => {
    expect(strictestMode(['observe', 'warn'])).toBe('warn');
    expect(strictestMode(['approve', 'enforce', 'observe'])).toBe('enforce');
    expect(strictestMode([])).toBe('observe');
  });

  it('evaluates well inside the 2 ms budget', () => {
    const bundle = compileBundle(STARTER_PACKS.map((p) => src(p.slug, p.cedar)));
    const req: EvaluationRequest = { principal: agent, action: 'tool.call', resource: tool('get', 'informational'), context: { dataClasses: [], spendCents: 1 } };
    // Light gate (rest): warm up first. The budget is a warm server's, and on a loaded machine the first few
    // hundred calls (the preparsed set's build, JIT) put the cold p99 above 2 ms while the warm p99 stays near 1.5 ms.
    for (let i = 0; i < 200; i += 1) evaluate(bundle, req);
    const times: number[] = [];
    for (let i = 0; i < 500; i += 1) times.push(evaluate(bundle, req).durationMs);
    times.sort((a, b) => a - b);
    expect(times[Math.floor(times.length * 0.99)]!).toBeLessThan(2);
  });
});

describe('policy — preparsed policy sets', () => {
  const req = (name: string): EvaluationRequest => ({ principal: agent, action: 'tool.call', resource: tool(name, 'informational'), context: { dataClasses: [], spendCents: 0 } });
  // Each bundle permits exactly one tool name, so a bundle answered from another bundle's parsed set would be visible.
  const only = (n: number) => compileBundle([src(`only-${n}`, `permit(principal, action, resource) when { resource.name == "tool-${n}" };`)]);

  it('keeps one cache id per bundle and answers as the full parse does, with the same determining policy', () => {
    const bundle = only(1);
    const id = preparsedPolicySetId(bundle);
    expect(id).toMatch(/^swy-bundle-\d+$/);
    expect(preparsedPolicySetId(bundle)).toBe(id);
    const allowed = evaluate(bundle, req('tool-1'));
    expect(allowed).toMatchObject({ decision: 'allow', errors: [] });
    expect(allowed.determining.map((d) => d.key)).toEqual(['only-1@v1#0']);
    expect(evaluate(bundle, req('tool-2')).decision).toBe('deny');
  });

  it('never answers from another bundle when the slots wrap around (more live bundles than slots)', () => {
    const bundles = Array.from({ length: 600 }, (_, n) => only(n));
    // First pass fills every slot and wraps more than twice; the second pass re-reads bundles whose slot was taken.
    for (const pass of [0, 1]) {
      for (const [n, b] of bundles.entries()) {
        expect({ pass, n, own: evaluate(b, req(`tool-${n}`)).decision }).toEqual({ pass, n, own: 'allow' });
        expect({ pass, n, other: evaluate(b, req(`tool-${(n + 1) % 600}`)).decision }).toEqual({ pass, n, other: 'deny' });
      }
    }
  });

  it('freezes a compiled bundle, so a cached parse can never go stale', () => {
    const bundle = only(7);
    expect(Object.isFrozen(bundle.policies)).toBe(true);
    expect(() => {
      (bundle.policies as Record<string, string>)['extra'] = 'permit(principal, action, resource);';
    }).toThrow();
    expect(evaluate(bundle, req('tool-8')).decision).toBe('deny');
  });

  it('preparses every starter pack (their worked examples run through evaluate in starter-packs.test.ts)', () => {
    for (const pack of STARTER_PACKS) {
      const bundle = compileBundle([src(pack.slug, pack.cedar)]);
      expect(preparsedPolicySetId(bundle)).not.toBeNull();
    }
  });
});

describe('policy — statementEffects', () => {
  it('classifies statements ignoring comments and annotations', () => {
    expect(statementEffects('// note\n@id("x")\nforbid(principal, action, resource);\npermit(principal, action, resource) when { true };')).toEqual(['forbid', 'permit']);
    expect(statementEffects('permit(')).toEqual([]);
  });
});
