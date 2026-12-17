import { describe, expect, it } from 'bun:test';
import { ACTIONS, compileBundle, evaluate, starterPack } from '../src/index';

describe('delegation in the Cedar context', () => {
  const principal = { id: 'b', slug: 'worker', runtime: 'custom', riskTier: 'standard' };
  const resource = (actionClass: string) => ({ id: 'github/x', server: 'github', name: 'x', actionClass });
  const bundle = compileBundle([
    { policyId: 'p0', policySlug: 'base', version: 1, cedar: starterPack('allow-all-baseline')!.cedar, bindingId: 'b0', mode: 'enforce' },
    { policyId: 'p1', policySlug: 'ro', version: 1, cedar: starterPack('delegated-agents-read-only')!.cedar, bindingId: 'b1', mode: 'enforce' },
    { policyId: 'p2', policySlug: 'depth', version: 1, cedar: starterPack('delegation-depth-limit')!.cedar, bindingId: 'b2', mode: 'enforce' },
  ]);
  it('context.delegation is always present, defaults to depth 0, and the packs act on it', () => {
    expect(bundle.rejected).toEqual([]);
    expect(evaluate(bundle, { principal, action: ACTIONS.toolCall, resource: resource('irreversible-write') }).decision).toBe('allow');
    const delegated = { depth: 1, root: 'planner', chain: ['planner', 'worker'] };
    expect(evaluate(bundle, { principal, action: ACTIONS.toolCall, resource: resource('informational'), context: { delegation: delegated } }).decision).toBe('allow');
    const write = evaluate(bundle, { principal, action: ACTIONS.toolCall, resource: resource('reversible-write'), context: { delegation: delegated } });
    expect(write.decision).toBe('deny');
    expect(write.determining.map((d) => d.policySlug)).toEqual(['ro']);
    expect(evaluate(bundle, { principal, action: ACTIONS.toolCall, resource: resource('reversible-write'), context: { delegation: delegated, approved: true } }).decision).toBe('allow');
    const deep = evaluate(bundle, { principal, action: ACTIONS.toolCall, resource: resource('informational'), context: { delegation: { depth: 3, root: 'planner', chain: ['planner', 'a', 'b', 'worker'] } } });
    expect(deep.decision).toBe('deny');
    expect(deep.determining.map((d) => d.policySlug)).toEqual(['depth']);
    expect(evaluate(bundle, { principal, action: ACTIONS.samplingCreate, resource: { id: 'mcp/sampling', server: 'mcp', name: 'sampling/createMessage', actionClass: 'informational' } }).decision).toBe('allow');
  });
});
