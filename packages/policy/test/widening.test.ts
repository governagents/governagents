/** Does a rule change widen access? Each kind of widening is found, and a change that only narrows is never flagged. */
import { describe, expect, it } from 'bun:test';
import { ENFORCEMENT_MODES, MODE_RANK, STARTER_PACKS, WIDENING_KINDS, parsePolicySet, starterPack, wideningOf, type EnforcementMode, type PolicySource, type WideningKind } from '../src';

let n = 0;
const src = (slug: string, cedar: string, mode: EnforcementMode = 'enforce'): PolicySource => ({ policyId: slug, policySlug: slug, version: ++n, cedar, bindingId: slug, mode });
const ALLOW = 'permit(principal, action, resource);';
const base = src('base', ALLOW, 'observe');
const pack = (slug: string) => starterPack(slug)!.cedar;
const web = (hosts: string[], extra = '') => `permit(principal, action == SwaYantra::Action::"http.request", resource) when { ${JSON.stringify(hosts)}.contains(resource.host)${extra} };`;
const tools = (names: string[]) => `permit(principal, action == SwaYantra::Action::"tool.call", resource) when { ${JSON.stringify(names)}.contains(resource.name) };`;

const WIDENING: ReadonlyArray<{ title: string; kind: WideningKind; subject: string; before: PolicySource[]; after: PolicySource[]; to?: 'gated' | 'allowed' }> = [
  { title: 'a new website', kind: 'website', subject: 'b.example', before: [src('w', web(['a.example']))], after: [src('w', web(['a.example', 'b.example']))] },
  { title: 'a new website that gets keys', kind: 'website-with-keys', subject: 'api.keyed.example', before: [src('w', web(['a.example']))], after: [src('w', web(['a.example', 'api.keyed.example']))] },
  { title: 'websites by pattern', kind: 'website', subject: '*.b.example', before: [src('w', web(['a.example']))], after: [src('w', web(['a.example'])), src('p', 'permit(principal, action, resource) when { resource has host && resource.host like "*.b.example" };')] },
  { title: 'a newly allowed tool', kind: 'tool', subject: 'delete_repo', before: [src('t', tools(['list']))], after: [src('t', tools(['list', 'delete_repo']))] },
  { title: 'a tool named in the scope', kind: 'tool', subject: 'github/push', before: [src('t', tools(['list']))], after: [src('t', `${tools(['list'])}\npermit(principal, action, resource == SwaYantra::Tool::"github/push");`)] },
  { title: 'a new kind of agent allowed', kind: 'agent-kind', subject: 'cursor', before: [src('a', 'permit(principal, action, resource) when { principal.runtime == "claude-code" };')], after: [src('a', 'permit(principal, action, resource) when { principal.runtime == "claude-code" || principal.runtime == "cursor" };')] },
  { title: 'an agent let out of a ban', kind: 'agent-kind', subject: 'codex', before: [base, src('a', 'forbid(principal, action, resource) when { ["codex", "cursor"].contains(principal.runtime) };')], after: [base, src('a', 'forbid(principal, action, resource) when { ["cursor"].contains(principal.runtime) };')] },
  { title: 'ask changed to allow: the rule stops asking', kind: 'asks-less', subject: 'system.kernel-change', before: [base, src('k', pack('kernel-changes-need-approval'), 'approve')], after: [base, src('k', pack('kernel-changes-need-approval'), 'observe')] },
  { title: 'ask changed to allow: the statement is removed', kind: 'asks-less', subject: 'iac.destroy', before: [base, src('n', pack('coding-agent-needs-approval'), 'approve')], after: [base, src('n', pack('coding-agent-needs-approval').replace(/@riskId\("iac\.destroy"\)[\s\S]*?;\n/, ''), 'approve')] },
  { title: 'block changed to ask', kind: 'blocks-less', subject: 'secret', to: 'gated', before: [base, src('s', pack('no-secrets-in-arguments'))], after: [base, src('s', pack('no-secrets-in-arguments'), 'approve')] },
  { title: 'an approval now lifts a block', kind: 'blocks-less', subject: 'phi', to: 'gated', before: [base, src('s', 'forbid(principal, action, resource) when { context.dataClasses.contains("phi") };')], after: [base, src('s', 'forbid(principal, action, resource) when { context.dataClasses.contains("phi") } unless { context.approved };')] },
  { title: 'a binding removed', kind: 'blocks-less', subject: 'secret', before: [base, src('s', pack('no-secrets-in-arguments'))], after: [base] },
  { title: 'a condition dropped from a permit', kind: 'website', subject: 'a.example', before: [src('w', web(['a.example'], ' && resource.method == "GET"'))], after: [src('w', web(['a.example']))] },
  { title: 'a condition added to a ban', kind: 'website', subject: 'a.example', before: [base, src('w', 'forbid(principal, action, resource) when { resource has host && resource.host == "a.example" };')], after: [base, src('w', 'forbid(principal, action, resource) when { resource has host && resource.host == "a.example" && resource.method != "GET" };')] },
  { title: 'a higher budget', kind: 'blocks-less', subject: '', before: [base, src('b', 'forbid(principal, action, resource) when { context.spendCents > 100 };')], after: [base, src('b', 'forbid(principal, action, resource) when { context.spendCents > 500 };')] },
  { title: 'an AI model allowed', kind: 'tool', subject: 'big-model', before: [src('m', 'permit(principal, action == SwaYantra::Action::"model.invoke", resource) when { resource.model == "small-model" };')], after: [src('m', 'permit(principal, action == SwaYantra::Action::"model.invoke", resource) when { ["small-model", "big-model"].contains(resource.model) };')] },
];

describe('changes that widen access', () => {
  for (const c of WIDENING) it(c.title, () => {
    const r = wideningOf(c.before, c.after, { keyedHosts: ['*.keyed.example'] });
    expect(r.widens).toBe(true);
    expect(r.findings.map((f) => ({ kind: f.kind, subject: f.subject }))).toContainEqual({ kind: c.kind, subject: c.subject });
    if (c.to) expect([...new Set(r.findings.map((f) => f.to))]).toEqual([c.to]);
    for (const f of r.findings) expect(f.text).toMatch(/^[A-Z].*: (was blocked, now runs( once a person says yes)?|waited for a person, now runs without asking)\.$/);
    // The same change the other way round only narrows.
    expect(wideningOf(c.after, c.before, { keyedHosts: ['*.keyed.example'] })).toEqual({ widens: false, findings: [], total: 0, unread: 0 });
  });
  it('covers every kind', () => {
    expect([...new Set(WIDENING.map((c) => c.kind))].sort()).toEqual([...WIDENING_KINDS].sort());
  });
});

describe('changes that only narrow, or change nothing, are never flagged', () => {
  const none = (before: PolicySource[], after: PolicySource[]) => expect(wideningOf(before, after)).toMatchObject({ widens: false, findings: [], total: 0 });
  it('the same rules, in another order, with other comments and spaces', () => {
    none([base, src('w', web(['a.example']))], [src('w', `// a note\n${web(['a.example']).replace(/ /g, '  ')}`), base]);
  });
  it('the same meaning in other words', () => {
    none([src('w', web(['a.example', 'b.example']))], [src('w', 'permit(principal, action == SwaYantra::Action::"http.request", resource) when { resource.host == "b.example" || resource.host == "a.example" };')]);
  });
  it('a website, a tool or a kind of agent taken away', () => {
    none([src('w', web(['a.example', 'b.example']))], [src('w', web(['b.example']))]);
    none([src('t', tools(['a', 'b']))], [src('t', tools(['a']))]);
  });
  it('a stricter copy of a permit: more conditions, a smaller hour window, a lower budget', () => {
    none([src('w', web(['a.example']))], [src('w', web(['a.example'], ' && principal.riskTier != "high" && context.hourUtc >= 8'))]);
    none([base, src('b', 'forbid(principal, action, resource) when { context.hourUtc < 6 };')], [base, src('b', 'forbid(principal, action, resource) when { context.hourUtc < 9 };')]);
    none([base, src('b', 'forbid(principal, action, resource) when { context.spendCents > 500 };')], [base, src('b', 'forbid(principal, action, resource) when { context.spendCents > 100 };')]);
  });
  it('a new permit that an enforced ban still stops', () => {
    const ban = src('ban', 'forbid(principal, action, resource) when { resource has host && resource.host == "b.example" };');
    none([src('w', web(['a.example'])), ban], [src('w', web(['a.example', 'b.example'])), ban]);
  });
  it('a change to rules that only watch', () => {
    none([base, src('s', pack('no-secrets-in-arguments'), 'observe')], [base]);
    none([base, src('s', pack('no-secrets-in-arguments'), 'warn')], [base, src('s', pack('no-secrets-in-arguments'), 'observe')]);
  });
  describe('adding or raising any starter pack beside the baseline', () => {
    for (const p of STARTER_PACKS) it(p.slug, () => {
      for (const mode of ENFORCEMENT_MODES) none([base], [base, src(p.slug, p.cedar, mode)]);
      ENFORCEMENT_MODES.slice(1).forEach((higher, i) => none([base, src(p.slug, p.cedar, ENFORCEMENT_MODES[i])], [base, src(p.slug, p.cedar, higher)]));
    });
  });
});

describe('a rule in a weaker mode over "blocked unless permitted"', () => {
  it('is found: a ban that only watches answers for the call, so what no rule permitted now runs', () => {
    const list = src('w', web(['a.example']));
    const watch = src('s', 'forbid(principal, action, resource) when { resource has host && resource.host == "b.example" };', 'observe');
    expect(wideningOf([list], [list, watch])).toMatchObject({ widens: true, findings: [{ kind: 'website', subject: 'b.example', from: 'denied', to: 'allowed' }] });
  });
});

describe('what it cannot check', () => {
  it('reads every statement of every starter pack, and finds what removing its ban or adding its permit opens', () => {
    const nothing = src('d', 'forbid(principal, action, resource) when { false };');
    for (const p of STARTER_PACKS) {
      const parsed = parsePolicySet(p.cedar);
      for (const st of parsed.ok ? parsed.statements : []) {
        const r = /^\s*forbid\b/m.test(st) ? wideningOf([base, src('x', st)], [base]) : wideningOf([nothing], [nothing, src('x', st)]);
        expect({ pack: p.slug, st, unread: r.unread, widens: r.widens }).toEqual({ pack: p.slug, st, unread: 0, widens: true });
      }
    }
  });
  it('counts a condition it cannot turn into a request, and a text that does not parse, instead of throwing', () => {
    const odd = 'permit(principal, action, resource) when { resource.name == resource.server && false };';
    expect(wideningOf([src('o', ALLOW.replace('permit', 'forbid'))], [src('o', ALLOW.replace('permit', 'forbid')), src('q', odd)])).toMatchObject({ widens: false, unread: 1 });
    expect(wideningOf([base], [base, src('bad', 'permit(')])).toMatchObject({ widens: false, unread: 1 });
  });
  it('an agent whose kind is known is never told about another kind', () => {
    const before = [src('a', 'permit(principal, action, resource) when { principal.runtime == "claude-code" };')];
    const after = [src('a', 'permit(principal, action, resource) when { ["claude-code", "cursor"].contains(principal.runtime) };')];
    expect(wideningOf(before, after, { principal: { slug: 'me', runtime: 'claude-code', riskTier: 'standard' } }).widens).toBe(false);
    expect(wideningOf(before, after, { principal: { slug: 'me', runtime: 'cursor', riskTier: 'standard' } }).widens).toBe(true);
  });
});
