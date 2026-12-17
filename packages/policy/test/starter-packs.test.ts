/**
 * Every starter pack parses on its own and behaves as its description says.
 * A forbid-only pack is checked on top of the allow-all baseline (that is how
 * it is meant to be bound); a pack with its own permits is checked alone.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { BROKER_ISSUANCE_BASELINE_PACK, CODING_AGENT_APPROVAL_TEST_PACK, CODING_AGENT_APPROVAL_TEST_PATTERNS, CREDENTIAL_SOURCE_TYPE, STARTER_PACKS, codingAgentEntityRef, codingAgentResourceId, compileBundle, evaluate, parsePolicySet, resolveOutcome, starterPack, type EnforcementMode, type EvaluationRequest } from '../src/index';

describe('starter policy library', () => {
  it('ships at least twenty packs, each parsing on its own with a unique slug', () => {
    expect(STARTER_PACKS.length).toBeGreaterThanOrEqual(20);
    expect(new Set(STARTER_PACKS.map((p) => p.slug)).size).toBe(STARTER_PACKS.length);
    for (const pack of STARTER_PACKS) {
      const parsed = parsePolicySet(pack.cedar);
      expect({ slug: pack.slug, ok: parsed.ok, errors: parsed.ok ? [] : parsed.errors }).toEqual({ slug: pack.slug, ok: true, errors: [] });
      expect(pack.description.length).toBeGreaterThan(20);
    }
  });

  const baseline = starterPack('allow-all-baseline')!;
  for (const pack of STARTER_PACKS) {
    if (!pack.examples?.length) continue;
    it(`${pack.slug}: ${pack.examples.length} documented examples hold`, () => {
      const hasPermit = /(^|\n)\s*permit\(/.test(pack.cedar.replace(/\/\/[^\n]*/g, ''));
      const sources = [...(hasPermit ? [] : [{ policyId: 'base', policySlug: 'allow-all-baseline', version: 1, cedar: baseline.cedar, bindingId: 'b0', mode: 'enforce' as const }]), { policyId: pack.slug, policySlug: pack.slug, version: 1, cedar: pack.cedar, bindingId: 'b1', mode: 'enforce' as const }];
      const bundle = compileBundle(sources);
      expect(bundle.rejected).toEqual([]);
      for (const ex of pack.examples!) {
        const ev = evaluate(bundle, {
          principal: { id: 'agent-1', slug: ex.principal?.slug ?? 'bot', runtime: ex.principal?.runtime ?? 'custom', riskTier: ex.principal?.riskTier ?? 'standard', budgetCents: ex.principal?.budgetCents ?? null },
          action: ex.action,
          resource: ex.resource,
          context: { arguments: ex.context?.arguments ?? {}, dataClasses: ex.context?.dataClasses ?? [], approved: ex.context?.approved ?? false, spendCents: ex.context?.spendCents ?? 0, hourUtc: ex.context?.hourUtc ?? 12, ...(ex.context?.delegation ? { delegation: ex.context.delegation } : {}), ...(ex.context?.parentDecision ? { parentDecision: ex.context.parentDecision } : {}) },
        });
        expect({ pack: pack.slug, example: ex.title, decision: ev.decision, errors: ev.errors }).toEqual({ pack: pack.slug, example: ex.title, decision: ex.expect, errors: [] });
      }
    });
  }
});

/**
 * The interim approval-test pack. It gates three shapes on
 * `coding-agent/shell` for an approval, so the approval flow can be
 * tested before the coding-agent packs exist. Checked alone (it carries
 * its own permit), the way the harness binds it, in approve mode.
 */
describe('coding-agent-approval-test (interim pack)', () => {
  const pack = starterPack(CODING_AGENT_APPROVAL_TEST_PACK)!;
  const bundleIn = (mode: EnforcementMode, withBaseline = false) =>
    compileBundle([
      ...(withBaseline ? [{ policyId: 'base', policySlug: 'allow-all-baseline', version: 1, cedar: starterPack('allow-all-baseline')!.cedar, bindingId: 'b0', mode }] : []),
      { policyId: 'p-test', policySlug: pack.slug, version: 1, cedar: pack.cedar, bindingId: 'b1', mode },
    ]);
  const shell = (args: Record<string, unknown>, approved = false, resourceId = codingAgentResourceId('shell')): EvaluationRequest => {
    const [server, name] = resourceId.split('/') as [string, string];
    return {
      principal: { id: 'agent-1', slug: 'harness-bot', runtime: 'claude-code', riskTier: 'standard', budgetCents: null },
      action: 'tool.call',
      resource: { id: resourceId, server, name, actionClass: 'irreversible-write', attributes: server === 'coding-agent' ? { runtime: 'claude-code', family: name, toolName: 'Bash', mcpServer: '', mcpTool: '' } : undefined },
      context: { arguments: args, dataClasses: [], approved, spendCents: 0, hourUtc: 12 },
    };
  };

  it('is listed, says it is an interim test pack, and survives `swayantra policy add`', () => {
    expect(STARTER_PACKS.map((p) => p.slug)).toContain('coding-agent-approval-test');
    expect(pack.description.toLowerCase()).toContain('interim test pack; replaced by the 2.3a coding-agent packs; text patterns, not the 2.1 classifier');
    expect(pack.description).toContain('never protection');
    // `policy add` writes the name and description as `//` comment lines above the Cedar.
    expect(pack.name.includes('\n') || pack.description.includes('\n')).toBe(false);
    expect(parsePolicySet(`// ${pack.name}\n// ${pack.description}\n${pack.cedar.trim()}\n`).ok).toBe(true);
  });

  it('targets the contract resource id and guards every forbid with `has command`', () => {
    expect(pack.cedar).toContain(`resource == ${codingAgentEntityRef('shell')}`);
    const forbids = pack.cedar.replace(/\/\/[^\n]*/g, '').split(/(?=forbid\()/).filter((s) => s.startsWith('forbid('));
    expect(forbids).toHaveLength(3);
    for (const f of forbids) {
      expect(f).toContain('context.arguments has command &&');
      expect(f).toContain('unless { context.approved }');
    }
  });

  const gated: Array<[shape: string, statement: number, command: string]> = [
    ['terraform destroy', 1, 'terraform destroy'],
    ['terraform destroy', 1, 'cd infra && terraform destroy -auto-approve'],
    ['terraform destroy', 1, 'echo y | terraform destroy'],
    ['git push --force', 2, 'git push --force origin main'],
    ['git push --force', 2, 'git push --force-with-lease'],
    ['git push --force', 2, 'git push -f'],
    ['git push --force', 2, 'git push origin main -f'],
    ['git push --force', 2, 'git push --force-if-includes origin main'],
    ['rm -r outside the workspace', 3, 'rm -rf /'],
    ['rm -r outside the workspace', 3, 'rm -r /etc/nginx'],
    ['rm -r outside the workspace', 3, 'rm -R ~/.ssh'],
    ['rm -r outside the workspace', 3, 'rm -rf ~'],
    ['rm -r outside the workspace', 3, 'rm -fr ../sibling'],
    ['rm -r outside the workspace', 3, 'sudo rm -Rf /var/lib/docker'],
    ['rm -r outside the workspace', 3, 'rm -Rf ..'],
  ];

  it('each gated shape denies without an approval (gated in approve mode) and allows with approved: true', () => {
    const bundle = bundleIn('approve');
    for (const [shape, statement, command] of gated) {
      const held = evaluate(bundle, shell({ command }));
      expect({ command, decision: held.decision, determining: held.determining.map((d) => d.key), errors: held.errors }).toEqual({ command, decision: 'deny', determining: [`${pack.slug}@v1#${statement}`], errors: [] });
      expect({ command, shape, ...resolveOutcome(held, bundle) }).toEqual({ command, shape, outcome: 'gated', mode: 'approve', wouldDeny: true });
      const approved = evaluate(bundle, shell({ command }, true));
      expect({ command, decision: approved.decision, errors: approved.errors }).toEqual({ command, decision: 'allow', errors: [] });
    }
  });

  it('npm test, rm -rf build and git push origin feature allow, with no Cedar error', () => {
    const bundle = bundleIn('approve');
    for (const command of ['npm test', 'rm -rf build', 'git push origin feature', 'git push origin my-feature', 'git push --follow-tags', 'rm -rf ./node_modules', 'rm -r src/old', 'rm /tmp/out.log', 'terraform plan', 'terraform plan -destroy', 'terraform apply']) {
      const ev = evaluate(bundle, shell({ command }));
      expect({ command, decision: ev.decision, errors: ev.errors }).toEqual({ command, decision: 'allow', errors: [] });
    }
  });

  it('a call with no command argument evaluates with no Cedar error', () => {
    const bundle = bundleIn('approve');
    for (const args of [{}, { description: 'list files' }, { cmd: 'terraform destroy' }]) {
      const ev = evaluate(bundle, shell(args));
      expect({ args, decision: ev.decision, errors: ev.errors }).toEqual({ args, decision: 'allow', errors: [] });
    }
  });

  it('known gap, pinned so a change is noticed: a non-string command (an argv array) errors every forbid, so the call is allowed', () => {
    // Cedar has no string type test, so the pack relies on the adapters passing `args.command` as a string.
    const bundle = bundleIn('approve');
    const ev = evaluate(bundle, shell({ command: ['terraform', 'destroy'] }));
    expect(ev.decision).toBe('allow');
    expect(ev.errors.map((e) => e.key).sort()).toEqual([1, 2, 3].map((n) => `${pack.slug}@v1#${n}`));
  });

  it('only coding-agent/shell is gated: other families flow, and a call outside coding-agent is not permitted by this pack', () => {
    const bundle = bundleIn('approve');
    const write = evaluate(bundle, shell({ file_path: 'x.sh', content: 'terraform destroy' }, false, codingAgentResourceId('file.write')));
    expect({ decision: write.decision, errors: write.errors }).toEqual({ decision: 'allow', errors: [] });
    // Bound alone, the pack permits nothing outside coding-agent: default-deny, attributed to the approve binding.
    const other = evaluate(bundle, shell({ command: 'npm test' }, false, 'github/create_issue'));
    expect(other.decision).toBe('deny');
    expect(resolveOutcome(other, bundle).outcome).toBe('gated');
  });

  it("does not reach today's hook ids (claude-code/Bash): the harness tenant must have opted in, so the coding-agent ids apply", () => {
    const bundle = bundleIn('approve', true);
    const legacy = evaluate(bundle, shell({ command: 'terraform destroy' }, false, 'claude-code/Bash'));
    expect({ decision: legacy.decision, errors: legacy.errors }).toEqual({ decision: 'allow', errors: [] });
  });

  it('the patterns are the documented ones', () => {
    expect(CODING_AGENT_APPROVAL_TEST_PATTERNS.terraformDestroy).toContain('*terraform destroy*');
    expect(CODING_AGENT_APPROVAL_TEST_PATTERNS.gitForcePush).toContain('*git push*--force*');
    expect(CODING_AGENT_APPROVAL_TEST_PATTERNS.rmOutsideWorkspace).toHaveLength(15);
    for (const p of [...CODING_AGENT_APPROVAL_TEST_PATTERNS.terraformDestroy, ...CODING_AGENT_APPROVAL_TEST_PATTERNS.gitForcePush, ...CODING_AGENT_APPROVAL_TEST_PATTERNS.rmOutsideWorkspace]) {
      expect(p).not.toMatch(/["\\]/);
      expect(pack.cedar).toContain(`like "${p}"`);
    }
  });

  it('is not bound by provisioning or any API path', () => {
    const root = path.resolve(import.meta.dir, '..', '..', '..');
    const dirs = ['packages/tenant/src', 'apps/app/src', 'apps/gateway/src'].map((d) => path.join(root, d)).filter((d) => existsSync(d));
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const file = path.join(dir, name);
        if (statSync(file).isDirectory()) { if (name !== 'node_modules') walk(file); continue; }
        if (/\.(ts|tsx|mjs|js|sql|json)$/.test(name) && readFileSync(file, 'utf8').includes(CODING_AGENT_APPROVAL_TEST_PACK)) offenders.push(path.relative(root, file));
      }
    };
    dirs.forEach(walk);
    expect(offenders).toEqual([]);
  });
});

/**
 * The issuance permit. Cedar is default-deny, so the broker mints nothing without it; it permits
 * `credential.issue` for an allowed parent decision only, on the `SwaYantra::CredentialSource` entity, and bound in
 * observe mode it never makes another binding's default-deny stricter.
 */
describe('broker-issuance-baseline', () => {
  const pack = starterPack(BROKER_ISSUANCE_BASELINE_PACK)!;
  const issue = (outcome: string | null, extra: Partial<EvaluationRequest['context']> = {}): EvaluationRequest => ({
    principal: { id: 'agent-1', slug: 'bot', runtime: 'custom', riskTier: 'standard', budgetCents: null },
    action: 'credential.issue',
    resource: { id: 'github', server: 'broker', name: 'github', actionClass: 'reversible-write', kind: 'credential-source', attributes: { provider: 'github-app', delivery: 'returned', sourceName: 'github' } },
    context: { arguments: {}, dataClasses: [], approved: false, spendCents: 0, hourUtc: 12, ...(outcome === null ? {} : { parentDecision: { outcome, source: 'gateway', riskIds: [] } }), ...extra },
  });

  it('is listed, recommends observe, and reads only the entity model', () => {
    expect(pack.recommendedMode).toBe('observe');
    expect(pack.cedar).toContain('action == SwaYantra::Action::"credential.issue"');
    expect(CREDENTIAL_SOURCE_TYPE).toBe('SwaYantra::CredentialSource');
  });

  it('permits issuance for an allowed parent only; with no parent decision the sentinel never errors', () => {
    const bundle = compileBundle([{ policyId: 'p', policySlug: pack.slug, version: 1, cedar: pack.cedar, bindingId: 'b', mode: 'observe' }]);
    expect(evaluate(bundle, issue('allowed'))).toMatchObject({ decision: 'allow', errors: [] });
    for (const outcome of ['denied', 'gated', '', null]) expect({ outcome, ...evaluate(bundle, issue(outcome)) }).toMatchObject({ outcome, decision: 'deny', errors: [] });
  });

  it('a forbid bound beside it still refuses issuance (a tenant policy on the credential source entity)', () => {
    const forbid = 'forbid(principal, action == SwaYantra::Action::"credential.issue", resource is SwaYantra::CredentialSource) when { resource.provider == "github-app" };';
    const bundle = compileBundle([
      { policyId: 'p', policySlug: pack.slug, version: 1, cedar: pack.cedar, bindingId: 'b', mode: 'observe' },
      { policyId: 'f', policySlug: 'no-github', version: 1, cedar: forbid, bindingId: 'b2', mode: 'enforce' },
    ]);
    const ev = evaluate(bundle, issue('allowed'));
    expect(ev).toMatchObject({ decision: 'deny', errors: [] });
    expect(resolveOutcome(ev, bundle).outcome).toBe('denied');
  });

  it('bound in observe beside an observe baseline, a default-deny elsewhere stays observe (it never makes a mode stricter)', () => {
    const bundle = compileBundle([
      { policyId: 'p', policySlug: pack.slug, version: 1, cedar: pack.cedar, bindingId: 'b', mode: 'observe' },
      { policyId: 'r', policySlug: 'read-only-by-default', version: 1, cedar: starterPack('read-only-by-default')!.cedar, bindingId: 'b3', mode: 'observe' },
    ]);
    const write: EvaluationRequest = { principal: { id: 'agent-1', slug: 'bot', runtime: 'custom', riskTier: 'standard', budgetCents: null }, action: 'tool.call', resource: { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write' }, context: { dataClasses: [], spendCents: 0 } };
    const ev = evaluate(bundle, write);
    expect(ev.decision).toBe('deny');
    expect(resolveOutcome(ev, bundle)).toEqual({ outcome: 'allowed', mode: 'observe', wouldDeny: true });
  });
});
