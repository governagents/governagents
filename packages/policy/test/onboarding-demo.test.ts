/**
 * The guided first approval's demo policy (`./src/onboarding-demo.ts`).
 *
 *   - it keeps the contract (`validatePackAgainstContract`): it reads `resource.op` and the call's own
 *     arguments only, and it is not a floor pack, so no floor rule applies to it;
 *   - with the five coding-agent packs at their provisioning modes and the demo bound in approve mode, the exact
 *     marker command on a shell call is gated, on Claude Code and on Cursor; an approval for it lets it through;
 *   - nothing else is gated by it: another echo, the marker with more after it, the marker as a file write, a
 *     call with no command argument, and the marker under `tool.check` (a dry run);
 *   - the floor still denies `rm -rf ~` with the demo bound, and the demo permits nothing on its own (a bundle of
 *     the demo alone still default-denies an unrelated call);
 *   - slugs: one per user, at most 63 characters, recognised by `isGuidedApprovalSlug`.
 */
import { describe, expect, it } from 'bun:test';
import {
  CODING_AGENT_PACK_MODES,
  CODING_AGENT_PACKS,
  compileBundle,
  evaluate,
  exampleCall,
  GUIDED_APPROVAL_CEDAR,
  GUIDED_APPROVAL_MARKER,
  GUIDED_APPROVAL_SLUG_PREFIX,
  guidedApprovalSlug,
  isFloorPackSlug,
  isGuidedApprovalSlug,
  isGuidedApprovalText,
  parsePolicySet,
  resolveOutcome,
  statementEffects,
  validateFloorPack,
  validatePackAgainstContract,
  type CodingAgentPackSlug,
  type CompiledBundle,
  type EvaluationRequest,
} from '../src/index';

const principal = (runtime: string) => ({ id: 'agent-1', slug: 'dev', runtime, riskTier: 'standard' });

function packsWithDemo(): CompiledBundle {
  return compileBundle([
    ...CODING_AGENT_PACKS.map((p, i) => ({ policyId: `p-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: CODING_AGENT_PACK_MODES[p.slug as CodingAgentPackSlug] })),
    { policyId: 'p-demo', policySlug: guidedApprovalSlug('00000000-0000-4000-8000-000000000001'), version: 1, cedar: GUIDED_APPROVAL_CEDAR, bindingId: 'b-demo', mode: 'approve' as const },
  ]);
}

function shellCall(command: string, opts: { runtime?: 'claude-code' | 'cursor'; approved?: boolean; action?: string } = {}): EvaluationRequest {
  const runtime = opts.runtime ?? 'claude-code';
  const call = exampleCall({ title: 'x', runtime, family: 'shell', input: { command }, expect: 'allowed', approved: opts.approved === true });
  return { principal: principal(runtime), action: opts.action ?? call.action, resource: call.resource, context: { ...call.context, dataClasses: [], spendCents: 0, hourUtc: 12 } };
}

describe('the guided first approval demo policy (5.8)', () => {
  it('keeps the contract, parses as one forbid, and is not a floor pack', () => {
    expect(validatePackAgainstContract(GUIDED_APPROVAL_CEDAR)).toEqual([]);
    expect(validateFloorPack(GUIDED_APPROVAL_CEDAR)).not.toEqual([]); // it reads context.approved, which only an approve-tier rule may
    const parsed = parsePolicySet(GUIDED_APPROVAL_CEDAR);
    expect(parsed.ok).toBe(true);
    expect(statementEffects(GUIDED_APPROVAL_CEDAR)).toEqual(['forbid']);
    expect(GUIDED_APPROVAL_CEDAR).toContain(JSON.stringify(GUIDED_APPROVAL_MARKER));
    expect(isGuidedApprovalText(`\n${GUIDED_APPROVAL_CEDAR.replace(/\n/g, '\r\n  ')}\n`)).toBe(true);
    expect(isGuidedApprovalText(GUIDED_APPROVAL_CEDAR.replace(GUIDED_APPROVAL_MARKER, 'echo other'))).toBe(false);
  });

  it('gates the exact marker on a shell call (Claude Code and Cursor), and an approval for it lets it through', () => {
    const bundle = packsWithDemo();
    for (const runtime of ['claude-code', 'cursor'] as const) {
      const gated = evaluate(bundle, shellCall(GUIDED_APPROVAL_MARKER, { runtime }));
      expect({ runtime, outcome: resolveOutcome(gated, bundle), errors: gated.errors }).toEqual({ runtime, outcome: { outcome: 'gated', mode: 'approve', wouldDeny: true }, errors: [] });
      expect(gated.determining.map((d) => d.policySlug)).toEqual([guidedApprovalSlug('00000000-0000-4000-8000-000000000001')]);
      const approved = evaluate(bundle, shellCall(GUIDED_APPROVAL_MARKER, { runtime, approved: true }));
      expect({ runtime, outcome: resolveOutcome(approved, bundle).outcome, errors: approved.errors }).toEqual({ runtime, outcome: 'allowed', errors: [] });
    }
  });

  it('gates nothing else: another echo, a longer command, a file write of the marker, no command argument, a dry run', () => {
    const bundle = packsWithDemo();
    for (const command of ['echo hi', `${GUIDED_APPROVAL_MARKER} && ls`, `${GUIDED_APPROVAL_MARKER}x`, `ECHO ${GUIDED_APPROVAL_MARKER.slice(5)}`]) {
      const ev = evaluate(bundle, shellCall(command));
      expect({ command, outcome: resolveOutcome(ev, bundle).outcome, errors: ev.errors }).toEqual({ command, outcome: 'allowed', errors: [] });
    }
    const write = exampleCall({ title: 'x', runtime: 'claude-code', family: 'file.write', input: { file_path: '/home/dev/app/notes.txt', content: GUIDED_APPROVAL_MARKER, command: GUIDED_APPROVAL_MARKER }, expect: 'allowed' });
    const w = evaluate(bundle, { principal: principal('claude-code'), action: write.action, resource: write.resource, context: { ...write.context, dataClasses: [], spendCents: 0, hourUtc: 12 } });
    expect({ outcome: resolveOutcome(w, bundle).outcome, errors: w.errors }).toEqual({ outcome: 'allowed', errors: [] });
    const noArgs = shellCall(GUIDED_APPROVAL_MARKER);
    const bare = evaluate(bundle, { ...noArgs, context: { ...noArgs.context, arguments: {} } });
    expect({ outcome: resolveOutcome(bare, bundle).outcome, errors: bare.errors }).toEqual({ outcome: 'allowed', errors: [] });
    const check = evaluate(bundle, shellCall(GUIDED_APPROVAL_MARKER, { action: 'tool.check' }));
    expect(resolveOutcome(check, bundle).outcome).toBe('allowed');
  });

  it('the floor still denies rm -rf ~ with the demo bound, and the demo permits nothing on its own', () => {
    const bundle = packsWithDemo();
    const rm = evaluate(bundle, shellCall('rm -rf ~'));
    expect(resolveOutcome(rm, bundle)).toEqual({ outcome: 'denied', mode: 'enforce', wouldDeny: true });
    const alone = compileBundle([{ policyId: 'p-demo', policySlug: 'demo', version: 1, cedar: GUIDED_APPROVAL_CEDAR, bindingId: 'b', mode: 'approve' }]);
    expect(evaluate(alone, shellCall('ls')).decision).toBe('deny');
  });

  it('one slug per user, at most 63 characters, never a floor slug', () => {
    const userId = 'A1B2C3D4-0000-4000-8000-0000000000FF';
    const slug = guidedApprovalSlug(userId);
    expect(slug).toBe(`${GUIDED_APPROVAL_SLUG_PREFIX}-a1b2c3d4-0000-4000-8000-0000000000ff`);
    expect(slug.length).toBeLessThanOrEqual(63);
    // what packages/tenant's normalizePolicySlug leaves unchanged: [a-z0-9-], no leading or trailing dash
    expect(slug).toMatch(/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/);
    expect(isGuidedApprovalSlug(slug)).toBe(true);
    expect(isGuidedApprovalSlug(GUIDED_APPROVAL_SLUG_PREFIX)).toBe(false);
    expect(isGuidedApprovalSlug('coding-agent-needs-approval')).toBe(false);
    expect(isFloorPackSlug(slug)).toBe(false);
  });
});
