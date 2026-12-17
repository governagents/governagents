/**
 * The native rules a managed install writes: every rule in the managed files (Claude Code's drop-in, Codex's requirements.toml,
 * Copilot's managed-settings file with the opt-in) is a compiled floor rule, maps to a risk id that is critical tier in
 * the text the rule matches (the `floors.test.ts` check: a critical base, or one of the id's own context-free critical
 * conditions as the spec's pin), and no approve-tier id appears.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { TIER_MAP } from '@governagents/policy/commands';
import { claudeCodeRule, codexDenyReadRule, codexPrefixRule, codexRules, compileNativeFloor, copilotRules, FLOOR_SPECS, specAppliesTo, type FloorSpec, type NativeFloorRuntime } from '@governagents/policy/floors';
import { managedWriterFor } from '../../src/writers/managed/index';
import { parseToml } from '../../src/writers/toml-edit';
import { managedMachine, type ManagedMachine } from '../writers/managed/helpers';

let m: ManagedMachine;
beforeEach(() => { m = managedMachine(); });
afterEach(() => m.cleanup());

const rulesOf = (spec: FloorSpec, runtime: NativeFloorRuntime): string[] => {
  if (runtime === 'claude-code') { const r = claudeCodeRule(spec); return r ? [r] : []; }
  return runtime === 'codex' ? codexRules(spec) : runtime === 'copilot' ? copilotRules(spec) : [];
};

/** The rules the managed files hold, per floor runtime, as rule texts. */
async function writtenRules(): Promise<Record<'claude-code' | 'codex' | 'copilot', string[]>> {
  for (const runtime of ['claude-code', 'codex', 'copilot-cli'] as const) {
    const w = managedWriterFor(runtime, m.env({ options: { copilotCoverage: true } }));
    await w.apply(await w.plan());
  }
  const claude = JSON.parse(m.read('/etc/claude-code/managed-settings.d/50-governagents.json')).permissions.deny as string[];
  const reqs = parseToml(m.read('/etc/codex/requirements.toml')) as { rules: { prefix_rules: Array<{ pattern: Array<{ token?: string; any_of?: string[] }>; decision: string }> }; permissions: { filesystem: { deny_read: string[] } } };
  for (const r of reqs.rules.prefix_rules) expect(r.decision).toBe('forbidden');
  const codex = [
    ...reqs.rules.prefix_rules.map((r) => codexPrefixRule(r.pattern.map((e) => (e.token !== undefined ? e.token : e.any_of!)))),
    ...reqs.permissions.filesystem.deny_read.map(codexDenyReadRule),
  ];
  const copilot = JSON.parse(m.read('/etc/github-copilot/managed-settings.json')).permissions.deny as string[];
  return { 'claude-code': claude, codex, copilot };
}

describe('the managed native rules are the critical tier only', () => {
  it('every written rule is a compiled floor rule whose risk id is critical in the text it matches; no approve-tier id appears', async () => {
    const written = await writtenRules();
    for (const runtime of ['claude-code', 'codex', 'copilot'] as const) {
      const compiled = compileNativeFloor(runtime).rules;
      expect(written[runtime].length).toBeGreaterThan(0);
      // Exactly the compiled floor: nothing added, nothing left out.
      expect([...written[runtime]].sort()).toEqual(compiled.map((r) => r.rule).sort());
      for (const rule of written[runtime]) {
        const riskId = compiled.find((r) => r.rule === rule)!.riskId;
        const specs = FLOOR_SPECS.filter((s) => specAppliesTo(s, runtime) && rulesOf(s, runtime).includes(rule));
        expect({ rule, specs: specs.length > 0 }).toEqual({ rule, specs: true });
        for (const s of specs) {
          expect(s.riskId).toBe(riskId);
          const tier = TIER_MAP[s.riskId];
          // A critical base, or the spec's pin is one of the id's own critical conditions (the rule text carries it).
          expect({ rule, critical: s.pin === 'critical' ? tier.base === 'critical' : tier.criticalWhen.includes(s.pin) }).toEqual({ rule, critical: true });
        }
        // An approve-only id (no critical tier at all) never compiles.
        expect(TIER_MAP[riskId as keyof typeof TIER_MAP].base === 'critical' || TIER_MAP[riskId as keyof typeof TIER_MAP].criticalWhen.length > 0).toBe(true);
      }
    }
  });
});
