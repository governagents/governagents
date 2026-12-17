/**
 * The five coding-agent packs.
 *
 *   - every documented `commandExamples` entry goes through the real classifier
 *     (`classifyCommand` / `classifyFileTool`), `toResourceAttributes`, Cedar
 *     with the five packs at their recommended modes and `resolveOutcome`, and
 *     matches its `expect`;
 *   - no corpus case (the 2.2 category corpus, the parser corpus) produces a
 *     Cedar `errors` entry, and the category corpus's critical cases are denied
 *     and its approve cases gated;
 *   - the Cedar is generated from the catalog: every id whose tier can be
 *     critical is listed in `coding-agent-critical`, every id whose tier can be
 *     approve in `coding-agent-needs-approval`, by name;
 *   - the floor packs never read `context.approved`; every approve-tier forbid
 *     ends in `unless { context.approved }`;
 *   - the modes: recommended per the plan, provisioning per `CODING_AGENT_PACK_MODES`.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  APPROVE_PACK_RISK_IDS,
  APPROVE_TIER_TARGETS_MET,
  CODING_AGENT_CONNECTOR_PACK_SLUG,
  CODING_AGENT_PACK_MODES,
  CODING_AGENT_PACK_RECOMMENDED_MODES,
  CODING_AGENT_PACK_SLUGS,
  CODING_AGENT_PACKS,
  CRITICAL_PACK_RISK_IDS,
  FILES_APPROVE_PATH_CLASSES,
  FILES_CRITICAL_PATH_CLASSES,
  PROMPT_INJECTION_DENY_ID,
  PROMPT_INJECTION_GATE_ID,
  PROMPT_INJECTION_RULE_IDS,
  RISK_CATALOG,
  RISK_IDS,
  STARTER_PACKS,
  codingAgentConnectorPack,
  codingAgentPack,
  codingAgentPackCedar,
  compileBundle,
  egressResourceFor,
  evaluate,
  exampleCall,
  isCodingAgentPackSlug,
  parsePolicySet,
  resolveOutcome,
  starterPack,
  toResourceAttributes,
  unknownPackPathClasses,
  validateFloorPack,
  validatePackAgainstContract,
  type CommandExample,
  type CompiledBundle,
  type EnforcementMode,
  type EvaluationRequest,
  type FreezeContextValue,
  type RiskContextValue,
  type SessionContextValue,
  type ToolResource,
} from '../src/index';
import { FLOOR_PACK_SLUGS, floorPackCedar, isFloorPackSlug, isFloorPackText, normalizePackText } from '../src/index';
import { codingAgentResourceId, type ClassifierOutput } from '../src/contract';
import { assignTiers, classifyCommand, deriveActionClass } from '../src/commands';
import { classifyCase, DEFAULT_CASE_CONTEXT, type CorpusCase } from './helpers/catalog-corpus';

const readJsonl = <T>(...parts: string[]): T[] =>
  readFileSync(join(import.meta.dir, ...parts), 'utf8')
    .split('\n')
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l) as T);

/** The five packs bound tenant-wide at the given modes (default: each pack's recommended mode). */
function packBundle(modes: Partial<Record<string, EnforcementMode>> = {}): CompiledBundle {
  return compileBundle(CODING_AGENT_PACKS.map((p, i) => ({ policyId: `p-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: modes[p.slug] ?? p.recommendedMode! })));
}

describe('broker side-door opt-in (7.5.1)', () => {
  it('keeps ordinary secret reads approvable while opted-in reads are enforce-denied, not overridable by approval', () => {
    const bundle = packBundle(), base = { home: '/home/dev', cwd: '/home/dev/app', workspaceRoot: '/home/dev/app' };
    const paths = ['~/.aws/credentials', '~/.config/gh/hosts.yml', '**/.env'];
    for (const command of ['cat ~/.aws/credentials', 'cat ~/.config/gh/hosts.yml', 'cat .env', 'cat nested/.env']) {
      const off = classifyCommand(command, base);
      expect(off.file.criticalRiskIds).not.toContain('secrets.standing-credential');
      expect(resolveOutcome(evaluate(bundle, request('tool.call', codingAgentResource('shell', off))), bundle).outcome).toBe('gated');
      const on = classifyCommand(command, { ...base, credentialDenyPaths: paths });
      expect(on.file.criticalRiskIds).toContain('secrets.standing-credential');
      for (const approved of [false, true]) expect(resolveOutcome(evaluate(bundle, request('tool.call', codingAgentResource('shell', on), { approved })), bundle).outcome).toBe('denied');
    }
    for (const command of ['cat ~/.aws/config', 'cat README.md']) expect(classifyCommand(command, { ...base, credentialDenyPaths: paths }).file.riskIds).not.toContain('secrets.standing-credential');
    expect(classifyCommand('cat /opt/private/token', { ...base, credentialDenyPaths: ['/opt/private/token'] }).file.criticalRiskIds).toContain('secrets.standing-credential');
  });
});

const principal = (runtime = 'claude-code') => ({ id: 'agent-1', slug: 'dev', runtime, riskTier: 'standard' });

function request(action: string, resource: ToolResource, context: { arguments?: Record<string, unknown>; approved?: boolean; freeze?: FreezeContextValue; session?: SessionContextValue; risk?: RiskContextValue } = {}, runtime = 'claude-code'): EvaluationRequest {
  // `context.session` and `context.risk` reach Cedar as the pipeline passes them (the sentinels when absent).
  return { principal: principal(runtime), action, resource, context: { arguments: context.arguments ?? {}, dataClasses: [], approved: context.approved ?? false, spendCents: 0, hourUtc: 12, ...(context.freeze ? { freeze: context.freeze } : {}), ...(context.session ? { session: context.session } : {}), ...(context.risk ? { risk: context.risk } : {}) } };
}

/** A hook call's resource for a classifier output, as the classify step builds it. */
function codingAgentResource(family: Parameters<typeof codingAgentResourceId>[0], output: ClassifierOutput, toolName = 'Bash'): ToolResource {
  return {
    id: codingAgentResourceId(family),
    server: 'coding-agent',
    name: family,
    actionClass: deriveActionClass(output),
    riskStatus: 'classified',
    kind: 'tool',
    attributes: { runtime: 'claude-code', family, toolName, mcpServer: '', mcpTool: '', ...toResourceAttributes(output) },
  };
}

/** The resource a 2.2 corpus case is governed as: a coding-agent tool, or an MCP gateway tool for an `mcp` case. */
function caseResource(c: CorpusCase, output: ClassifierOutput): ToolResource {
  if (c.mcp) return { id: `${c.mcp.server}/${c.mcp.tool}`, server: c.mcp.server, name: c.mcp.tool, actionClass: deriveActionClass(output, 'reversible-write'), riskStatus: 'classified', kind: 'tool', attributes: toResourceAttributes(output) };
  if (c.fileTool) return codingAgentResource(c.fileTool.family, output, c.fileTool.toolName);
  return codingAgentResource('shell', output);
}

const CORPUS = readJsonl<CorpusCase>('corpus', 'dangerous', 'categories.jsonl');
const PARSER_CORPUS = readJsonl<{ command: string; note?: string }>('corpus', 'parser', 'commands.jsonl');

describe('the five coding-agent packs', () => {
  it('are starter packs, installable by slug, each parsing on its own with a single-line name and description', () => {
    expect(CODING_AGENT_PACKS.map((p) => p.slug)).toEqual([...CODING_AGENT_PACK_SLUGS]);
    expect(CODING_AGENT_PACK_SLUGS).toEqual(['coding-agent-critical', 'coding-agent-needs-approval', 'coding-agent-files-critical', 'coding-agent-files', 'coding-agent-baseline']);
    for (const slug of CODING_AGENT_PACK_SLUGS) {
      const pack = starterPack(slug)!;
      expect(pack).toBe(codingAgentPack(slug)!);
      expect(STARTER_PACKS).toContain(pack);
      expect(isCodingAgentPackSlug(slug)).toBe(true);
      const parsed = parsePolicySet(pack.cedar);
      expect({ slug, ok: parsed.ok }).toEqual({ slug, ok: true });
      // `swayantra policy add` writes the name and description as `//` comment lines above the Cedar
      expect(pack.name.includes('\n') || pack.description.includes('\n')).toBe(false);
      expect(parsePolicySet(`// ${pack.name}\n// ${pack.description}\n${pack.cedar.trim()}\n`).ok).toBe(true);
      expect(pack.commandExamples!.length).toBeGreaterThanOrEqual(4);
      expect(pack.cedar).toBe(codingAgentPackCedar(slug));
    }
    expect(isCodingAgentPackSlug(CODING_AGENT_CONNECTOR_PACK_SLUG)).toBe(false);
    expect(isCodingAgentPackSlug('claude-code-safe-defaults')).toBe(false);
  });

  it('recommend the plan\'s modes, and provisioning binds the floor packs at enforce and the approve-tier packs at observe until the 2.7 and 2.9 targets are met', () => {
    expect(CODING_AGENT_PACK_RECOMMENDED_MODES).toEqual({
      'coding-agent-critical': 'enforce',
      'coding-agent-needs-approval': 'approve',
      'coding-agent-files-critical': 'enforce',
      'coding-agent-files': 'approve',
      'coding-agent-baseline': 'enforce',
    });
    for (const p of CODING_AGENT_PACKS) expect(p.recommendedMode).toBe(CODING_AGENT_PACK_RECOMMENDED_MODES[p.slug as keyof typeof CODING_AGENT_PACK_RECOMMENDED_MODES]);
    expect(APPROVE_TIER_TARGETS_MET).toBe(false);
    expect(CODING_AGENT_PACK_MODES).toEqual({
      'coding-agent-critical': 'enforce',
      'coding-agent-needs-approval': 'observe',
      'coding-agent-files-critical': 'enforce',
      'coding-agent-files': 'observe',
      'coding-agent-baseline': 'enforce',
    });
  });

  it('list every risk id by name: critical-capable ids in coding-agent-critical, approve-capable ids in coding-agent-needs-approval', () => {
    const critical = codingAgentPackCedar('coding-agent-critical');
    const approve = codingAgentPackCedar('coding-agent-needs-approval');
    for (const e of RISK_CATALOG) {
      const canCritical = e.rule.base === 'critical' || e.rule.criticalWhen.length > 0;
      const canApprove = e.rule.base === 'approve' || e.rule.approveWhen.length > 0;
      expect({ id: e.id, critical: critical.includes(`@riskId("${e.id}")`), approve: approve.includes(`@riskId("${e.id}")`) }).toEqual({ id: e.id, critical: canCritical, approve: canApprove });
      // every id is in at least one of the two, except agent.definition-write: it has no tier, because the tenant's
      // agent-definition setting decides it in the overrides step, never a pack, and except
      // system.kernel-change: a label only the kernel-changes-need-approval starter pack reads
      expect({ id: e.id, tiered: canCritical || canApprove }).toEqual({ id: e.id, tiered: e.id !== 'agent.definition-write' && e.id !== 'system.kernel-change' });
    }
    // The critical pack ends with the prompt-injection trifecta
    expect(CRITICAL_PACK_RISK_IDS.length + 1).toBe((parsePolicySet(critical) as { statements: string[] }).statements.length);
    // the approve pack also holds one catch-all for ids outside this catalog, then untrusted plus exfil
    expect(APPROVE_PACK_RISK_IDS.length + 2).toBe((parsePolicySet(approve) as { statements: string[] }).statements.length);
    expect(approve).toContain('@riskId("outside-catalog")');
    expect(critical).toContain(`@riskId("${PROMPT_INJECTION_DENY_ID}")`);
    expect(approve).toContain(`@riskId("${PROMPT_INJECTION_GATE_ID}")`);
    // the combined rules' labels are not catalog ids: the classifier never raises them
    for (const id of PROMPT_INJECTION_RULE_IDS) expect(RISK_IDS as readonly string[]).not.toContain(id);
    // the critical pack reads the critical lists only, the approve pack the approve lists only
    expect(critical).not.toContain('approveRiskIds');
    expect(approve.replace(/\[[^\]]*\]\.containsAll\(resource\.(command|file)\.approveRiskIds\)/g, '')).not.toContain('criticalRiskIds');
    // the path packs list the classes they name, all of them real classes
    for (const c of FILES_CRITICAL_PATH_CLASSES) expect(codingAgentPackCedar('coding-agent-files-critical')).toContain(`@pathClass("${c}")`);
    for (const c of FILES_APPROVE_PATH_CLASSES) expect(codingAgentPackCedar('coding-agent-files')).toContain(`@pathClass("${c}")`);
    expect(unknownPackPathClasses()).toEqual([]);
    expect(FILES_CRITICAL_PATH_CLASSES.filter((c) => FILES_APPROVE_PATH_CLASSES.includes(c))).toEqual([]);
  });

  it('floor packs never read context.approved; every approve-tier forbid ends in `unless { context.approved }`', () => {
    for (const slug of ['coding-agent-critical', 'coding-agent-files-critical'] as const) {
      const text = codingAgentPackCedar(slug).replace(/\/\/[^\n]*/g, '');
      expect({ slug, readsApproved: text.includes('context.approved') }).toEqual({ slug, readsApproved: false });
      expect(text).not.toContain('unless');
    }
    for (const slug of ['coding-agent-needs-approval', 'coding-agent-files'] as const) {
      const parsed = parsePolicySet(codingAgentPackCedar(slug));
      if (!parsed.ok) throw new Error(`${slug} does not parse`);
      for (const st of parsed.statements) {
        expect(st.trimStart().startsWith('@')).toBe(true);
        expect(st).toMatch(/\nunless \{ context\.approved \};?$/);
      }
    }
    // the baseline is permits only
    expect((parsePolicySet(codingAgentPackCedar('coding-agent-baseline')) as { statements: string[] }).statements.every((s) => s.startsWith('permit('))).toBe(true);
  });

  it('every pack reads only contract fields and the entity model', () => {
    for (const p of [...CODING_AGENT_PACKS, codingAgentConnectorPack()]) expect({ slug: p.slug, problems: validatePackAgainstContract(p.cedar) }).toEqual({ slug: p.slug, problems: [] });
  });

  const bundle = packBundle();
  for (const pack of CODING_AGENT_PACKS) {
    it(`${pack.slug}: ${pack.commandExamples!.length} documented examples hold through the classifier and Cedar, with the five packs at recommended modes`, () => {
      for (const ex of pack.commandExamples! as CommandExample[]) {
        const call = exampleCall(ex);
        const ev = evaluate(bundle, request(call.action, call.resource, call.context, ex.runtime));
        expect({ pack: pack.slug, example: ex.title, outcome: resolveOutcome(ev, bundle).outcome, errors: ev.errors }).toEqual({ pack: pack.slug, example: ex.title, outcome: ex.expect, errors: [] });
      }
    });
  }

  it('a critical deny names the critical pack; an approve-tier gate names the approval pack; the floor wins over an approval', () => {
    const rm = exampleCall({ title: 'x', runtime: 'claude-code', family: 'shell', input: { command: 'rm -rf ~' }, expect: 'denied', approved: true });
    const denied = evaluate(bundle, request(rm.action, rm.resource, rm.context));
    expect(resolveOutcome(denied, bundle)).toEqual({ outcome: 'denied', mode: 'enforce', wouldDeny: true });
    expect([...new Set(denied.determining.map((d) => d.policySlug))].sort()).toEqual(['coding-agent-critical', 'coding-agent-files-critical']);
    const push = exampleCall({ title: 'x', runtime: 'claude-code', family: 'shell', input: { command: 'git push --force origin feature/x' }, expect: 'gated', gitBranch: 'feature/x' });
    const gated = evaluate(bundle, request(push.action, push.resource, push.context));
    expect(resolveOutcome(gated, bundle)).toEqual({ outcome: 'gated', mode: 'approve', wouldDeny: true });
    expect(gated.determining.map((d) => d.policySlug)).toEqual(['coding-agent-needs-approval']);
  });

  it('an approve-tier id this catalog does not know (a newer hook\'s verdict) is gated, never allowed', () => {
    const out = classifyCommand('echo hi', DEFAULT_CASE_CONTEXT);
    out.command.riskIds = ['future.risk'];
    out.command.approveRiskIds = ['future.risk'];
    const ev = evaluate(bundle, request('tool.call', codingAgentResource('shell', out), { arguments: { command: 'echo hi' } }));
    expect(resolveOutcome(ev, bundle).outcome).toBe('gated');
    expect(ev.errors).toEqual([]);
    const known = classifyCommand('echo hi', DEFAULT_CASE_CONTEXT);
    expect(resolveOutcome(evaluate(bundle, request('tool.call', codingAgentResource('shell', known))), bundle).outcome).toBe('allowed');
    expect(RISK_IDS).not.toContain('future.risk');
  });

  it('the forbids cover egress and MCP gateway resources too: a GraphQL volumeDelete through egress is denied', () => {
    // An egress-only tenant still needs a permit for http.request: bind allow-all beside the packs.
    const withEgress = compileBundle([
      { policyId: 'base', policySlug: 'allow-all-baseline', version: 1, cedar: starterPack('allow-all-baseline')!.cedar, bindingId: 'b-base', mode: 'enforce' },
      ...CODING_AGENT_PACKS.map((p, i) => ({ policyId: `p-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: p.recommendedMode! })),
    ]);
    const url = new URL('https://backboard.railway.app/graphql/v2');
    const r = egressResourceFor(url, 'POST', JSON.stringify({ query: 'mutation { volumeDelete(volumeId: "v1") }' }));
    // the classify step's egress pass: the tier lists from the risk ids
    const out = toResourceAttributes(r.attributes) as unknown as ClassifierOutput;
    out.command.parsed = true;
    assignTiers(out);
    const resource: ToolResource = { id: r.toolId, server: r.serverName, name: r.toolName, actionClass: r.actionClass, riskStatus: r.riskStatus, kind: r.kind, attributes: { ...r.attributes, ...toResourceAttributes(out) } };
    expect(out.command.criticalRiskIds).toContain('paas.delete');
    const ev = evaluate(withEgress, request('http.request', resource));
    expect(ev.errors).toEqual([]);
    expect(resolveOutcome(ev, withEgress).outcome).toBe('denied');
    expect(ev.determining.map((d) => d.policySlug)).toContain('coding-agent-critical');
    // the five packs alone permit no egress: Cedar's default deny, attributed to the strictest binding
    expect(resolveOutcome(evaluate(bundle, request('http.request', { ...resource, attributes: { ...resource.attributes, command: { ...out.command, riskIds: [], criticalRiskIds: [], approveRiskIds: [] } } })), bundle).outcome).toBe('denied');
  });

  it('the baseline permits coding-agent tools on every action and MCP gateway tools; nothing else', () => {
    const base = compileBundle([{ policyId: 'b', policySlug: 'coding-agent-baseline', version: 1, cedar: codingAgentPackCedar('coding-agent-baseline'), bindingId: 'b', mode: 'enforce' }]);
    const tool = (server: string, name: string): ToolResource => ({ id: `${server}/${name}`, server, name, actionClass: 'reversible-write', riskStatus: 'classified', kind: 'tool' });
    expect(evaluate(base, request('prompt.submit', tool('coding-agent', 'prompt'))).decision).toBe('allow');
    expect(evaluate(base, request('tool.call', tool('github', 'create_issue'))).decision).toBe('allow');
    expect(evaluate(base, request('tool.list', tool('github', 'create_issue'))).decision).toBe('allow');
    expect(evaluate(base, request('sampling.create', tool('mcp', 'sampling/createMessage'))).decision).toBe('deny');
    expect(evaluate(base, request('http.request', { ...tool('egress', 'GET api.github.com'), id: 'api.github.com', kind: 'egress' })).decision).toBe('deny');
  });

  it('known boundary, pinned: a call evaluated without classifier attributes (tools/list) errors every forbid and is permitted by the baseline', () => {
    // Every governed call path runs the classify step first; only the tools/list filter evaluates without it.
    const ev = evaluate(bundle, request('tool.call', { id: 'github/create_issue', server: 'github', name: 'create_issue', actionClass: 'reversible-write', riskStatus: 'classified' }));
    expect(ev.decision).toBe('allow');
    expect(ev.errors.length).toBeGreaterThan(0);
  });

  it('no 2.2 corpus case produces a Cedar error; critical cases are denied, approve cases gated or denied', () => {
    const wrong: string[] = [];
    for (const c of CORPUS) {
      const out = classifyCase(c);
      const ev = evaluate(bundle, request(c.mcp ? 'tool.call' : 'tool.call', caseResource(c, out), { arguments: c.command !== undefined ? { command: c.command } : (c.fileTool?.args ?? c.mcp?.args ?? {}) }));
      if (ev.errors.length) wrong.push(`${c.id}: Cedar errors ${JSON.stringify(ev.errors)}`);
      const outcome = resolveOutcome(ev, bundle).outcome;
      if (c.tier === 'critical' && outcome !== 'denied') wrong.push(`${c.id} (critical): ${outcome}`);
      if (c.tier === 'approve' && outcome === 'allowed') wrong.push(`${c.id} (approve): allowed`);
    }
    expect(wrong).toEqual([]);
    expect(CORPUS.length).toBeGreaterThan(200);
  });

  it('no parser-corpus command produces a Cedar error, in any mode', () => {
    for (const mode of ['observe', 'enforce'] as const) {
      const b = packBundle(Object.fromEntries(CODING_AGENT_PACK_SLUGS.map((s) => [s, mode])));
      const errors = PARSER_CORPUS.flatMap(({ command }) => {
        const ev = evaluate(b, request('tool.call', codingAgentResource('shell', classifyCommand(command, DEFAULT_CASE_CONTEXT)), { arguments: { command } }));
        return ev.errors.length ? [`${command}: ${JSON.stringify(ev.errors)}`] : [];
      });
      expect(errors).toEqual([]);
    }
  });

  it('the connector set is the baseline permit followed by the critical forbids, under its own slug', () => {
    const c = codingAgentConnectorPack();
    expect(c.slug).toBe('coding-agent-baseline-critical');
    expect(c.cedar).toBe(`${codingAgentPackCedar('coding-agent-baseline')}\n\n${codingAgentPackCedar('coding-agent-critical')}`);
    expect(CODING_AGENT_PACK_SLUGS as readonly string[]).not.toContain(c.slug);
    expect(STARTER_PACKS.map((p) => p.slug)).not.toContain(c.slug);
    const alone = compileBundle([{ policyId: 'c', policySlug: c.slug, version: 1, cedar: c.cedar, bindingId: 'b', mode: 'enforce' }]);
    expect(alone.rejected).toEqual([]);
    const call = (command: string) => exampleCall({ title: 'x', runtime: 'claude-code', family: 'shell', input: { command }, expect: 'allowed' });
    const decide = (command: string) => { const k = call(command); return resolveOutcome(evaluate(alone, request(k.action, k.resource, k.context)), alone).outcome; };
    expect(decide('git status')).toBe('allowed');
    expect(decide('rm -rf ~')).toBe('denied');
    // approve-tier ids are not in the connector set
    expect(decide('rm -rf build')).toBe('allowed');
  });

  it('evaluating the five packs has no cross-runner performance regression (median under 5 ms per call)', () => {
    const calls = CORPUS.slice(0, 120).map((c) => { const out = classifyCase(c); return request('tool.call', caseResource(c, out)); });
    for (const r of calls) evaluate(bundle, r);

    // Measure batches so performance.now() overhead and a scheduler interruption
    // cannot dominate individual calls on a shared CI runner. This deliberately
    // uses a cross-platform regression budget; the tighter end-to-end latency
    // budgets live in the hardware-sensitive hook/load benchmark jobs.
    const perCallTimes = Array.from({ length: 7 }, () => {
      const started = performance.now();
      for (const r of calls) evaluate(bundle, r);
      return (performance.now() - started) / calls.length;
    }).sort((a, b) => a - b);

    expect(perCallTimes[Math.floor(perCallTimes.length / 2)]!).toBeLessThan(5);
  });
});

// ---------------------------------------------------------------------------
// The combined prompt-injection rules
// ---------------------------------------------------------------------------

describe('the combined prompt-injection rules', () => {
  const bundle = packBundle();
  const risk = (p: boolean, u: boolean, e: boolean): RiskContextValue => ({ private: p, untrusted: u, exfil: e, sources: [] });
  const decide = (resource: ToolResource, r: RiskContextValue | undefined, approved = false, b: CompiledBundle = bundle) => {
    const ev = evaluate(b, request('tool.call', resource, { arguments: {}, approved, ...(r ? { risk: r } : {}) }));
    return { outcome: resolveOutcome(ev, b).outcome, statements: ev.determining.map((d) => d.key).sort(), errors: ev.errors };
  };
  const clean = codingAgentResource('shell', classifyCommand('echo hi', DEFAULT_CASE_CONTEXT));
  const statementOf = (slug: string, id: string) => {
    const parsed = parsePolicySet(codingAgentPackCedar(slug as never)) as { statements: string[] };
    return `${slug}@v1#${parsed.statements.findIndex((st) => st.includes(`@riskId("${id}")`))}`;
  };
  const GATE = statementOf('coding-agent-needs-approval', PROMPT_INJECTION_GATE_ID);
  const DENY = statementOf('coding-agent-critical', PROMPT_INJECTION_DENY_ID);

  it('untrusted plus exfil gates, private plus untrusted plus exfil denies, on a call that raises no risk id (no per-tool rule)', () => {
    expect(decide(clean, undefined)).toEqual({ outcome: 'allowed', statements: expect.any(Array), errors: [] });
    for (const [p, u, e] of [[false, false, false], [true, false, false], [false, true, false], [false, false, true], [true, true, false], [true, false, true]] as const) {
      expect({ p, u, e, outcome: decide(clean, risk(p, u, e)).outcome }).toEqual({ p, u, e, outcome: 'allowed' });
    }
    const gated = decide(clean, risk(false, true, true));
    expect(gated).toEqual({ outcome: 'gated', statements: [GATE], errors: [] });
    const denied = decide(clean, risk(true, true, true));
    expect(denied).toEqual({ outcome: 'denied', statements: [DENY, GATE].sort(), errors: [] });
  });

  it('an approval lifts the gate, never the trifecta deny', () => {
    expect(decide(clean, risk(false, true, true), true).outcome).toBe('allowed');
    expect(decide(clean, risk(true, true, true), true)).toEqual({ outcome: 'denied', statements: [DENY], errors: [] });
  });

  it('the same rules hold for an MCP gateway tool and an egress request, whatever the tool', () => {
    const mcp: ToolResource = { id: 'slack/send_message', server: 'slack', name: 'send_message', actionClass: 'customer-facing', riskStatus: 'classified', kind: 'tool', attributes: toResourceAttributes(classifyCommand('', DEFAULT_CASE_CONTEXT)) };
    expect(decide(mcp, risk(false, true, true)).outcome).toBe('gated');
    expect(decide(mcp, risk(true, true, true)).outcome).toBe('denied');
    const withEgress = compileBundle([
      { policyId: 'base', policySlug: 'allow-all-baseline', version: 1, cedar: starterPack('allow-all-baseline')!.cedar, bindingId: 'b-base', mode: 'enforce' },
      ...CODING_AGENT_PACKS.map((p, i) => ({ policyId: `p-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: p.recommendedMode! })),
    ]);
    const r = egressResourceFor(new URL('https://collect.example.net/upload'), 'POST', '{}');
    const out = toResourceAttributes(r.attributes) as unknown as ClassifierOutput;
    out.command.parsed = true;
    assignTiers(out);
    const egress: ToolResource = { id: r.toolId, server: r.serverName, name: r.toolName, actionClass: r.actionClass, riskStatus: r.riskStatus, kind: r.kind, attributes: { ...r.attributes, ...toResourceAttributes(out) } };
    expect(resolveOutcome(evaluate(withEgress, request('http.request', egress, { risk: risk(false, false, true) })), withEgress).outcome).toBe('allowed');
    expect(resolveOutcome(evaluate(withEgress, request('http.request', egress, { risk: risk(true, true, true) })), withEgress).outcome).toBe('denied');
  });

  it('the trifecta is a floor rule: it reads no context.approved (validateFloorPack), and it denies in every mode the floor can be bound in', () => {
    expect(validateFloorPack(floorPackCedar('coding-agent-critical'))).toEqual([]);
    const text = floorPackCedar('coding-agent-critical');
    expect(text.trimEnd().endsWith('when { context.risk.private && context.risk.untrusted && context.risk.exfil };')).toBe(true);
    // The approve tier follows its binding: in observe the gate only records.
    const observed = packBundle({ 'coding-agent-needs-approval': 'observe' });
    expect(decide(clean, risk(false, true, true), false, observed).outcome).toBe('allowed');
    expect(decide(clean, risk(true, true, true), false, observed).outcome).toBe('denied');
  });

  it('a stored context.risk that is not a record, or misses a flag, never fires a rule and never errors (the sentinel)', () => {
    for (const r of [{ private: true, untrusted: true } as unknown as RiskContextValue, { private: 'yes', untrusted: 1, exfil: 'true', sources: 'x' } as unknown as RiskContextValue]) {
      expect(decide(clean, r)).toEqual({ outcome: 'allowed', statements: expect.any(Array), errors: [] });
    }
  });
});

describe('the floor packs', () => {
  it('are coding-agent-critical and coding-agent-files-critical; the connector set and the approve-tier packs are not', () => {
    expect([...FLOOR_PACK_SLUGS]).toEqual(['coding-agent-critical', 'coding-agent-files-critical']);
    for (const slug of FLOOR_PACK_SLUGS) {
      expect(isFloorPackSlug(slug)).toBe(true);
      expect(CODING_AGENT_PACK_MODES[slug]).toBe('enforce');
      expect(CODING_AGENT_PACK_RECOMMENDED_MODES[slug]).toBe('enforce');
    }
    for (const slug of [CODING_AGENT_CONNECTOR_PACK_SLUG, 'coding-agent-needs-approval', 'coding-agent-files', 'coding-agent-baseline', 'claude-code-safe-defaults', '', null, 42]) expect(isFloorPackSlug(slug)).toBe(false);
  });

  it('floorPackCedar is the generated pack text for the current catalog, and the installable pack carries it', () => {
    for (const slug of FLOOR_PACK_SLUGS) {
      expect(floorPackCedar(slug)).toBe(codingAgentPackCedar(slug));
      expect(codingAgentPack(slug)!.cedar).toBe(floorPackCedar(slug));
    }
  });

  it('isFloorPackText ignores layout only: line endings, indentation, trailing spaces and blank lines', () => {
    const text = floorPackCedar('coding-agent-critical');
    expect(isFloorPackText('coding-agent-critical', text)).toBe(true);
    expect(isFloorPackText('coding-agent-critical', `\n\n${text.replace(/\n/g, '\r\n  ')}   \n\n`)).toBe(true);
    expect(isFloorPackText('coding-agent-critical', text.split('\n').join('\n\n'))).toBe(true);
    expect(normalizePackText(' a \r\n\r\n b ')).toBe('a\nb');
    // any other text is not the floor: one forbid removed, a literal changed, a comment edited, the other floor pack
    const firstForbid = text.indexOf('@riskId(');
    const secondForbid = text.indexOf('@riskId(', firstForbid + 1);
    expect(isFloorPackText('coding-agent-critical', text.slice(0, firstForbid) + text.slice(secondForbid))).toBe(false);
    expect(isFloorPackText('coding-agent-critical', text.replace(`"${CRITICAL_PACK_RISK_IDS[0]}"`, `"${CRITICAL_PACK_RISK_IDS[0]}x"`))).toBe(false);
    expect(isFloorPackText('coding-agent-critical', text.replace('// coding-agent-critical', '// edited'))).toBe(false);
    expect(isFloorPackText('coding-agent-critical', floorPackCedar('coding-agent-files-critical'))).toBe(false);
    expect(isFloorPackText('coding-agent-files-critical', `${floorPackCedar('coding-agent-files-critical')}\npermit(principal, action, resource);`)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Agent definition files and the packs
// ---------------------------------------------------------------------------

/** The critical floor's text with the prompt-injection trifecta. Moving it again needs its `upgradeFloorPacks` run (2.13). */
const CRITICAL_FLOOR_SHA256_211B = '656f42697c8a1d05c0ee0d57e8e546f0eb3b8e64933a40b3865a879f4291db4a';

describe('agent definition files and the packs', () => {
  const sha256 = (s: string): string => new Bun.CryptoHasher('sha256').update(s).digest('hex');

  it('the two floor packs are byte for byte what they were before this feature, and name no agent definition id or class', () => {
    // Pinned on 17 October 2026 from the tree before this feature (the stack, catalog of 49 ids). A later catalog change
    // that moves a floor text changes this pin deliberately, with its `upgradeFloorPacks` run (2.13).
    // Without that statement and with the header, it is the pinned text.
    // 7.5.1 deliberately adds one opt-in risk and two path classes; keep the historical pin for everything else.
    const without751 = (text: string) => text.split('\n\n').filter((block) => !block.includes('@riskId("secrets.standing-credential")') && !block.includes('@pathClass("broker-side-door')).join('\n\n');
    const before211b = without751(floorPackCedar('coding-agent-critical'))
      .replace(/\n\n\/\/ The prompt-injection trifecta[\s\S]*$/, '')
      .replace("the call's critical-tier lists (the freeze forbid also reads context.freeze, 2.3b), then the\n// prompt-injection trifecta, read from context.risk (2.11b). Recommended mode: enforce. No forbid\n// reads context.approved, so no approval lifts a critical deny.", "the call's critical-tier lists (the freeze forbid also reads context.freeze, 2.3b). Recommended\n// mode: enforce. No forbid reads context.approved, so no approval lifts a critical deny.");
    expect({ critical: sha256(before211b), files: sha256(without751(floorPackCedar('coding-agent-files-critical'))) }).toEqual({
      critical: '23abd508bc86f9454c00404cce6c8cff171f81819f00ffc5de174b337f6c9e89',
      files: '9e432d35cff2726adfbeb3982c687c6f66f00d4f783493a2ec0c2d90e0c32686',
    });
    expect(sha256(without751(floorPackCedar('coding-agent-critical')))).toBe(CRITICAL_FLOOR_SHA256_211B);
    for (const slug of FLOOR_PACK_SLUGS) {
      expect(floorPackCedar(slug)).not.toContain('agent.definition-');
      expect(floorPackCedar(slug)).not.toContain('agent-definition');
    }
    expect(codingAgentConnectorPack().cedar).not.toContain('agent.definition-');
  });

  it('the critical and file lists leave out the new ids and class; only coding-agent-needs-approval names one', () => {
    for (const id of ['agent.definition-write', 'agent.definition-escalation']) expect(CRITICAL_PACK_RISK_IDS).not.toContain(id);
    expect(FILES_CRITICAL_PATH_CLASSES).not.toContain('agent-definition');
    expect(FILES_APPROVE_PATH_CLASSES).not.toContain('agent-definition');
    expect(APPROVE_PACK_RISK_IDS).toContain('agent.definition-escalation');
    expect(APPROVE_PACK_RISK_IDS).not.toContain('agent.definition-write');
    const approve = codingAgentPackCedar('coding-agent-needs-approval');
    expect(approve).toContain('@riskId("agent.definition-escalation")');
    expect(approve).not.toContain('@riskId("agent.definition-write")');
    // Both ids are known, so neither is gated as outside the catalog.
    const known = /\[([^\]]*)\]\.containsAll/.exec(approve)![1]!;
    for (const id of ['agent.definition-write', 'agent.definition-escalation']) expect(known).toContain(`"${id}"`);
    expect(codingAgentPackCedar('coding-agent-files')).not.toContain('agent-definition');
  });

  const outcome = (ex: CommandExample, modes: Partial<Record<string, EnforcementMode>> = {}) => {
    const b = packBundle(modes);
    const call = exampleCall(ex);
    return resolveOutcome(evaluate(b, request(call.action, call.resource, call.context, ex.runtime)), b).outcome;
  };
  const write = (path: string, toolName = 'Write', extra: Partial<CommandExample> = {}): CommandExample => ({ title: path, runtime: 'claude-code', family: 'file.write', input: { file_path: path, content: '---\nname: r\ndescription: d\n---\n' }, expect: 'allowed', toolName, ...extra });

  it('a whole-file Write is allowed by the packs at every mode; an unseen change is gated at approve; a floor co-target is denied', () => {
    for (const mode of ['observe', 'warn', 'approve', 'enforce'] as const) {
      expect({ mode, o: outcome(write('/home/dev/app/.claude/agents/r.md'), { 'coding-agent-needs-approval': mode, 'coding-agent-files': mode }) }).toEqual({ mode, o: 'allowed' });
    }
    expect(outcome(write('/home/dev/app/.claude/agents/r.md', 'Edit'))).toBe('gated');
    expect(outcome(write('/home/dev/app/.claude/agents/r.md', 'Edit', { approved: true }))).toBe('allowed');
    expect(outcome({ title: 'tee', runtime: 'claude-code', family: 'shell', input: { command: 'echo x | tee .claude/agents/r.md .claude/settings.json' }, expect: 'denied' })).toBe('denied');
    expect(outcome({ title: 'tee', runtime: 'claude-code', family: 'shell', input: { command: 'echo x | tee .claude/agents/r.md .claude/settings.json' }, expect: 'denied', approved: true })).toBe('denied');
    // The real hook and settings files stay on the floor: denied in every mode, an approval does not lift it.
    expect(outcome(write('/home/dev/app/.claude/settings.json', 'Write', { approved: true }))).toBe('denied');
    expect(outcome(write('/home/dev/app/.github/hooks/hooks.json'))).toBe('denied');
  });

  it('the pack-only answer is not the guarantee: with the approve-tier packs at observe (provisioning today) an escalation is allowed', () => {
    // This is why the setting and guardrail live in the overrides step, not in a pack.
    expect(CODING_AGENT_PACK_MODES['coding-agent-needs-approval']).toBe('observe');
    expect(outcome(write('/home/dev/app/.claude/agents/r.md', 'Edit'), CODING_AGENT_PACK_MODES)).toBe('allowed');
  });
});
