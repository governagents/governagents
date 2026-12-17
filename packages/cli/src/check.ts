/**
 * Offline check: compile every policy in the directory into one bundle (what
 * the tenant would run) and evaluate each test case against it.
 *
 * A case that names a `command` is
 * classified locally with the same classifier the server runs
 * (`classifyCommand`, `toResourceAttributes`), and evaluated on the
 * `coding-agent/shell` resource the server's classify step builds for a hook
 * shell call: the coding-agent attributes, the classifier output as top-level
 * attributes and the `actionClass` derived from it. What only the server sees
 * stays the server's: DLP (a secret in the command), the session's authored
 * files and taint, freeze windows and the hook's local verdicts.
 */
import {
  ACTIONS,
  CLASSIFIER_VERSION,
  CODING_AGENT_SERVER,
  classifyCommand,
  codingAgentResourceId,
  compileBundle,
  deriveActionClass,
  emptyClassifierOutput,
  evaluate,
  resolveOutcome,
  toResourceAttributes,
  type ClassifierOutput,
  type CompiledBundle,
  type ToolResource,
} from '@governagents/policy';
import { exceedsScanLimits } from '@governagents/policy/classify';
import type { LoadedPolicyDir, PolicyTestCase } from './policy-dir';

export interface CheckResult {
  ok: boolean;
  compiled: number;
  rejected: Array<{ slug: string; errors: string[] }>;
  tests: Array<{ slug: string; name: string; ok: boolean; expected: 'allow' | 'deny'; actual: 'allow' | 'deny'; determining: string[] }>;
  warnings: string[];
}

export function bundleOf(loaded: LoadedPolicyDir): CompiledBundle {
  return compileBundle(loaded.policies.map((p, i) => ({ policyId: `local-${p.slug}`, policySlug: p.slug, version: 1, cedar: p.cedar, bindingId: `b${i}`, mode: p.mode })));
}

/** The raw shell tool name of the runtimes whose hook payloads the recorded fixtures pin; `""` for the others. */
const SHELL_TOOL_NAMES: Readonly<Record<string, string>> = { 'claude-code': 'Bash', cursor: 'Shell' };

/**
 * What the server's classify step gives a hook shell call running `c.command`: the
 * classifier output (`shell.opaque` past the scan limits, as on the server) and the
 * `coding-agent/shell` resource, with `c.resource`'s fields and attributes over the derived ones.
 */
export function commandCase(c: PolicyTestCase & { command: string | string[] }): { classification: ClassifierOutput; resource: ToolResource; arguments: Record<string, unknown> } {
  const runtime = c.runtime ?? 'claude-code';
  let out: ClassifierOutput;
  if (exceedsScanLimits(c.command)) {
    // Over 1 MB, or nested past the depth limit: never parsed, never an allow (the server's opaque output).
    out = emptyClassifierOutput();
    out.op = 'shell.exec';
    out.command.riskIds = ['shell.opaque'];
    out.command.approveRiskIds = ['shell.opaque'];
  } else {
    out = classifyCommand(c.command, { ...(c.cwd ? { cwd: c.cwd } : {}), ...(c.workspaceRoot ? { workspaceRoot: c.workspaceRoot } : {}) });
  }
  out.classifierVersion = CLASSIFIER_VERSION;
  const { attributes: extra, ...overrides } = c.resource ?? {};
  const resource: ToolResource = {
    id: codingAgentResourceId('shell'),
    server: CODING_AGENT_SERVER,
    name: 'shell',
    actionClass: deriveActionClass(out),
    riskStatus: 'classified',
    kind: 'tool',
    ...(overrides as Partial<ToolResource>),
    attributes: { runtime, family: 'shell', toolName: SHELL_TOOL_NAMES[runtime] ?? '', mcpServer: '', mcpTool: '', ...toResourceAttributes(out), ...(extra ?? {}) },
  };
  return { classification: out, resource, arguments: { command: c.command } };
}

export function evaluateCase(bundle: CompiledBundle, c: PolicyTestCase): { actual: 'allow' | 'deny'; determining: string[] } {
  const server = String(c.resource.server ?? 'tool');
  const name = String(c.resource.name ?? 'call');
  // 2.6: a `command` case is the coding-agent shell resource, classified locally, run by an agent of that runtime.
  const shell = c.command !== undefined ? commandCase(c as PolicyTestCase & { command: string | string[] }) : null;
  const principal = { id: 'test-agent', slug: 'test-agent', runtime: shell ? (c.runtime ?? 'claude-code') : 'custom', riskTier: 'standard', ...(c.principal ?? {}) };
  const resource = shell ? shell.resource : { id: `${server}__${name}`, server, name, actionClass: c.resource.actionClass ?? 'reversible-write', riskStatus: 'unclassified', ...c.resource };
  const context = { arguments: shell ? shell.arguments : {}, dataClasses: [], approved: false, spendCents: 0, ...(c.context ?? {}) };
  const ev = evaluate(bundle, { principal, action: c.action ?? ACTIONS.toolCall, resource, context } as never);
  const outcome = resolveOutcome(ev as never, bundle);
  const actual = (outcome as { cedar?: 'allow' | 'deny'; outcome?: string }).cedar === 'allow' || (outcome as { outcome?: string }).outcome === 'allowed' ? 'allow' : 'deny';
  // The rules that decided are on the evaluation (`resolveOutcome` carries none): each policy once, in Cedar's order.
  // A deny that a binding only observes ends as allow, and no rule allowed it, so none is named then.
  const determining = ev.decision === actual ? [...new Set(ev.determining.map((d) => d.policySlug).filter(Boolean))] : [];
  return { actual, determining };
}

export function checkPolicies(loaded: LoadedPolicyDir): CheckResult {
  const bundle = bundleOf(loaded);
  const rejected = bundle.rejected.map((r) => ({ slug: r.policySlug, errors: r.errors.map((e) => (typeof e === 'string' ? e : (e as { message?: string }).message ?? JSON.stringify(e))) }));
  const tests: CheckResult['tests'] = [];
  for (const p of loaded.policies) {
    for (const c of p.tests) {
      const { actual, determining } = evaluateCase(bundle, c);
      tests.push({ slug: p.slug, name: c.name, ok: actual === c.expected, expected: c.expected, actual, determining });
    }
  }
  return { ok: rejected.length === 0 && tests.every((t) => t.ok), compiled: loaded.policies.length - rejected.length, rejected, tests, warnings: loaded.warnings };
}

export function formatCheck(result: CheckResult, format: 'text' | 'github' | 'json'): string {
  if (format === 'json') return JSON.stringify(result, null, 2);
  const lines: string[] = [];
  const ann = (level: 'error' | 'warning', msg: string) => (format === 'github' ? `::${level}::${msg}` : `${level === 'error' ? '✗' : '!'} ${msg}`);
  for (const r of result.rejected) lines.push(ann('error', `${r.slug}.cedar does not compile: ${r.errors.join('; ')}`));
  for (const w of result.warnings) lines.push(ann('warning', w));
  for (const t of result.tests) lines.push(t.ok ? `✓ ${t.slug} › ${t.name} (${t.actual}${t.determining.length ? ` by ${t.determining.join(', ')}` : ''})` : ann('error', `${t.slug} › ${t.name}: expected ${t.expected}, got ${t.actual}${t.determining.length ? ` (${t.determining.join(', ')})` : ''}`));
  lines.push(`${result.ok ? 'OK' : 'FAILED'}: ${result.compiled} policy(ies) compiled, ${result.tests.filter((t) => t.ok).length}/${result.tests.length} test(s) passed`);
  return lines.join('\n');
}
