/**
 * Codex cloud evidence: the Codex connector's parser reads GitHub
 * pull-request exports and OTLP/JSON `codex.tool_decision` logs beside the hook-event NDJSON, never
 * keeps file contents or secret-looking values, never throws, and gives stable import refs. Also:
 * the shared OTLP attribute flattening, the Codex cloud surface row, and the guide's tier.
 *
 * The exports are built from GitHub's and OpenAI's documented fields with fake values
 * (`codex-cloud-documented-exports.ts`); no sandbox export has been recorded yet.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  CODEX_CLOUD_SERVER, CODEX_TOOL_CLASSES, CODEX_TOOL_DECISION_EVENT, SURFACE_MATRIX, SURFACES, codexCloudPrincipal, connector, isOtlpLogsExport, isPullRequestExport, otlpAttributes,
  parseCodexEvidence, parseCodexHookEvents, parseCodexOtlpToolDecisions, parseCodexPullRequestExport, runConformance, toolDecisionOutcome, type ImportedAction,
} from '../src/index';
import {
  CODEX_OTLP_EXPORT, CODEX_PR_EXPORT, FAKE_AWS_KEY_ID, FAKE_GITHUB_TOKEN, FAKE_PASSWORD, OTLP_ACCOUNT, OTLP_CONVERSATION, OTLP_EXPECTED, PATCH_TEXT, PR_AUTHOR, PR_EXPECTED, PR_NUMBER, PR_REPO, PR_SESSION,
} from './codex-cloud-documented-exports';
import { codexPostToolUseBash, codexPostToolUseMcp } from './codex-documented-payloads';

const ROOT = join(import.meta.dir, '..', '..', '..');
const PLAN = join(ROOT, 'docs', 'roadmap', 'coding-agent-guardrails-plan.md');
const GUIDE = join(ROOT, 'docs', 'connectors', 'codex.md');
const OTLP = { server: 'codex', toolClasses: CODEX_TOOL_CLASSES };
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

/** What must never leave a pull request or an OTLP export for the decision log. */
const NEVER_KEPT = [
  FAKE_GITHUB_TOKEN, FAKE_AWS_KEY_ID, FAKE_PASSWORD,
  ...Object.values(PATCH_TEXT).flatMap((p) => p.split('\n').filter((l) => l.startsWith('+') || l.startsWith('-')).map((l) => l.slice(1)).filter((l) => l.length > 8)),
  'Fix the flaky test', 'Codex wrote this change', 'First pass', 'Second pass', 'Doc Author', 'doc@example.invalid',
  'raw_url', 'blob_url', 'contents_url', '?token=', '"patch"',
  'model-doc', 'slug-doc', 'doc-terminal', 'prompt', 'duration_ms', 'echo ',
];

function expectNothingSensitive(actions: ImportedAction[]): void {
  const text = JSON.stringify(actions);
  for (const s of NEVER_KEPT) expect(`${s}: ${text.includes(s) ? 'kept' : 'not kept'}`).toBe(`${s}: not kept`);
  // the conformance suite's own secret-looking pattern
  expect(/sk_live_|ghp_|-----BEGIN|password"\s*:\s*"[^"[]/i.test(JSON.stringify(actions.map((a) => a.argumentPreview)))).toBe(false);
}

describe('otlpAttributes (moved from the Copilot Studio connector)', () => {
  it('flattens an OTLP/JSON list to { key: value }, keeps a flat object, and skips what is not an entry', () => {
    expect(otlpAttributes({ attributes: [{ key: 'a', value: { stringValue: 'x' } }, { key: 'n', value: { intValue: '5' } }, { key: 'b', value: { boolValue: false } }, { key: 'raw', value: 7 }] })).toEqual({ a: 'x', n: '5', b: false, raw: 7 });
    expect(otlpAttributes({ attributes: { 'gen_ai.tool.name': 'x' } })).toEqual({ 'gen_ai.tool.name': 'x' });
    expect(otlpAttributes({ attributes: [null, 3, 'x', { key: 'k', value: { stringValue: 'v' } }] })).toEqual({ k: 'v' });
    expect(otlpAttributes({})).toEqual({});
    expect(otlpAttributes({ attributes: 'nope' })).toEqual({});
  });

  it('the Copilot Studio parser still reads its spans through it, and no longer throws on a null attribute entry', () => {
    const studio = connector('copilot-studio')!;
    expect(runConformance(studio).ok).toBe(true);
    expect(() => studio.evidence.parse([{ attributes: [null, { key: 'gen_ai.operation.name', value: { stringValue: 'execute_tool' } }] }])).not.toThrow();
  });
});

describe('a GitHub pull-request export', () => {
  const actions = parseCodexPullRequestExport(CODEX_PR_EXPORT);

  it('gives one action per changed file: server codex-cloud, the path, the status, the blob SHA and a rename\'s previous path', () => {
    expect(actions.map((a) => [a.toolName, (a.argumentPreview as Record<string, unknown>).path, (a.argumentPreview as Record<string, unknown>).status, (a.argumentPreview as Record<string, unknown>).blobSha, (a.argumentPreview as Record<string, unknown>).previousPath ?? null])).toEqual(PR_EXPECTED);
    for (const a of actions) {
      expect(a).toMatchObject({ server: CODEX_CLOUD_SERVER, action: 'tool.call', actionClass: 'reversible-write', outcome: 'allowed', responseHash: null, traceId: PR_SESSION, costCents: 0, error: null, correlationRef: null });
      expect(a.argKeys).toEqual(Object.keys(a.argumentPreview as object).sort());
      // the author, as evidence only
      expect(a.principal).toEqual({ externalId: `github:${PR_AUTHOR}`, display: PR_AUTHOR, attributes: { repository: PR_REPO, pullRequest: PR_NUMBER, authorType: 'User' } });
      // when the newest commit was committed
      expect(a.occurredAt.toISOString()).toBe('2026-10-16T08:21:00.000Z');
    }
  });

  it('keeps no file contents, no URL, no title, body or commit message, and no secret-looking value', () => {
    expectNothingSensitive(actions);
  });

  it('import refs are stable and distinct; a new blob for a path is a new action', () => {
    const refs = actions.map((a) => a.importRef);
    expect(new Set(refs).size).toBe(refs.length);
    expect(parseCodexPullRequestExport(clone(CODEX_PR_EXPORT)).map((a) => a.importRef)).toEqual(refs);
    const changed = clone(CODEX_PR_EXPORT);
    (changed.files[1] as { sha: string }).sha = '0'.repeat(40);
    expect(parseCodexPullRequestExport(changed).map((a) => a.importRef).filter((r) => !refs.includes(r))).toHaveLength(1);
  });

  it('falls back to the pull request\'s own dates and to a session principal; skips an export with no usable number', () => {
    const bare = clone(CODEX_PR_EXPORT) as Record<string, unknown> & { pull_request: Record<string, unknown> };
    delete bare.commits;
    delete bare.pull_request.user;
    const a = parseCodexPullRequestExport(bare);
    expect(a[0]!.occurredAt.toISOString()).toBe('2026-10-16T08:30:00.000Z');
    expect(a[0]!.principal.externalId).toBe(PR_SESSION);
    for (const number of [undefined, 0, -1, 1.5, '42', null]) expect(parseCodexPullRequestExport({ ...bare, pull_request: { ...bare.pull_request, number } })).toEqual([]);
    // an unknown status is recorded as unknown, never echoed; a malformed sha is dropped
    const odd = parseCodexPullRequestExport({ pull_request: { number: 1 }, files: [{ filename: 'x.txt', status: 'rewritten-by-hand', sha: 'not-a-sha' }] });
    expect(odd.map((x) => x.argumentPreview)).toEqual([{ path: 'x.txt', status: 'unknown', blobSha: null }]);
    expect(odd[0]!.traceId).toBe('github-pr:unknown-repo#1');
  });
});

describe('an OTLP/JSON logs export', () => {
  const actions = parseCodexOtlpToolDecisions(CODEX_OTLP_EXPORT, OTLP);

  it(`gives one action per ${CODEX_TOOL_DECISION_EVENT}, with the tool name and the decision as the outcome; every other event is skipped`, () => {
    expect(actions.map((a) => [`${a.server}/${a.toolName}`, a.outcome, a.correlationRef, (a.argumentPreview as Record<string, unknown>).decision, (a.argumentPreview as Record<string, unknown>).source])).toEqual(OTLP_EXPECTED);
    for (const a of actions) {
      expect(a).toMatchObject({ action: 'tool.call', argKeys: [], responseHash: null, traceId: OTLP_CONVERSATION, costCents: 0 });
      expect(a.principal).toEqual({ externalId: `openai-account:${OTLP_ACCOUNT}`, display: OTLP_ACCOUNT, attributes: { sessionId: OTLP_CONVERSATION, appVersion: '0.0.0-doc' } });
    }
    expect(actions[0]!.occurredAt.toISOString()).toBe('2026-10-16T08:00:01.000Z');
    // built-in tools take the Codex classes; others the verb heuristic
    expect(actions[1]!.actionClass).toBe(CODEX_TOOL_CLASSES.apply_patch!);
    // an unrecognised decision is recorded as an error that names it, never guessed
    expect(actions[4]!.error).toBe('codex.tool_decision: unrecognised decision "maybe-later"');
    expect(actions.slice(0, 4).every((a) => a.error === null)).toBe(true);
  });

  it('keeps no model, slug, terminal, email, prompt, tool arguments or tool output', () => {
    expectNothingSensitive(actions);
  });

  it('reads the protobuf field names, a record-level eventName, flat attributes and numeric nanoseconds; falls back to the session principal', () => {
    const snake = {
      resource_logs: [{ scope_logs: [{ log_records: [
        { time_unix_nano: '1792137610000000000', event_name: 'codex.tool_decision', attributes: [{ key: 'conversation.id', value: { stringValue: 'conv-2' } }, { key: 'tool_name', value: { stringValue: 'shell' } }, { key: 'call_id', value: { stringValue: 'c-2' } }, { key: 'decision', value: { stringValue: 'Approved' } }, { key: 'source', value: { stringValue: 'Config' } }] },
        { timeUnixNano: 1792137611000000000, attributes: { 'event.name': 'codex.tool_decision', 'conversation.id': 'conv-2', tool_name: 'shell', decision: 'denied', source: 'user' } },
        { body: { stringValue: 'codex.tool_decision' }, observedTimeUnixNano: '1792137612000000000', attributes: [{ key: 'tool_name', value: { stringValue: 'update_plan' } }, { key: 'decision', value: { stringValue: 'approved' } }] },
      ] }] }],
    };
    expect(isOtlpLogsExport(snake)).toBe(true);
    const a = parseCodexOtlpToolDecisions(snake, OTLP);
    expect(a.map((x) => [x.toolName, x.outcome, x.correlationRef, x.argumentPreview, x.principal.externalId, x.traceId, x.occurredAt.toISOString()])).toEqual([
      ['shell', 'allowed', 'c-2', { decision: 'approved', source: 'config' }, 'session:conv-2', 'conv-2', '2026-10-16T08:00:10.000Z'],
      ['shell', 'denied', null, { decision: 'denied', source: 'user' }, 'session:conv-2', 'conv-2', '2026-10-16T08:00:11.000Z'],
      ['update_plan', 'allowed', null, { decision: 'approved', source: null }, 'session:unknown-session', null, '2026-10-16T08:00:12.000Z'],
    ]);
    expect(a[2]!.actionClass).toBe('informational');
  });

  it('the decision table', () => {
    for (const d of ['approved', 'approved_for_session', 'APPROVED', ' approved_execpolicy_amendment ']) expect(toolDecisionOutcome(d)).toEqual({ outcome: 'allowed', error: null });
    for (const d of ['denied', 'abort', 'Abort']) expect(toolDecisionOutcome(d)).toEqual({ outcome: 'denied', error: null });
    for (const d of ['', 'deny', 'timed_out', undefined, 3]) expect(toolDecisionOutcome(d).outcome).toBe('error');
    expect(toolDecisionOutcome('x'.repeat(200)).error!.length).toBeLessThan(100);
  });
});

describe('the Codex connector\'s parser: three shapes, never throws', () => {
  const hookLines = [codexPostToolUseBash, codexPostToolUseMcp].map((r) => JSON.stringify(r));

  it('NDJSON with hook payloads, a pull-request export and an OTLP export: hook actions first, then the cloud ones in input order', () => {
    const text = [hookLines[0], JSON.stringify(CODEX_OTLP_EXPORT), JSON.stringify(CODEX_PR_EXPORT), hookLines[1]].join('\n');
    const all = parseCodexEvidence(text);
    const hook = parseCodexHookEvents(hookLines.join('\n'));
    expect(hook).toHaveLength(2);
    expect(all.map((a) => a.importRef)).toEqual([...hook, ...parseCodexOtlpToolDecisions(CODEX_OTLP_EXPORT, OTLP), ...parseCodexPullRequestExport(CODEX_PR_EXPORT)].map((a) => a.importRef));
    // stable across parses
    expect(parseCodexEvidence(text).map((a) => a.importRef)).toEqual(all.map((a) => a.importRef));
  });

  it('one export object, an array of exports, and a repeated export imported once', () => {
    expect(parseCodexEvidence(CODEX_PR_EXPORT)).toHaveLength(PR_EXPECTED.length);
    expect(parseCodexEvidence(JSON.stringify(CODEX_OTLP_EXPORT))).toHaveLength(OTLP_EXPECTED.length);
    expect(parseCodexEvidence([CODEX_PR_EXPORT, CODEX_OTLP_EXPORT, clone(CODEX_PR_EXPORT)])).toHaveLength(PR_EXPECTED.length + OTLP_EXPECTED.length);
    expect(connector('codex')!.evidence.parse).toBe(parseCodexEvidence);
  });

  it('garbage is skipped, never thrown', () => {
    const garbage: unknown[] = [
      '', 'not json', '{"half":', '[1,2,3]', null, undefined, 42, [], {},
      { pull_request: null, files: [] }, { pull_request: {}, files: 'x' }, { pull_request: { number: 3 }, files: [null, 'x', { filename: 7 }] },
      { resourceLogs: 'x' }, { resourceLogs: [null, 1, 'x', { scopeLogs: 'x' }, { scopeLogs: [null, { logRecords: 'x' }, { logRecords: [null, 1, { attributes: 'x' }, { attributes: [null] }] }] }] },
      { resourceLogs: [{ scopeLogs: [{ logRecords: [{ timeUnixNano: '9'.repeat(24), attributes: { 'event.name': 'codex.tool_decision', tool_name: 'shell', decision: 'approved', 'event.timestamp': 'not a date' } }] }] }] },
    ];
    for (const g of garbage) {
      expect(() => parseCodexEvidence(g)).not.toThrow();
      expect(() => parseCodexPullRequestExport(g)).not.toThrow();
      expect(() => parseCodexOtlpToolDecisions(g, OTLP)).not.toThrow();
      expect(() => codexCloudPrincipal(g)).not.toThrow();
    }
    expect(garbage.slice(0, 13).flatMap((g) => parseCodexEvidence(g))).toEqual([]);
    // an out-of-range time is not a time: the record is still imported, dated now
    const late = parseCodexEvidence(garbage[14]);
    expect(late).toHaveLength(1);
    expect(Math.abs(late[0]!.occurredAt.getTime() - Date.now())).toBeLessThan(60_000);
  });

  it('identity.extract names each shape\'s principal', () => {
    expect(isPullRequestExport(CODEX_PR_EXPORT)).toBe(true);
    expect(codexCloudPrincipal(CODEX_PR_EXPORT)!.externalId).toBe(`github:${PR_AUTHOR}`);
    expect(codexCloudPrincipal(CODEX_OTLP_EXPORT)!.externalId).toBe(`openai-account:${OTLP_ACCOUNT}`);
    expect(codexCloudPrincipal(codexPostToolUseBash)).toBeNull();
    const extract = connector('codex')!.identity.extract;
    expect(extract(CODEX_PR_EXPORT)!.externalId).toBe(`github:${PR_AUTHOR}`);
    expect(extract(codexPostToolUseBash)!.externalId).toMatch(/^session:/);
    expect(extract({ resourceLogs: [] })).toBeNull();
  });

  it('the connector passes conformance with all three shapes in its fixture', () => {
    const report = runConformance(connector('codex')!);
    expect(report.cases.filter((c) => !c.ok)).toEqual([]);
    const tools = parseCodexEvidence(connector('codex')!.conformance.fixture).map((a) => `${a.server}/${a.toolName}`);
    expect(tools).toContain('codex-cloud/file.write');
    expect(tools).toContain('codex-cloud/file.delete');
  });
});

describe('the Codex cloud surface (§3)', () => {
  const view = SURFACE_MATRIX.find((s) => s.id === 'codex-cloud')!;

  it('has landed, limited, with §3\'s tier verbatim and a manual verification on a sandbox environment', () => {
    expect([view.status, view.statusShown, view.how, view.landed, view.landsIn]).toEqual(['limited', 'limited', 'egress-only and evidence import', true, undefined]);
    // §3's tier verbatim as what launch promises; nothing is claimed while the matrix row is not measured
    // (as docs/connectors/guarantees.md shows it).
    expect(view.tiers.map((t) => [t.modes, t.section3, t.claim, t.display, t.caveat])).toEqual([[['cloud'], 'T6, plus T1 for network through egress', null, 'no tier claimed', '§3: "T6, plus T1 for network through egress"']]);
    expect(view.verification.kind).toBe('manual-checklist');
    const row = SURFACES.find((s) => s.id === 'codex-cloud')!;
    expect(row.verification.refs).toContain('packages/agent-harness/checklists/codex-cloud.md');
    for (const ref of row.verification.refs) if (existsSync(join(ROOT, 'packages', 'agent-harness'))) expect(`${ref}: ${existsSync(join(ROOT, ref))}`).toBe(`${ref}: true`);
  });

  it.skipIf(!existsSync(GUIDE))('the guide states the tier exactly as §3 does, and the egress proxy\'s residual risk', () => {
    const guide = readFileSync(GUIDE, 'utf8');
    const section = guide.slice(guide.indexOf('## Codex cloud'));
    expect(section.startsWith('## Codex cloud')).toBe(true);
    expect(section).toContain('**T6, plus T1 for network through egress**');
    expect(section).toContain('validateEgressRequest');
    expect(section).toContain('DNS rebinding');
    expect(section).toContain('no command hooks');
    if (existsSync(PLAN)) {
      const plan = readFileSync(PLAN, 'utf8');
      expect(plan).toContain('| Codex cloud | no command hooks | — | — | T6, plus T1 for network through egress |');
      expect(plan).toContain('| Codex cloud | limited | egress-only and evidence import |');
    }
  });
});
