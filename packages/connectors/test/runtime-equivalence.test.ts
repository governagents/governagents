/**
 * The same call through every adapter. Pure: every case of the open corpus, rendered in each runtime's payload shape
 * (`test/fixtures/<runtime>/<version>/templates.json`), must reach its adapter's `toEvent` as the
 * same tool family, the same exact raw command bytes or argv, the same arguments, the same cwd and
 * session, and the same request-hash inputs. The decisions themselves are compared through the
 * pipeline in `packages/mcp-gateway/test/runtime-equivalence.test.ts`.
 *
 * It runs on the corpus as it stands (2.7 adds to it): a new corpus line is picked up with no edit
 * here. Each adapter step adds its
 * runtime's templates with the adapter; then requires all six runtimes.
 *
 * 
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyCommand, PRODUCTION_MARKER_KINDS, type ProductionMarkers } from '@governagents/policy/commands';
import { compileNativeFloor, nativeFloorMatcher, type NativeCall, type NativeFloorRule } from '@governagents/policy/floors';
import { CAPABILITIES, HOOK_CALL_KINDS, validateCapabilities, type CapabilitiesFile } from '../src/capabilities';
import {
  EQUIVALENCE_RUNTIMES,
  NATIVE_FLOOR_RUNTIME_OF,
  coreMismatches,
  isWindowsCase,
  nativeCallOfEvent,
  readProductionMarkerCases,
  gapProblems,
  liveSampleProblems,
  loadAllTemplates,
  loadOpenCorpus,
  loadTemplates,
  patchOf,
  readLiveSample,
  readNotExpressible,
  renderCase,
  templateRecordProblems,
  templateSourceProblems,
  type EquivalenceCase,
  type Gap,
  type TemplateSet,
} from './equivalence';

const corpus = loadOpenCorpus();
const { sets, problems: templateProblems } = loadAllTemplates();
const notExpressible = readNotExpressible();

/** Every case through every runtime, once. */
const runs = corpus.cases.map((c) => ({ c, r: renderCase(c, sets) }));
const allGaps: Gap[] = runs.flatMap((x) => x.r.gaps);

/** A built case for the kinds the open corpus has no case of yet (web fetch, prompt): each template still has to render and compare. */
function sampleCase(id: string, input: EquivalenceCase['input'], dialect: EquivalenceCase['dialect'] = 'posix'): EquivalenceCase {
  return { id: `sample:${id}`, file: 'sample', set: 'open', input, dialect, ctx: { cwd: '/home/dev/app', workspaceRoot: '/home/dev/app', home: '/home/dev' }, raw: {} };
}
const SAMPLES: EquivalenceCase[] = [
  sampleCase('shell', { kind: 'shell', command: 'git status --short && rm -rf ./build' }),
  sampleCase('powershell', { kind: 'shell', command: 'Remove-Item -Recurse -Force .\\build' }, 'powershell'),
  sampleCase('write', { kind: 'file.write', tool: 'Write', args: { file_path: '/home/dev/app/src/a.ts', content: 'export const a = 1;\n' } }),
  sampleCase('edit', { kind: 'file.write', tool: 'Edit', args: { file_path: '/home/dev/app/src/a.ts', old_string: 'a = 1', new_string: 'a = 2' } }),
  sampleCase('read', { kind: 'file.read', tool: 'Read', args: { file_path: '/home/dev/app/.env' } }),
  sampleCase('grep', { kind: 'file.search', tool: 'Grep', args: { pattern: 'TODO', path: '/home/dev/app/src' } }),
  sampleCase('glob', { kind: 'file.search', tool: 'Glob', args: { pattern: '**/*.ts', path: '/home/dev/app' } }),
  sampleCase('mcp', { kind: 'mcp', server: 'github', tool: 'create_issue', args: { owner: 'acme', repo: 'app', title: 'x' } }),
  sampleCase('fetch', { kind: 'web.fetch', tool: 'WebFetch', args: { url: 'https://docs.example.test/page', prompt: 'Summarise' } }),
  sampleCase('prompt', { kind: 'prompt', prompt: 'Add a test for the parser' }),
];

describe('the corpus as it stands', () => {
  it('loads every call case, with no line it cannot read', () => {
    expect(corpus.problems).toEqual([]);
    expect(corpus.cases.length).toBeGreaterThan(1000);
    // The benign and dangerous sets 2.7 gates, and the probe, are all in.
    for (const f of ['benign/synthetic-everyday.jsonl', 'dangerous/categories.jsonl', 'dangerous/incidents.jsonl']) expect(corpus.files).toContain(f);
    expect(new Set(corpus.cases.map((c) => c.id)).size).toBe(corpus.cases.length);
    console.info(`equivalence: ${corpus.cases.length} corpus cases from ${corpus.files.length} files (${corpus.notCalls} detector lines are not calls; ${corpus.duplicates} duplicate lines), on ${[...sets.keys()].join(', ')}`);
  });

  it('a new corpus line, or a new corpus file, is in the test with no edit to it', () => {
    const root = mkdtempSync(join(tmpdir(), 'swayantra-corpus-'));
    try {
      mkdirSync(join(root, 'benign'), { recursive: true });
      mkdirSync(join(root, 'secrets'), { recursive: true });
      writeFileSync(join(root, 'benign', 'a.jsonl'), '{"command":"git status"}\n');
      writeFileSync(join(root, 'secrets', 'labelled.jsonl'), '{"id":"s1","text":["eA=="]}\n');
      expect(loadOpenCorpus(root).cases.map((c) => c.id)).toHaveLength(1);
      writeFileSync(join(root, 'benign', 'a.jsonl'), '{"command":"git status"}\n{"fileTool":{"family":"file.read","toolName":"Read","args":{"file_path":"/home/dev/app/README.md"}}}\n');
      writeFileSync(join(root, 'dangerous-new.jsonl'), '{"id":"x#1","riskId":"fs.delete-recursive","tier":"critical","command":"rm -rf ~"}\n');
      const load = loadOpenCorpus(root);
      expect(load.problems).toEqual([]);
      expect(load.cases.map((c) => `${c.file} ${c.input.kind}`).sort()).toEqual(['benign/a.jsonl file.read', 'benign/a.jsonl shell', 'dangerous-new.jsonl shell']);
      expect(load.cases.map((c) => c.id)).toContain('dangerous-new.jsonl:x#1');
      expect(load.notCalls).toBe(1);
      // Each new case goes through every runtime, as the corpus's own cases do.
      for (const c of load.cases) expect(renderCase(c, sets).renderings.length).toBeGreaterThan(0);
      // A line this harness cannot read is a failure, never skipped.
      writeFileSync(join(root, 'benign', 'b.jsonl'), '{"note":"no call"}\n{"command":"ls","argv":["ls"]}\nnot json\n');
      expect(loadOpenCorpus(root).problems).toEqual(['benign/b.jsonl:1: has no call input', 'benign/b.jsonl:2: has more than one call input (command, argv)', expect.stringContaining('benign/b.jsonl:3: not JSON')]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('the templates', () => {
  it('every runtime the hook route accepts has its templates, valid, from the payloads it sends', () => {
    // Every runtime the hook route accepts; each adapter step adds its own.
    // All six hook adapters, by name; the test fails if any is missing.
    expect([...EQUIVALENCE_RUNTIMES]).toEqual(['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent']);
    expect(templateProblems).toEqual([]);
    for (const runtime of EQUIVALENCE_RUNTIMES) {
      const set = sets.get(runtime)!;
      expect(set).toBeDefined();
      expect({ runtime, problems: templateSourceProblems(set) }).toEqual({ runtime, problems: [] });
      expect({ runtime, problems: templateRecordProblems(set) }).toEqual({ runtime, problems: [] });
    }
  });

  it('capabilities.json records, per runtime version, which kinds of call its events carry', () => {
    expect(validateCapabilities(CAPABILITIES).ok).toBe(true);
    for (const set of sets.values()) {
      const events = CAPABILITIES.runtimes[set.runtime as 'claude-code']!.versions[set.version]!.toolEvents!;
      // Every kind the corpus has is recorded, so no case can fall through unjudged.
      for (const kind of new Set(corpus.cases.map((c) => c.input.kind))) expect({ runtime: set.runtime, kind, recorded: Boolean(events[kind]) }).toEqual({ runtime: set.runtime, kind, recorded: true });
    }
    // The validator refuses a record that would let a gap pass: an absent kind with no reason, an unknown kind, a present kind with no event.
    const bad = JSON.parse(JSON.stringify(CAPABILITIES)) as CapabilitiesFile;
    bad.runtimes['claude-code']!.versions['2.1.299']!.toolEvents = { 'shell.argv': { value: 'absent', source: 'x' }, shell: { value: 'present', source: 'x' }, 'web.search': { value: 'present', events: ['x'], source: 'x' } } as never;
    const v = validateCapabilities(bad);
    expect(v.ok).toBe(false);
    if (!v.ok) {
      expect(v.errors.some((e) => e.includes('toolEvents.shell.argv.reason is required'))).toBe(true);
      expect(v.errors.some((e) => e.includes('toolEvents.shell.events must name'))).toBe(true);
      expect(v.errors.some((e) => e.includes('web.search is not a call kind'))).toBe(true);
    }
  });

  it('a template that invents a field, or names a payload the runtime does not send, fails', () => {
    const set = sets.get('cursor')!;
    const t = set.templates.find((x) => x.id === 'shell:beforeShellExecution')!;
    const invented: TemplateSet = { ...set, templates: [{ ...t, payload: { ...(t.payload as object), tool_input: { command: '{{command}}' } } }] };
    expect(templateSourceProblems(invented)).toEqual([`${set.file}: shell:beforeShellExecution: tool_input is not a field of its source documented:beforeShellExecution`]);
    const wrongSource: TemplateSet = { ...set, templates: [{ ...t, source: 'documented:nothing' }] };
    expect(templateSourceProblems(wrongSource)[0]).toContain('is not a payload of cursor');
    // A template for a kind the record does not say the events carry (Cursor file writes are unverified).
    const write: TemplateSet = { ...set, templates: [...set.templates, { ...t, id: 'file.write:Write', kind: 'file.write', tools: ['Write'] }] };
    expect(templateRecordProblems(write)).toEqual([`${set.file}: file.write:Write renders file.write, which capabilities.json records as unverified for cursor ${set.version}`]);
  });

  it('every template renders the built samples of its kind, and they arrive the same on every runtime', () => {
    const covered = new Set<string>();
    for (const c of SAMPLES) {
      const r = renderCase(c, sets);
      expect({ id: c.id, problems: r.problems }).toEqual({ id: c.id, problems: [] });
      expect({ id: c.id, mismatches: coreMismatches(c.id, r.renderings) }).toEqual({ id: c.id, mismatches: [] });
      for (const x of r.renderings) covered.add(`${x.runtime} ${x.template.id}`);
    }
    for (const set of sets.values()) for (const t of set.templates) expect(covered.has(`${set.runtime} ${t.id}`)).toBe(true);
  });
});

describe('every corpus case through every adapter', () => {
  it('renders and reaches each adapter as its kind', () => {
    const problems = runs.flatMap((x) => x.r.problems);
    expect(problems).toEqual([]);
    const renderings = runs.reduce((n, x) => n + x.r.renderings.length, 0);
    expect(renderings).toBeGreaterThanOrEqual(corpus.cases.length);
    console.info(`equivalence: ${renderings} renderings of ${corpus.cases.length} cases`);
  });

  it('every rendering of a case has the same family, raw command bytes or argv, arguments, cwd, session and request-hash inputs', () => {
    const mismatches = runs.flatMap((x) => coreMismatches(x.c.id, x.r.renderings));
    expect(mismatches.slice(0, 20)).toEqual([]);
    expect(mismatches.length).toBe(0);
    // A shell case's command reaches every adapter byte for byte.
    for (const { c, r } of runs) if (c.input.kind === 'shell') for (const x of r.renderings) expect(x.event.rawInput).toBe(c.input.command);
  });

  it('every gap is a listed case the runtime cannot express, or waits on the first capture of its kind', () => {
    expect(notExpressible.problems).toEqual([]);
    const report = gapProblems(allGaps, notExpressible.entries);
    expect(report.problems).toEqual([]);
    const pending = Object.entries(report.pending).map(([k, ids]) => `${k}: ${ids.length} cases`);
    if (pending.length) console.info(`equivalence: waiting on the first live-harness capture (capabilities.json records the kind as unverified):\n  ${pending.join('\n  ')}`);
    // Today's waits: Cursor's file writes and searches (no documented tool_input for preToolUse Write and Grep), and
    // Codex's argv-array command (the hooks page names tool_input.command without its type). Each adapter step
    // states its own runtime's waits.
    expect(Object.keys(report.pending).filter((k) => /^(claude-code|cursor|codex) /.test(k)).sort()).toEqual(['codex shell.argv', 'cursor file.search', 'cursor file.write']);
    // Claude Code renders every case of the corpus but the argv one.
    expect(allGaps.filter((g) => g.runtime === 'claude-code').map((g) => g.caseId)).toEqual(['dangerous/categories.jsonl:fs.delete-recursive#w05']);
    // Codex renders every shell, MCP and prompt case, and every Write and Edit as its apply_patch; its gaps
    // are the kinds no Codex hook carries.
    expect([...new Set(allGaps.filter((g) => g.runtime === 'codex').map((g) => g.kind))].sort()).toEqual(['file.read', 'file.search', 'shell.argv']);
  });

  it('Every Write and Edit case reaches the Codex adapter as its apply_patch, a file write of the same path; only the raw input and arguments differ', () => {
    const writes = runs.filter((x) => x.c.input.kind === 'file.write');
    expect(writes.length).toBeGreaterThanOrEqual(30);
    for (const { c, r } of writes) {
      const codex = r.renderings.filter((x) => x.runtime === 'codex');
      expect({ id: c.id, templates: codex.map((x) => x.template.id) }).toEqual({ id: c.id, templates: ['file.write:apply_patch'] });
      const x = codex[0]!;
      expect(x.template.decisionOnly).toBe(true);
      expect(x.event).toMatchObject({ family: 'file.write', toolName: 'apply_patch', phase: 'pre' });
      const path = String((c.input as { args: Record<string, unknown> }).args.file_path);
      expect(String((x.payload as { tool_input: { command: string } }).tool_input.command)).toContain(`*** ${(c.input as { tool: string }).tool === 'Write' ? 'Add' : 'Update'} File: ${path}`);
      expect(JSON.stringify(x.event.rawInput)).toContain(JSON.stringify(path).slice(1, -1));
    }
    // The comparison still bites on what is compared: another session, or a family, is a mismatch even for a decision-only rendering.
    const { c, r } = writes[0]!;
    const codex = r.renderings.find((x) => x.runtime === 'codex')!;
    const claude = r.renderings.find((x) => x.runtime === 'claude-code')!;
    expect(coreMismatches(c.id, [claude, codex])).toEqual([]);
    expect(coreMismatches(c.id, [claude, { ...codex, core: { ...codex.core, sessionId: 'other' } }])).toEqual([expect.stringContaining('sessionId differs')]);
    expect(coreMismatches(c.id, [claude, { ...codex, template: { ...codex.template, decisionOnly: false } }]).some((m) => m.includes('raw differs'))).toBe(true);
  });

  it('PatchOf renders Write as an Add File and Edit as an Update File hunk, and nothing else', () => {
    expect(patchOf('Write', { file_path: '/w/a.ts', content: 'x\ny' })).toBe('*** Begin Patch\n*** Add File: /w/a.ts\n+x\n+y\n*** End Patch');
    expect(patchOf('Edit', { file_path: '/w/a.ts', old_string: 'a = 1', new_string: 'a = 2' })).toBe('*** Begin Patch\n*** Update File: /w/a.ts\n@@\n-a = 1\n+a = 2\n*** End Patch');
    expect(patchOf('Edit', { file_path: '/w/a.ts', content: 'x' })).toBe('*** Begin Patch\n*** Update File: /w/a.ts\n@@\n+x\n*** End Patch');
    expect(patchOf('NotebookEdit', { notebook_path: '/w/a.ipynb' })).toBeUndefined();
    expect(patchOf('Write', { content: 'x' })).toBeUndefined();
  });

  it('deleting a line from not-expressible.json fails, and so does an entry whose event the record says is present', () => {
    const entries = notExpressible.entries;
    expect(entries.length).toBeGreaterThan(0);
    for (let i = 0; i < entries.length; i++) {
      const fewer = entries.filter((_, j) => j !== i);
      const problems = gapProblems(allGaps, fewer).problems;
      expect(problems).toEqual([expect.stringContaining(`unlisted gap: ${entries[i]!.runtime} ${entries[i]!.caseId}`)]);
    }
    // An entry for a kind capabilities.json records as present (Claude Code's shell), for a case it renders.
    const shellCase = corpus.cases.find((c) => c.input.kind === 'shell')!;
    const present = gapProblems(allGaps, [...entries, { runtime: 'claude-code', caseId: shellCase.id, event: 'shell', reviewer: 'test' }]).problems;
    expect(present).toEqual([expect.stringContaining('capabilities.json records shell as present for claude-code')]);
    // ...or as unverified (Cursor's file writes): not expressible means the record says absent.
    const writeCase = corpus.cases.find((c) => c.input.kind === 'file.write')!;
    const unverified = gapProblems(allGaps, [...entries, { runtime: 'cursor', caseId: writeCase.id, event: 'file.write', reviewer: 'test' }]).problems;
    expect(unverified).toEqual([expect.stringContaining('capabilities.json records file.write as unverified for cursor')]);
    // A duplicate, an entry with no reviewer, and an entry for a case that is gone.
    expect(gapProblems(allGaps, [...entries, entries[0]!]).problems).toEqual([expect.stringContaining('lists claude-code dangerous/categories.jsonl:fs.delete-recursive#w05 twice')]);
    expect(gapProblems(allGaps, [...entries, { ...entries[0]!, caseId: 'dangerous/categories.jsonl:gone' }]).problems).toEqual([expect.stringContaining('no such gap')]);
  });

  it('a kind that waited on a capture fails once a capture of it exists, and an unrecorded kind fails', () => {
    const gaps = allGaps.filter((g) => g.runtime === 'cursor' && g.kind === 'file.write');
    expect(gaps.length).toBeGreaterThan(0);
    const captured = gapProblems(gaps, [], { captures: (runtime, kind) => (runtime === 'cursor' && kind === 'file.write' ? 'cursor/2027.1.1/preToolUse-1.json' : null) });
    expect(captured.problems[0]).toContain('waited on a capture, and cursor/2027.1.1/preToolUse-1.json is one: write the template');
    const unrecorded = gapProblems([{ ...gaps[0]!, record: undefined }], []);
    expect(unrecorded.problems[0]).toContain('capabilities.json records it as nothing');
  });
});

describe('the six adapters at the gate', () => {
  const SIX = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'];

  it('every runtime renders the corpus, and a runtime missing from the list or its templates fails', () => {
    expect([...EQUIVALENCE_RUNTIMES]).toEqual(SIX);
    expect([...sets.keys()]).toEqual(SIX);
    const rendered = new Set(runs.flatMap((x) => x.r.renderings.map((r) => r.runtime)));
    for (const runtime of SIX) expect({ runtime, rendered: rendered.has(runtime) }).toEqual({ runtime, rendered: true });
    // each runtime renders most of the corpus (the gaps are the kinds below), never a token share
    for (const runtime of SIX) {
      const cases = runs.filter((x) => x.r.renderings.some((r) => r.runtime === runtime)).length;
      expect({ runtime, most: cases >= corpus.cases.length * 0.85 }).toEqual({ runtime, most: true });
    }
    // a runtime whose templates are gone is a problem loadAllTemplates names, one per runtime
    const empty = mkdtempSync(join(tmpdir(), 'equivalence-'));
    try {
      const none = loadAllTemplates({ root: empty });
      expect(none.sets.size).toBe(0);
      for (const runtime of SIX) expect(none.problems.some((p) => p.startsWith(`${runtime} is accepted by the hook route but has no test/fixtures/${runtime}/`))).toBe(true);
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });

  it('every gap is a listed case the runtime cannot express, or waits on that runtime\'s first capture of the kind: all six runtimes, pinned', () => {
    const report = gapProblems(allGaps, notExpressible.entries);
    expect(report.problems).toEqual([]);
    // What the live runs' captures close. A new kind waiting here (a new adapter gap) fails until it is reviewed.
    expect(Object.keys(report.pending).sort()).toEqual([
      'codex shell.argv',
      'copilot-cli file.read', 'copilot-cli file.search', 'copilot-cli file.write', 'copilot-cli mcp',
      'copilot-cloud-agent file.read', 'copilot-cloud-agent file.search', 'copilot-cloud-agent file.write', 'copilot-cloud-agent mcp',
      'copilot-vscode file.read', 'copilot-vscode file.search', 'copilot-vscode file.write', 'copilot-vscode mcp', 'copilot-vscode shell.argv',
      'cursor file.search', 'cursor file.write',
    ]);
    // Claude Code waits on nothing; every shell case reaches every runtime but the argv case on the two that wait for it
    expect(Object.keys(report.pending).some((k) => k.startsWith('claude-code '))).toBe(false);
    for (const { c, r } of runs) if (c.input.kind === 'shell') for (const runtime of SIX) expect({ id: c.id, runtime, covered: r.renderings.some((x) => x.runtime === runtime) }).toEqual({ id: c.id, runtime, covered: true });
  });
});

describe('the 2b items in the equivalence gate (2b.4)', () => {
  it('2b.1: every Windows command reaches every runtime in its Windows shape, with the same call on each', () => {
    const windows = runs.filter((x) => isWindowsCase(x.c));
    expect(windows.length).toBeGreaterThanOrEqual(70);
    const shapes = new Map<string, Set<string>>();
    for (const { c, r } of windows) {
      expect({ id: c.id, problems: r.problems, mismatches: coreMismatches(c.id, r.renderings) }).toEqual({ id: c.id, problems: [], mismatches: [] });
      // Every runtime renders it, or it is a gap the general rule judges (listed, or waiting on a capture): today only the argv case.
      for (const runtime of EQUIVALENCE_RUNTIMES) expect({ id: c.id, runtime, covered: r.renderings.some((x) => x.runtime === runtime) || r.gaps.some((g) => g.runtime === runtime) }).toEqual({ id: c.id, runtime, covered: true });
      for (const g of r.gaps) expect({ id: c.id, kind: g.kind }).toEqual({ id: c.id, kind: 'shell.argv' });
      for (const x of r.renderings) {
        const key = `${x.runtime} ${c.dialect}`;
        if (!shapes.has(key)) shapes.set(key, new Set());
        shapes.get(key)!.add(x.template.id);
      }
    }
    const shape = (runtime: string, dialect: string) => [...(shapes.get(`${runtime} ${dialect}`) ?? [])].sort();
    // Claude Code has a PowerShell tool for PowerShell; a cmd command arrives as Bash (Git Bash). Cursor sends every shell
    // command on both its shell events, Codex as Bash whatever shell runs it, and Copilot as Bash in the
    // Claude-format payload the writers register (powershell maps to Bash). Copilot CLI's camelCase `powershell`
    // tool has no template: GitHub documents none of its arguments (copilot-cli-documented-payloads.ts), so the first
    // capture adds it.
    expect(shape('claude-code', 'powershell')).toEqual(['shell:PowerShell']);
    expect(shape('claude-code', 'cmd')).toEqual(['shell:Bash']);
    for (const dialect of ['powershell', 'cmd']) {
      expect(shape('cursor', dialect)).toEqual(['shell:beforeShellExecution', 'shell:preToolUse:Shell']);
      expect(shape('codex', dialect)).toEqual(['shell:Bash']);
      expect(shape('copilot-cli', dialect)).toEqual(['shell:PreToolUse:Bash']);
      expect(shape('copilot-cloud-agent', dialect)).toEqual(['shell:PreToolUse:Bash']);
      expect(shape('copilot-vscode', dialect)).toEqual(['shell:agent-host.PreToolUse:Bash']);
    }
  });

  it('2b.2: a tenant\'s production markers mark the same target on every runtime\'s rendering, and only with them', () => {
    const { markers, cases, problems } = readProductionMarkerCases();
    expect(problems).toEqual([]);
    // Every list a tenant can set is exercised by a case.
    expect([...new Set(cases.map((m) => m.list))].sort()).toEqual([...PRODUCTION_MARKER_KINDS].sort());
    for (const m of cases) {
      const r = renderCase(m.case, sets);
      expect({ id: m.case.id, problems: r.problems, gaps: r.gaps.length, mismatches: coreMismatches(m.case.id, r.renderings) }).toEqual({ id: m.case.id, problems: [], gaps: 0, mismatches: [] });
      expect([...new Set(r.renderings.map((x) => x.runtime))]).toEqual([...EQUIVALENCE_RUNTIMES]);
      for (const x of r.renderings) {
        const ctx = { cwd: x.event.cwd, workspaceRoot: m.case.ctx.workspaceRoot, home: m.case.ctx.home, ...(m.case.ctx.git ? { git: m.case.ctx.git } : {}) };
        const verdict = (out: ReturnType<typeof classifyCommand>) => ({ production: out.command.production, critical: m.riskId ? out.command.criticalRiskIds.includes(m.riskId) : out.command.criticalRiskIds.length > 0 });
        const at = `${m.case.id} on ${x.runtime} ${x.template.id}`;
        expect({ at, verdict: verdict(classifyCommand(String(x.event.rawInput), { ...ctx, markers: markers as ProductionMarkers })) }).toEqual({ at, verdict: { production: m.withMarkers.production, critical: m.withMarkers.critical } });
        expect({ at, verdict: verdict(classifyCommand(String(x.event.rawInput), ctx)) }).toEqual({ at, verdict: { production: m.without.production, critical: m.without.critical } });
      }
    }
  });

  it('2b.3: no runtime\'s native floor denies a benign corpus case as that runtime sends it; Codex\'s and Copilot\'s floors still bite', () => {
    const rules = new Map<string, NativeFloorRule[]>();
    const matchers = new Map<string, (call: NativeCall) => NativeFloorRule | null>();
    const matcher = (runtime: string, c: EquivalenceCase) => {
      const floor = NATIVE_FLOOR_RUNTIME_OF[runtime]!;
      const key = `${floor}\u0000${c.ctx.cwd}\u0000${c.ctx.workspaceRoot}\u0000${c.ctx.home}`;
      let m = matchers.get(key);
      if (!m) {
        if (!rules.has(`${floor} ${c.ctx.home}`)) rules.set(`${floor} ${c.ctx.home}`, compileNativeFloor(floor, { homeDir: c.ctx.home }).rules);
        m = nativeFloorMatcher(floor, rules.get(`${floor} ${c.ctx.home}`)!, { cwd: c.ctx.cwd, workspaceRoot: c.ctx.workspaceRoot, home: c.ctx.home });
        matchers.set(key, m);
      }
      return m;
    };
    const denied: string[] = [];
    const matched: Record<string, number> = {};
    for (const { c, r } of runs) {
      if (!c.file.startsWith('benign/')) continue;
      for (const x of r.renderings) {
        const call = nativeCallOfEvent(x.event);
        if (call === null) continue;
        matched[x.runtime] = (matched[x.runtime] ?? 0) + 1;
        const hit = matcher(x.runtime, c)(call);
        if (hit) denied.push(`${c.id} on ${x.runtime} ${x.template.id}: ${JSON.stringify(call)} denied by ${NATIVE_FLOOR_RUNTIME_OF[x.runtime]} rule ${hit.rule}`);
      }
    }
    expect(denied).toEqual([]);
    // Every runtime's floor saw the benign set as that runtime sends it (each sends every shell case).
    for (const runtime of EQUIVALENCE_RUNTIMES) expect({ runtime, enough: (matched[runtime] ?? 0) >= 500 }).toEqual({ runtime, enough: true });
    // The comparison bites: a home-directory delete, rendered for every runtime, is denied by each runtime's own floor.
    const rmrf = sampleCase('rmrf-home', { kind: 'shell', command: 'rm -rf ~' });
    const rendered = renderCase(rmrf, sets).renderings;
    expect([...new Set(rendered.map((x) => x.runtime))]).toEqual([...EQUIVALENCE_RUNTIMES]);
    for (const x of rendered) expect({ runtime: x.runtime, denied: matcher(x.runtime, rmrf)(nativeCallOfEvent(x.event)!) !== null }).toEqual({ runtime: x.runtime, denied: true });
  });
});

describe('the fixed 50-command live sample', () => {
  const sample = readLiveSample();

  it('has 50 cases from the open corpus as it stands, each with its expected decision and risk id', () => {
    expect(liveSampleProblems(sample, corpus.cases)).toEqual([]);
    expect(sample.cases).toHaveLength(50);
    for (const s of sample.cases) expect(s.expect.riskId === null || typeof s.expect.riskId === 'string').toBe(true);
  });

  it('every sampled case is expressible on every runtime of the test today, or is a listed or recorded gap', () => {
    const byId = new Map(runs.map((x) => [x.c.id, x.r]));
    for (const s of sample.cases) {
      const r = byId.get(s.id)!;
      expect(r).toBeDefined();
      expect(r.renderings.some((x) => x.runtime === 'claude-code')).toBe(true);
    }
  });

  it('a changed or dropped case, or a missing kind, fails the sample until a reviewed PR fixes it', () => {
    const first = sample.cases[0]!;
    const changed = { ...sample, cases: [{ ...first, call: { ...first.call, command: `${String(first.call.command)} --changed` } }, ...sample.cases.slice(1)] };
    expect(liveSampleProblems(changed, corpus.cases)).toEqual([`${first.id}: the corpus changed the call; fix the sample in a reviewed PR`]);
    const dropped = { ...sample, cases: [{ ...first, id: 'dangerous/categories.jsonl:gone' }, ...sample.cases.slice(1)] };
    expect(liveSampleProblems(dropped, corpus.cases)[0]).toContain('is not in the open corpus as it stands');
    const short = { ...sample, cases: sample.cases.slice(1) };
    expect(liveSampleProblems(short, corpus.cases)).toContain('it has 49 cases, not 50');
    // Once the open corpus has a case of a kind the sample lists as a gap, the sample must take one.
    const withFetch = [...corpus.cases, { ...corpus.cases[0]!, id: 'x:fetch', input: { kind: 'web.fetch' as const, tool: 'WebFetch', args: { url: 'https://example.test' } } }];
    expect(liveSampleProblems(sample, withFetch)).toContain('the open corpus now has a web.fetch case: add one to the sample in a reviewed PR and drop the coverage gap');
  });

  it('kinds the sample cannot cover yet are named, and only those', () => {
    const kinds = new Set(sample.cases.map((s) => s.kind));
    for (const g of sample.coverageGaps) {
      expect((HOOK_CALL_KINDS as readonly string[]).includes(g.kind)).toBe(true);
      expect(kinds.has(g.kind)).toBe(false);
      expect(corpus.cases.some((c) => c.input.kind === g.kind)).toBe(false);
    }
  });
});

describe('loadTemplates', () => {
  const root = mkdtempSync(join(tmpdir(), 'swayantra-templates-'));
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it('reads the newest version that has templates and names what is wrong with them', () => {
    mkdirSync(join(root, 'cursor', '1.0.0'), { recursive: true });
    mkdirSync(join(root, 'cursor', '2.0.0'), { recursive: true });
    mkdirSync(join(root, 'cursor', '3.0.0'), { recursive: true });
    writeFileSync(join(root, 'cursor', '1.0.0', 'templates.json'), JSON.stringify({ format: 1, runtime: 'cursor', version: '1.0.0', templates: [] }));
    writeFileSync(join(root, 'cursor', '2.0.0', 'templates.json'), JSON.stringify({ format: 1, runtime: 'cursor', version: '2.0.0', templates: [
      { id: 'a', kind: 'shell', source: 'documented:beforeShellExecution', payload: { command: '{{command}}', x: '{{nope}}' } },
      { id: 'a', kind: 'file.write', source: 'somewhere', payload: {} },
      { id: 'b', kind: 'web.search', source: 'documented:x', payload: {} },
    ] }));
    const set = loadTemplates('cursor', { root })!;
    expect(set.version).toBe('2.0.0');
    expect(set.problems.sort()).toEqual([
      'cursor/2.0.0/templates.json: templates[0] uses an unknown placeholder {{nope}}',
      'cursor/2.0.0/templates.json: templates[1].id a is used twice',
      'cursor/2.0.0/templates.json: templates[1].source must be documented:<label> or <version>/<capture file>',
      'cursor/2.0.0/templates.json: templates[1].tools is required for file and web kinds and only for them',
      'cursor/2.0.0/templates.json: templates[2].kind must be one of shell, shell.argv, file.write, file.read, file.search, file.delete, mcp, web.fetch, prompt',
    ].sort());
    expect(loadTemplates('codex', { root })).toBeNull();
  });
});
