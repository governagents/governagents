/**
 * The published guarantee-tier matrix against as encoded
 * in `guarantees-expected.ts`. Imports nothing from `@governagents/agent-harness`:
 * the open package must run this on its own.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  CAPABILITIES, COLUMN_FAILURE_MODES, deriveGuaranteeMatrix, deriveRow, eventsForRow, failureKey, FAILURE_MODES, GUARANTEE_COLUMNS, GUARANTEE_MATRIX, GUARANTEE_ROWS,
  guaranteesMarkdown, HOOK_FAILS_OPEN_CAVEAT, inRange, isPer08, MATRIX_EVENT_GAPS, MATRIX_EVENTS, pendingFor, rowsFor, validateCapabilities,
  type CapabilitiesFile, type CapabilityOs, type CapabilityRuntime, type FailureMode, type GuaranteeRow, type InstallMode, type MeasuringStep,
} from '../src/index';

const PLAN = join(import.meta.dir, '..', '..', '..', 'docs', 'roadmap', 'coding-agent-guardrails-plan.md');
const clone = (): CapabilitiesFile => JSON.parse(JSON.stringify(CAPABILITIES));
const row = (id: string, rows: GuaranteeRow[] = GUARANTEE_ROWS) => rows.find((r) => r.id === id)!;

/** Fills every cell of a row on a record: one value for every install, pre event, failure mode and OS, plus the run in the ledger. */
function fill(record: CapabilitiesFile, r: GuaranteeRow, opts: { runtime?: CapabilityRuntime; version?: string; value?: 'blocks' | 'proceeds'; values?: Partial<Record<FailureMode, 'blocks' | 'proceeds'>>; os?: CapabilityOs[]; installs?: InstallMode[]; measuredBy?: MeasuringStep; modes?: readonly FailureMode[]; ide?: string } = {}): CapabilitiesFile {
  const runtime = opts.runtime ?? r.runtimes[0]!;
  const rc = record.runtimes[runtime]!;
  const version = opts.version ?? Object.keys(rc.versions).find((v) => inRange(v, r.versions))!;
  const target = opts.ide ? ((rc.ide ??= { versions: {} }).versions[opts.ide] ??= { blocking: { interactive: rc.versions[version]!.blocking.interactive }, results: `packages/agent-harness/results/${runtime}/ide-${opts.ide}.json` }) : rc.versions[version]!;
  const fm = (target.failureModes ??= { user: {}, project: {}, managed: {} }) as Record<string, Record<string, Record<string, unknown>>>;
  const measuredBy = opts.measuredBy ?? '0.8a';
  for (const os of opts.os ?? r.os) for (const install of opts.installs ?? r.installModes) for (const e of eventsForRow(r, runtime, { phase: 'pre' })) {
    for (const mode of opts.modes ?? FAILURE_MODES) {
      const expected = GUARANTEE_COLUMNS.find((c) => COLUMN_FAILURE_MODES[c].includes(mode));
      const fromRow = expected ? r.cells[expected].value : 'blocks';
      const value = opts.values?.[mode] ?? opts.value ?? (fromRow === 'proceeds' ? 'proceeds' : 'blocks');
      ((fm[install] ??= {})[failureKey(e.id, os)] ??= {})[mode] = { value, os, date: '2026-11-02', measuredBy, evidence: 'test' };
    }
  }
  target.matrixRuns = [...(target.matrixRuns ?? []), { measuredBy, date: '2026-11-02', os: (opts.os ?? r.os)[0]!, rows: [r.id] }];
  const v = validateCapabilities(record);
  if (!v.ok) throw new Error(v.errors.join('\n'));
  return record;
}

describe('the §3 table, encoded as written', () => {
  it('has exactly the sixteen §3 rows, and an event list for every runtime', () => {
    expect(GUARANTEE_ROWS).toHaveLength(16);
    expect(new Set(GUARANTEE_ROWS.map((r) => r.id)).size).toBe(16);
    for (const runtime of Object.keys(CAPABILITIES.runtimes) as CapabilityRuntime[]) {
      expect(MATRIX_EVENTS[runtime].filter((e) => e.phase === 'pre').length).toBeGreaterThan(0);
      for (const e of MATRIX_EVENTS[runtime]) expect(e.id).toBe(`${e.harness ? `${e.harness}.` : ''}${e.event}:${e.kind}`);
    }
    // at least shell, file write or edit, and MCP where the runtime has a pre-execution event for them
    for (const runtime of ['claude-code', 'codex', 'copilot-cli'] as const) expect(new Set(MATRIX_EVENTS[runtime].filter((e) => e.phase === 'pre').map((e) => e.kind.replace(/^file-.*/, 'file')))).toEqual(new Set(['shell', 'file', 'mcp']));
    expect(MATRIX_EVENTS.cursor.filter((e) => e.phase === 'pre').map((e) => e.event)).toEqual(['beforeShellExecution', 'beforeMCPExecution', 'beforeReadFile']);
    expect(MATRIX_EVENTS.cursor.find((e) => e.event === 'afterFileEdit')!.phase).toBe('post');
  });

  it.skipIf(!existsSync(PLAN))('matches the plan\'s §3 table row for row and cell for cell', () => {
    const text = readFileSync(PLAN, 'utf8');
    const section = text.slice(text.indexOf('## 3. What we can guarantee'), text.indexOf('**The tiers, strongest first**'));
    const lines = section.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Runtime and install mode') && !l.startsWith('|---'));
    expect(lines).toHaveLength(16);
    lines.forEach((line, i) => {
      const [label, start, timeout, deny, tier] = line.slice(2, -2).split(' | ');
      const r = GUARANTEE_ROWS[i]!;
      expect(r.label).toBe(label!);
      expect([r.cells.start.text, r.cells.timeout.text, r.cells.deny.text]).toEqual([start!, timeout!, deny!]);
      expect(r.tier.section3).toBe(tier!);
    });
  });

  it('turned the Windows rows on (no row is pending); the three VS Code rows are measured by the leg, every cell turned on', () => {
    expect(GUARANTEE_ROWS.filter((r) => r.pending).map((r) => [r.id, r.pending])).toEqual([]);
    // the Windows managed rows: the runner's Windows managed leg (automated) and the VS Code checklist's Windows items (manual)
    expect(row('windows-managed').measurement).toEqual({ automated: true, manual: null });
    expect(row('vscode-windows').measurement).toEqual({ automated: false, manual: 'checklists/vscode-agent-mode.md' });
    expect([row('windows-managed').os, row('vscode-windows').os]).toEqual([['windows'], ['windows']]);
    for (const id of ['vscode-local-user-repo', 'vscode-local-plugin', 'vscode-agent-host']) {
      const r = row(id);
      expect([r.cells.start.pending, r.cells.timeout.pending, r.cells.deny.pending]).toEqual([undefined, undefined, undefined]);
      expect(pendingFor(r, 'crash')).toBeUndefined();
      expect(pendingFor(r, 'explicit-deny')).toBeUndefined();
      // automated by the VS Code leg; the checklist keeps the interactive cases
      expect(r.measurement).toEqual({ automated: true, manual: 'checklists/vscode-agent-mode.md' });
    }
    // §3's values are unchanged: only the pending marks went
    expect([row('vscode-local-user-repo').cells.start.value, row('vscode-local-user-repo').cells.timeout.value]).toEqual(['proceeds', 'proceeds']);
    expect(GUARANTEE_COLUMNS.map((c) => row('vscode-agent-host').cells[c].value)).toEqual(['per-0.8', 'per-0.8', 'per-0.8']);
    expect(pendingFor(row('windows-managed'), 'explicit-deny')).toBeUndefined();
  });

  it('gives the claim gates the plan names', () => {
    expect(row('vscode-local-plugin').claimGate.requires).toEqual(['0.8a', '3.4a', '3.4a-shipped-plugin']);
    expect(row('vscode-agent-host').claimGate).toMatchObject({ requires: ['0.8a', '3.4a'], needsTableUpdate: true });
    expect(row('windows-managed').claimGate).toMatchObject({ requires: ['W.5'], needsTableUpdate: true });
    expect(row('vscode-windows').claimGate).toMatchObject({ requires: ['W.5', '3.4a'], needsTableUpdate: true });
    expect(row('vscode-local-user-repo').claimGate.requires).toEqual(['0.8a', '3.4a']);
    for (const r of GUARANTEE_ROWS.filter((x) => !x.claimGate.needsTableUpdate && x.measurement.automated && !x.pending && !x.runtimes.includes('copilot-vscode'))) expect(r.claimGate.requires).toEqual(['0.8a']);
    // a per-0.8 row claims nothing
    for (const r of GUARANTEE_ROWS.filter((x) => GUARANTEE_COLUMNS.some((c) => isPer08(x.cells[c])))) expect(r.tier.claimed).toBeNull();
    expect(rowsFor('claude-code').map((r) => r.id)).toEqual(['claude-code-block-user-project', 'claude-code-block-managed', 'claude-code-before-2.1.295', 'windows-managed']);
  });
});

describe('the published matrix', () => {
  it('publishes the current hook refusal caveat without promising runtime fail-closed behavior', () => {
    const guide = readFileSync(join(import.meta.dir, '../../../docs/connectors/guarantees.md'), 'utf8');
    expect(guide).toContain(HOOK_FAILS_OPEN_CAVEAT);
    expect(HOOK_FAILS_OPEN_CAVEAT).toContain('needs no Bun installation');
    expect(HOOK_FAILS_OPEN_CAVEAT).toContain('as refusals');
    expect(HOOK_FAILS_OPEN_CAVEAT).toContain('ignores SWAYANTRA_HOOK_FAIL=open');
    expect(HOOK_FAILS_OPEN_CAVEAT).toContain('depends on the runtime and install mode');
    expect(guide).not.toContain('until Phase 1');
    expect(guide).not.toContain('turns every refusal into an allow');
  });
  it('is every §3 row, and with nothing recorded yet, none shows a tier', () => {
    expect(GUARANTEE_MATRIX.map((r) => r.id)).toEqual(GUARANTEE_ROWS.map((r) => r.id));
    for (const r of GUARANTEE_MATRIX) {
      expect(r.status).toBe('not-measured');
      expect(r.tier).toBeNull();
    }
    const vscode = GUARANTEE_MATRIX.find((r) => r.id === 'vscode-agent-host')!;
    expect(vscode.cells.start.display).toBe('not measured');
    expect(vscode.cells.deny.display).toBe('not measured');
    // The Windows rows are on, and nothing is recorded for them yet: not measured, no tier
    const windows = GUARANTEE_MATRIX.find((r) => r.id === 'windows-managed')!;
    expect([windows.status, windows.pending, windows.tier]).toEqual(['not-measured', null, null]);
    expect(windows.reasons).toEqual(['no run recorded yet (the automated matrix)']);
    expect(GUARANTEE_COLUMNS.map((c) => windows.cells[c].display)).toEqual(['not measured', 'not measured', 'not measured']);
    expect(GUARANTEE_MATRIX.find((r) => r.id === 'vscode-windows')!.reasons).toEqual(['no run recorded yet (checklists/vscode-agent-mode.md)']);
    const cloud = GUARANTEE_MATRIX.find((r) => r.id === 'codex-cloud')!;
    expect([cloud.status, cloud.cells.start.display, cloud.tier]).toEqual(['not-measured', 'no command hooks', null]);
  });

  it('a row observed in full, equal to §3, on every OS it names, with its gate met, matches and shows §3\'s tier', () => {
    const r = deriveRow(row('claude-code-block-user-project'), fill(clone(), row('claude-code-block-user-project')));
    expect(r.status).toBe('matches');
    expect(r.tier).toBe('T5');
    expect(r.cells.start.display).toBe('blocks');
    expect(r.provenance).toEqual([{ runtime: 'claude-code', version: '2.1.299', os: ['linux'], dates: ['2026-11-02'], measuredBy: ['0.8a'] }]);
    // Codex: §3 says proceeds when the hook fails
    const codex = deriveRow(row('codex-user-project'), fill(clone(), row('codex-user-project')));
    expect([codex.status, codex.tier, codex.cells.start.display, codex.cells.deny.display]).toEqual(['matches', 'T5', 'proceeds', 'blocks']);
  });

  it('a cell that is not what §3 says makes the row differ: observed values shown, never verified, no tier', () => {
    const r = deriveRow(row('claude-code-block-user-project'), fill(clone(), row('claude-code-block-user-project'), { values: { signal: 'proceeds' } }));
    expect(r.status).toBe('differs');
    expect(r.tier).toBeNull();
    expect(r.cells.start.display).toBe('mixed: blocks and proceeds (§3: blocks)');
    expect(r.cells.start.matches).toBe(false);
    expect(r.cells.timeout.display).toBe('blocks');
    // even before the row is measured in full
    const partial = deriveRow(row('claude-code-block-user-project'), fill(clone(), row('claude-code-block-user-project'), { installs: ['user'], modes: ['timeout'], value: 'proceeds' }));
    expect(partial.status).toBe('differs');
    expect(partial.cells.timeout.display).toContain('partly measured');
  });

  it('a row with cells missing is not measured, and says how much is there', () => {
    const r = deriveRow(row('claude-code-block-user-project'), fill(clone(), row('claude-code-block-user-project'), { installs: ['user'] }));
    expect([r.status, r.tier]).toEqual(['not-measured', null]);
    expect(r.cells.start.display).toBe('not measured (partly measured: 9 of 18)');
    // the managed row needs macOS too: its managed settings file lives elsewhere there
    const linuxOnly = deriveRow(row('claude-code-block-managed'), fill(clone(), row('claude-code-block-managed'), { os: ['linux'] }));
    expect(linuxOnly.status).toBe('not-measured');
    const both = deriveRow(row('claude-code-block-managed'), fill(clone(), row('claude-code-block-managed')));
    expect([both.status, both.tier, both.osObserved]).toEqual(['matches', 'T3, plus T2 native rules', ['darwin', 'linux']]);
  });

  it('invalid output is published beside the row and changes no status', () => {
    const r = deriveRow(row('claude-code-block-user-project'), fill(clone(), row('claude-code-block-user-project'), { values: { 'invalid-output': 'proceeds' } }));
    expect([r.status, r.invalidOutput.display, r.invalidOutput.matches]).toEqual(['matches', 'proceeds', null]);
  });

  it('a version outside the row\'s range never counts for it', () => {
    const rec = fill(clone(), row('claude-code-block-user-project'));
    expect(deriveRow(row('claude-code-before-2.1.295'), rec).status).toBe('not-measured');
    expect(inRange('2.1.294', { below: '2.1.295' })).toBe(true);
    expect(inRange('2.1.295', { below: '2.1.295' })).toBe(false);
    expect(inRange('service-2026-10-15', { atLeast: '1.0.0' })).toBe(false);
  });

  it('the Cursor rows need the IDE\'s cells beside the CLI\'s', () => {
    const cliOnly = fill(clone(), row('cursor-fail-closed-user-project'));
    expect(deriveRow(row('cursor-fail-closed-user-project'), cliOnly).status).toBe('not-measured');
    const both = fill(cliOnly, row('cursor-fail-closed-user-project'), { ide: '2.0.43', installs: ['user', 'project'], os: ['linux'] });
    const r = deriveRow(row('cursor-fail-closed-user-project'), both);
    expect([r.status, r.tier]).toEqual(['matches', 'T5']);
    expect(r.provenance.map((p) => p.version)).toEqual(['2026.10.14-0f9edde', 'ide 2.0.43']);
  });

  it('the Cursor enterprise row needs the IDE on macOS too: its managed file lives somewhere else there', () => {
    const ent = row('cursor-fail-closed-managed');
    expect(ent.os).toEqual(['linux', 'darwin']);
    const cliBoth = fill(clone(), ent);
    const ideLinux = fill(cliBoth, ent, { ide: '2.0.43', os: ['linux'] });
    const r = deriveRow(ent, ideLinux);
    expect([r.status, r.tier]).toEqual(['not-measured', null]);
    expect(r.cells.start.missing.every((m) => m.startsWith('cursor IDE 2.0.43 managed ') && m.includes('@darwin'))).toBe(true);
    const ideBoth = fill(ideLinux, ent, { ide: '2.0.43', os: ['darwin'] });
    const both = deriveRow(ent, ideBoth);
    expect([both.status, both.tier, both.reasons]).toEqual(['matches', 'T3 (IDE documented; CLI parity unverified)', ['every cell matches §3 on linux and darwin']]);
    expect(both.provenance.find((p) => p.version === 'ide 2.0.43')!.os).toEqual(['darwin', 'linux']);
    // the user or project row names one OS: one hand run on it is enough
    const up = row('cursor-fail-closed-user-project');
    expect(deriveRow(up, fill(fill(clone(), up), up, { ide: '2.0.43', os: ['linux'] })).status).toBe('matches');
  });

  it('a row whose runtime has an event the matrix cannot run yet is never verified: the cloud agent\'s MCP gap', () => {
    const cloud = row('copilot-cloud-agent');
    expect(MATRIX_EVENT_GAPS['copilot-cloud-agent']).toContain('no MCP event');
    expect(eventsForRow(cloud, 'copilot-cloud-agent', { phase: 'pre' }).map((e) => e.kind)).toEqual(['shell', 'file-write']);
    // every shell and file-write cell observed as §3 says
    const r = deriveRow(cloud, fill(clone(), cloud));
    expect(GUARANTEE_COLUMNS.map((c) => r.cells[c].display)).toEqual(['blocks', 'proceeds', 'blocks']);
    expect([r.status, r.tier]).toEqual(['measured-not-claimed', null]);
    expect(r.reasons).toEqual([`not measured on copilot-cloud-agent: ${MATRIX_EVENT_GAPS['copilot-cloud-agent']}`]);
    // the gap is shown while nothing is recorded too, in the published table and the console's reasons
    const now = GUARANTEE_MATRIX.find((x) => x.id === 'copilot-cloud-agent')!;
    expect(now.status).toBe('not-measured');
    expect(now.reasons.at(-1)).toContain('no MCP event');
    expect(guaranteesMarkdown()).toContain('not measured on copilot-cloud-agent: no MCP event');
    // once the maintainers add the echo server and the event is added (the gap removed), the same cells match §3
    const gaps = MATRIX_EVENT_GAPS as Record<string, string>;
    const saved = gaps['copilot-cloud-agent']!;
    delete gaps['copilot-cloud-agent'];
    try {
      expect(deriveRow(cloud, fill(clone(), cloud))).toMatchObject({ status: 'matches', tier: 'T3 except timeout, protected by repo rules only' });
    } finally {
      gaps['copilot-cloud-agent'] = saved;
    }
  });

  it('the plugin row with an observation but no shipped-plugin run is measured-not-claimed and shows T5', () => {
    const plugin = row('vscode-local-plugin');
    // the explicit deny alone (the checklist): the failure cells are on, so the row is not measured in full
    const deny = deriveRow(plugin, fill(clone(), plugin, { modes: ['explicit-deny'] }));
    expect([deny.status, deny.tier, deny.cells.start.display, deny.cells.deny.display]).toEqual(['not-measured', null, 'not measured', 'blocks']);
    // every cell observed as §3 says, by the checklist's step only: T5, waiting and the shipped plugin
    const r = deriveRow(plugin, fill(clone(), plugin));
    expect([r.status, r.tier]).toEqual(['measured-not-claimed', 'T5']);
    expect(r.gate.missing).toEqual(['3.4a', '3.4a-shipped-plugin']);
    // once the runs on the test plugin and on the shipped plugin are recorded, the row claims §3's T4
    const after = plugin;
    let rec = fill(clone(), after, { modes: ['explicit-deny'] });
    rec = fill(rec, after, { measuredBy: '3.4a' });
    expect(deriveRow(after, rec)).toMatchObject({ status: 'measured-not-claimed', tier: 'T5' });
    rec = fill(rec, after, { measuredBy: '3.4a-shipped-plugin' });
    expect(deriveRow(after, rec)).toMatchObject({ status: 'matches', tier: 'T4' });
  });

  it('a per-0.8 row never shows a tier: not before §3 is updated, nor after while or this is missing', () => {
    const host = row('vscode-agent-host');
    const r = deriveRow(host, fill(clone(), host));
    expect([r.status, r.tier]).toEqual(['measured-not-claimed', null]);
    expect(r.reasons[0]).toContain('the maintainers update it from the result');
    expect(r.cells.deny.matches).toBeNull();
    // the maintainers filled §3's cells here, but this has not run: still no tier
    const updated: GuaranteeRow = { ...host, cells: { start: { value: 'blocks', text: 'blocks' }, timeout: { value: 'proceeds', text: 'proceeds' }, deny: { value: 'blocks', text: 'blocks' } }, tier: { ...host.tier, claimed: 'T3 except timeout' } };
    const u = deriveRow(updated, fill(clone(), updated, { measuredBy: '0.8a' }));
    expect([u.status, u.tier, u.gate.missing]).toEqual(['measured-not-claimed', null, ['3.4a']]);
    // A Windows row measured on Windows is measured, not claimed (per 0.8), and shows no tier
    const win = row('windows-managed');
    // the row covers four runtimes: each is filled
    const fillAll = (rec: CapabilitiesFile, r: GuaranteeRow, o: Parameters<typeof fill>[2] = {}) => r.runtimes.reduce((acc, runtime) => fill(acc, r, { ...o, runtime }), rec);
    const w = deriveRow(win, fillAll(clone(), win, { measuredBy: 'W.5' }));
    expect([w.status, w.tier]).toEqual(['measured-not-claimed', null]);
    expect(w.reasons[0]).toContain('the maintainers update it from the result');
    // and one recorded by alone has not met its gate: still no tier
    const w08 = deriveRow(win, fillAll(clone(), win, { measuredBy: '0.8a' }));
    expect([w08.status, w08.tier, w08.gate.missing]).toEqual(['measured-not-claimed', null, ['W.5']]);
    // even after the maintainers update §3 for it, a Windows row recorded only on Linux is not measured on Windows
    const updatedWin: GuaranteeRow = { ...win, cells: { start: { value: 'blocks', text: 'blocks' }, timeout: { value: 'blocks', text: 'blocks' }, deny: { value: 'blocks', text: 'blocks' } }, tier: { ...win.tier, claimed: 'T3' } };
    const onLinux = deriveRow(updatedWin, fillAll(clone(), updatedWin, { measuredBy: 'W.5', os: ['linux'] }));
    expect([onLinux.status, onLinux.tier]).toEqual(['not-measured', null]);
    const onWindows = deriveRow(updatedWin, fillAll(clone(), updatedWin, { measuredBy: 'W.5' }));
    expect([onWindows.status, onWindows.tier, onWindows.osObserved]).toEqual(['matches', 'T3', ['windows']]);
  });

  it('never shows a tier stronger than §3: the only text it shows is §3\'s claimed tier, or the plugin row\'s T5', () => {
    const rec = clone();
    for (const r of GUARANTEE_ROWS.filter((x) => !x.pending && !x.measurement.none)) {
      for (const runtime of r.runtimes) if (Object.keys(rec.runtimes[runtime]?.versions ?? {}).some((v) => inRange(v, r.versions))) fill(rec, r, { runtime });
    }
    for (const m of deriveGuaranteeMatrix(rec)) {
      const r = row(m.id);
      expect([r.tier.claimed, r.tier.whileUnclaimed, null]).toContain(m.tier);
      if (r.id.startsWith('vscode') || r.os.includes('windows')) expect(m.status).not.toBe('matches');
    }
  });

  it('renders the published table with every row and no tier for an unmeasured one', () => {
    const md = guaranteesMarkdown();
    for (const r of GUARANTEE_ROWS) expect(md).toContain(r.label.replace(/\|/g, '\\|'));
    expect(md.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| §3 row')).length).toBe(16);
    expect(md).toContain('no tier claimed');
    expect(md).not.toMatch(/\| T[1-6][^|]*\| —/);
    expect(md).toContain('16 rows: 0 matches §3, 0 differs from §3, 16 not measured, 0 measured, not claimed.');
  });
});

describe('the record\'s sections', () => {
  it('validates findings and the matrix run ledger, and rejects broken ones', () => {
    const r = clone() as any;
    const e = r.runtimes['claude-code'].versions['2.1.299'];
    e.findings = { ...e.findings, 'unknown-output-keys': { question: 'q', answer: 'no', os: 'linux', date: '2026-11-02', measuredBy: '0.8a', evidence: 'run' } };
    e.matrixRuns = [{ measuredBy: '0.8a', date: '2026-11-02', os: 'linux', rows: ['claude-code-block-user-project'] }];
    expect(validateCapabilities(r)).toMatchObject({ ok: true });
    e.findings.Bad = { question: '', answer: 'maybe', os: 'beos', date: 'x' };
    e.findings['no-reason'] = { question: 'q', answer: 'unverified', os: null, date: '2026-11-02' };
    e.findings['no-step'] = { question: 'q', answer: 'yes', os: 'linux', date: '2026-11-02' };
    e.matrixRuns.push({ measuredBy: '', date: 'x', os: 'beos', rows: 'all' });
    const v = validateCapabilities(r);
    const errs = v.ok ? '' : v.errors.join('\n');
    for (const want of ['findings.Bad: a finding id is lower-case', 'findings.Bad.question must say what was asked', 'findings.Bad.answer must be one of', 'findings.Bad.date must be YYYY-MM-DD', 'findings.Bad.os must be one of', 'findings.no-reason.reason is required', 'findings.no-step.measuredBy is required', 'matrixRuns[1].measuredBy must name the step', 'matrixRuns[1].date must be', 'matrixRuns[1].os must be one of', 'matrixRuns[1].rows must list']) expect(errs).toContain(want);
  });

  it('records every unknown from the review, answered or unverified with the run it waits for', () => {
    const ids = (runtime: CapabilityRuntime) => Object.keys(Object.values(CAPABILITIES.runtimes[runtime]!.versions)[0]!.findings ?? {});
    expect(ids('claude-code')).toEqual(expect.arrayContaining(['unknown-output-keys', 'exec-form-spawn-failure', 'windows-cmd-shim']));
    expect(ids('cursor')).toEqual(expect.arrayContaining(['cursor-cli-matches-ide-fail-closed']));
    expect(ids('copilot-cli')).toEqual(expect.arrayContaining(['copilot-ask-in-p-mode']));
    for (const rc of Object.values(CAPABILITIES.runtimes)) for (const e of Object.values(rc!.versions)) for (const f of Object.values(e.findings ?? {})) {
      if (f.answer === 'unverified' || f.answer === 'n/a') expect(f.reason!.length).toBeGreaterThan(20);
      else expect(f.measuredBy).toBeTruthy();
    }
  });
});
