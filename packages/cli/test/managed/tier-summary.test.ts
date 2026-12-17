/**
 * The managed installer's tier summary: with a fixture `GUARANTEE_MATRIX`, a `matches` row observed
 * on this OS prints its tier; a `differs` row, a missing row, or a row observed only on another OS prints "expected,
 * unconfirmed" and no tier; golden summaries per runtime and version; Copilot CLI names no native floor without the
 * opt-in; and with the published matrix (nothing measured yet) no line names a tier.
 *
 * The VS Code lines (one per route, from `src/vscode/tier.ts`, the lookup doctor's `vscode-harness` check uses):
 * golden lines; the plugin route is T5 with "T4 expected, unconfirmed" until the plugin row is `matches` on this OS and
 * VS Code release line, then T4; the Agent Host is "expected, unconfirmed", or "routing does not apply" below 1.142; no
 * line prints T4 without a `matches` row on the shipped plugin.
 */
import { describe, expect, it } from 'bun:test';
import { GUARANTEE_MATRIX, MANAGED_INSTALL_CAVEAT, type GuaranteeMatrixRow } from '@governagents/connectors';
import { compileNativeFloor } from '@governagents/policy/floors';
import { capabilityOs, CODEX_WINDOWS_USER_INSTALL, COPILOT_WINDOWS_NO_FLOOR, copilotFloorWritten, EXPECTED_UNCONFIRMED, MEASURED_NOT_CLAIMED, tierRank, tierSummary, tierSummaryLines, type TierSummaryRuntime } from '../../src/managed/tier-summary';

const fixture = (over: Record<string, Partial<GuaranteeMatrixRow> | null>): GuaranteeMatrixRow[] =>
  GUARANTEE_MATRIX.flatMap((r) => (over[r.id] === null ? [] : [{ ...r, ...(over[r.id] ?? {}) }]));

/** The §3 tiers the matrix is expected to record, as if measured (the phase file's fixture rows). */
const MEASURED = fixture({
  'claude-code-block-managed': { status: 'matches', tier: 'T3, plus T2 native rules', osObserved: ['darwin', 'linux'] },
  'claude-code-before-2.1.295': { status: 'matches', tier: 'T4 if managed, otherwise T5', osObserved: ['darwin', 'linux'] },
  'cursor-fail-closed-managed': { status: 'matches', tier: 'T3 (IDE documented; CLI parity unverified)', osObserved: ['darwin', 'linux'] },
  'codex-managed': { status: 'matches', tier: 'T4, plus T2 native rules', osObserved: ['linux'] },
  'copilot-cli-policy-d': { status: 'matches', tier: 'T3 except timeout', osObserved: ['linux'] },
});

const ALL: TierSummaryRuntime[] = [
  { runtime: 'claude-code', version: '2.1.300' },
  { runtime: 'cursor', version: '3.24.0' },
  { runtime: 'codex', version: '0.162.1' },
  { runtime: 'copilot-cli', version: '1.0.97', floorWritten: false },
  { runtime: 'copilot-vscode', version: '1.142.0' },
];

const TIER = /\bT[1-6]\b/;
/** A tier named only as "expected, unconfirmed" is not a claim: taken out before a test looks for one. */
const claims = (text: string) => text.replace(/\bT[1-6] expected, unconfirmed\b/g, '');
const LOCAL = 'local workspaces only: Dev Containers, SSH, WSL and Tunnel hosts are not covered';
const DOCTOR = 'governagents doctor checks the runtime evidence after the first VS Code session';
const PLUGIN_ROW = '"VS Code Local harness with the force-enabled Govern Agents plugin (5.10)"';
/** The plugin row as the run on the shipped plugin would leave it: matches, observed on Linux with VS Code 1.142.0. */
const PLUGIN_MEASURED = fixture({
  'vscode-local-plugin': { status: 'matches', tier: 'T4', osObserved: ['linux'], provenance: [{ runtime: 'copilot-vscode', version: '1.142.0', os: ['linux'], dates: ['2026-11-02'], measuredBy: ['3.4a-shipped-plugin'] }] },
});

describe('the managed tier summary', () => {
  it('golden, Linux, every row measured: each runtime\'s tier; Copilot CLI without the opt-in names no native floor; VS Code\'s plugin line (its row unmeasured here)', () => {
    const s = tierSummary({ platform: 'linux', runtimes: ALL, matrix: MEASURED });
    expect(s.lines.map((l) => l.text)).toEqual([
      'Claude Code 2.1.300: T3, plus T2 native rules (measured by the guarantee matrix on Linux)',
      'Grok Build (Cursor) 3.24.0: T3 (IDE documented; CLI parity unverified) (measured by the guarantee matrix on Linux)',
      'ChatGPT (Codex) 0.162.1: T4, plus T2 native rules (measured by the guarantee matrix on Linux)',
      'Copilot CLI 1.0.97: T3 except timeout (measured by the guarantee matrix on Linux); no native floor: the workspace has not opted into Copilot coverage',
      `VS Code 1.142.0, Local harness with the force-enabled Govern Agents plugin: T5, with T4 expected, unconfirmed (the guarantee matrix has not measured ${PLUGIN_ROW} yet); ${LOCAL}; ${DOCTOR}`,
    ]);
    expect(s.lines.map((l) => l.rowId)).toEqual(['claude-code-block-managed', 'cursor-fail-closed-managed', 'codex-managed', 'copilot-cli-policy-d', 'vscode-local-plugin']);
    expect(s.lines.find((l) => l.runtime === 'copilot-cli')!.text).not.toContain('T2');
    expect(tierSummaryLines(s).at(-1)).toBe(MANAGED_INSTALL_CAVEAT);
  });

  it('golden, macOS: a row observed only on Linux prints "expected, unconfirmed" and no tier', () => {
    const s = tierSummary({ platform: 'darwin', runtimes: ALL, matrix: MEASURED });
    const codex = s.lines.find((l) => l.runtime === 'codex')!;
    expect(codex).toMatchObject({ status: 'other-os', tier: null });
    expect(codex.text).toBe('ChatGPT (Codex) 0.162.1: expected, unconfirmed ("Codex, managed hooks in `requirements.toml`" was measured on Linux, not on macOS)');
    expect(s.lines.find((l) => l.runtime === 'claude-code')!.tier).toBe('T3, plus T2 native rules');
    for (const l of s.lines.filter((x) => x.tier === null && x.runtime !== 'copilot-vscode')) expect(l.text.replace(/"[^"]*"/g, '')).not.toMatch(TIER);
  });

  it('Claude Code before v2.1.295 falls in its own row; with no version, the installer names no tier', () => {
    const older = tierSummary({ platform: 'linux', runtimes: [{ runtime: 'claude-code', version: '2.1.200' }], matrix: MEASURED }).lines[0]!;
    expect(older).toMatchObject({ rowId: 'claude-code-before-2.1.295', tier: 'T4 if managed, otherwise T5' });
    const unknown = tierSummary({ platform: 'linux', runtimes: [{ runtime: 'claude-code', version: null }], matrix: MEASURED }).lines[0]!;
    expect(unknown).toMatchObject({ status: 'version-unknown', tier: null, rowId: null });
    expect(unknown.text).toStartWith(`Claude Code: ${EXPECTED_UNCONFIRMED} (`);
    expect(unknown.text).not.toMatch(TIER);
  });

  it('a differs row and a missing row print "expected, unconfirmed" and no tier', () => {
    const m = fixture({ 'codex-managed': { status: 'differs', tier: null, osObserved: ['linux'] }, 'cursor-fail-closed-managed': null });
    const s = tierSummary({ platform: 'linux', runtimes: ALL, matrix: m });
    expect(s.lines.find((l) => l.runtime === 'codex')).toMatchObject({ status: 'differs', tier: null });
    expect(s.lines.find((l) => l.runtime === 'cursor')).toMatchObject({ status: 'no-row', tier: null });
    for (const r of ['codex', 'cursor']) expect(s.lines.find((l) => l.runtime === r)!.text).toContain(EXPECTED_UNCONFIRMED);
  });

  it('Copilot CLI with the opt-in: the native floor is written, "expected, unconfirmed" (no matrix row measures it)', () => {
    const l = tierSummary({ platform: 'linux', runtimes: [{ runtime: 'copilot-cli', version: '1.0.97', floorWritten: true }], matrix: MEASURED }).lines[0]!;
    expect(l.tier).toBe('T3 except timeout');
    expect(l.text).toBe(`Copilot CLI 1.0.97: T3 except timeout (measured by the guarantee matrix on Linux); its native floor (the Copilot coverage opt-in) is written, ${EXPECTED_UNCONFIRMED}: no row of the guarantee matrix measures it`);
  });

  it('a Claude Code that needs the admin step is not covered, so no tier; Windows uses only the Windows row (not measured)', () => {
    expect(tierSummary({ platform: 'linux', runtimes: [{ runtime: 'claude-code', version: '2.1.300', covered: false }], matrix: MEASURED }).lines[0]).toMatchObject({ status: 'not-covered', tier: null });
    const win = tierSummary({ platform: 'win32', runtimes: ALL, matrix: MEASURED });
    expect(win.os).toBe('windows');
    for (const l of win.lines.filter((x) => x.runtime !== 'copilot-vscode')) expect(l).toMatchObject({ rowId: 'windows-managed', tier: null, status: 'not-measured' });
    // VS Code on Windows only from the Windows row, and no T5 line there.
    expect(win.lines.find((l) => l.runtime === 'copilot-vscode')).toMatchObject({ rowId: 'vscode-windows', tier: null, status: 'not-measured' });
    expect(win.lines.find((l) => l.runtime === 'copilot-vscode')!.text).not.toMatch(TIER);
  });

  it('with the published matrix (no row measured yet), every line is "expected, unconfirmed" and none names a tier', () => {
    const s = tierSummary({ platform: 'linux', runtimes: ALL.map((r) => ({ ...r, floorWritten: true })) });
    expect(s.lines).toHaveLength(5);
    for (const l of s.lines) {
      expect(l.tier).toBeNull();
      expect(l.text).toContain(EXPECTED_UNCONFIRMED);
      expect(claims(l.text)).not.toMatch(/\bT[1-4]\b/);
    }
    expect(capabilityOs('darwin')).toBe('darwin');
  });

  it('copilotFloorWritten: only a managed-settings file holding every compiled rule', () => {
    const rules = compileNativeFloor('copilot').rules.map((r) => r.rule);
    const read = (text: string | null) => (p: string) => (p === '/etc/github-copilot/managed-settings.json' ? text : null);
    expect(copilotFloorWritten(read(JSON.stringify({ permissions: { deny: rules } })), 'linux')).toBe(true);
    expect(copilotFloorWritten(read(JSON.stringify({ permissions: { deny: rules.slice(1) } })), 'linux')).toBe(false);
    expect(copilotFloorWritten(read(null), 'linux')).toBe(false);
    expect(copilotFloorWritten(read('{'), 'linux')).toBe(false);
  });
});

describe('the VS Code lines', () => {
  const vscode = (over: Partial<TierSummaryRuntime> = {}, platform = 'linux', matrix?: GuaranteeMatrixRow[]) =>
    tierSummary({ platform, runtimes: [{ runtime: 'copilot-vscode', version: '1.142.0', ...over }], ...(matrix ? { matrix } : {}) }).lines;

  it('golden, the published matrix: a user or repo install is T5; the plugin T5 with T4 expected, unconfirmed; the Agent Host expected, unconfirmed; local workspaces only', () => {
    const lines = vscode({ vscodeRoutes: ['user-repo', 'plugin', 'agent-host'] });
    expect(lines.map((l) => [l.route, l.rowId, l.tier, l.text])).toEqual([
      ['user-repo', 'vscode-local-user-repo', 'T5', `VS Code 1.142.0, Local harness, user or repo install: T5 (best effort: the Local harness lets a call proceed when the hook cannot start, crashes or times out); ${LOCAL}`],
      ['plugin', 'vscode-local-plugin', null, `VS Code 1.142.0, Local harness with the force-enabled Govern Agents plugin: T5, with T4 expected, unconfirmed (the guarantee matrix has not measured ${PLUGIN_ROW} yet); ${LOCAL}; ${DOCTOR}`],
      ['agent-host', 'vscode-agent-host', null, `VS Code 1.142.0, Copilot Agent Host (the Copilot coverage opt-in): expected, unconfirmed (the guarantee matrix has not measured "VS Code 1.142+ on the Copilot Agent Host, managed (5.10), local workspaces only" yet); ${LOCAL}; ${DOCTOR}`],
    ]);
    // the default route is the plugin's (every managed install with VS Code lays it down)
    expect(vscode().map((l) => l.route)).toEqual(['plugin']);
  });

  it('the Agent Host below 1.142: routing does not apply; with no version: expected, unconfirmed', () => {
    const [plugin, host] = vscode({ version: '1.141.2', vscodeRoutes: ['plugin', 'agent-host'] });
    expect(plugin!.text).toStartWith('VS Code 1.141.2, Local harness with the force-enabled Govern Agents plugin: T5, with T4 expected, unconfirmed');
    expect(host).toMatchObject({ status: 'not-applicable', tier: null });
    expect(host!.text).toBe('VS Code 1.141.2, Copilot Agent Host (the Copilot coverage opt-in): routing does not apply on this version (the Agent Host routing applies from VS Code 1.142.0; this is VS Code 1.141.2); the Copilot managed-settings file still serves Copilot CLI');
    const unknown = vscode({ version: null, vscodeRoutes: ['agent-host'] })[0]!;
    expect(unknown).toMatchObject({ status: 'version-unknown', tier: null });
    expect(unknown.text).toStartWith('VS Code, Copilot Agent Host (the Copilot coverage opt-in): expected, unconfirmed (the installed VS Code version is not known');
  });

  it('a matches plugin row on this OS and VS Code release line: T4; another OS, another release line or an unknown version: T5 with T4 expected, unconfirmed', () => {
    const measured = vscode({ version: '1.142.3' }, 'linux', PLUGIN_MEASURED)[0]!;
    expect(measured).toMatchObject({ status: 'matches', tier: 'T4', rowId: 'vscode-local-plugin' });
    expect(measured.text).toBe(`VS Code 1.142.3, Local harness with the force-enabled Govern Agents plugin: T4 (measured by the guarantee matrix on Linux for VS Code 1.142.0); ${LOCAL}; ${DOCTOR}`);
    const other = [vscode({}, 'darwin', PLUGIN_MEASURED)[0]!, vscode({ version: '1.143.0' }, 'linux', PLUGIN_MEASURED)[0]!, vscode({ version: null }, 'linux', PLUGIN_MEASURED)[0]!];
    expect(other.map((l) => l.status)).toEqual(['other-os', 'other-version', 'version-unknown']);
    for (const l of other) {
      expect(l.tier).toBeNull();
      expect(l.text).toContain('T5, with T4 expected, unconfirmed');
      expect(claims(l.text)).not.toMatch(/\bT[1-4]\b/);
    }
  });

  it('no line prints T4 without a matches row on the shipped plugin (differs, measured-not-claimed, not measured, missing)', () => {
    const states: Array<Partial<GuaranteeMatrixRow> | null> = [
      { status: 'differs', tier: null, osObserved: ['linux'] },
      { status: 'measured-not-claimed', tier: 'T5', osObserved: ['linux'], gate: { requires: ['0.8a', '3.4a', '3.4a-shipped-plugin'], met: ['0.8a', '3.4a'], missing: ['3.4a-shipped-plugin'], needsTableUpdate: false, tableUpdated: true } },
      { status: 'not-measured', tier: null },
      null,
    ];
    for (const st of states) {
      for (const platform of ['linux', 'darwin', 'win32']) {
        for (const l of vscode({ vscodeRoutes: ['user-repo', 'plugin', 'agent-host'] }, platform, fixture({ 'vscode-local-plugin': st, 'vscode-agent-host': st, 'vscode-windows': st }))) {
          expect(l.tier === null || l.tier === 'T5').toBe(true);
          expect(claims(l.text)).not.toMatch(/\bT[1-4]\b/);
        }
      }
    }
  });
});

describe('the managed tier summary on Windows', () => {
  const RUNTIMES: TierSummaryRuntime[] = [
    { runtime: 'claude-code', version: '2.1.300' },
    { runtime: 'cursor', version: '3.24.0' },
    { runtime: 'codex', version: '0.162.1' },
    { runtime: 'copilot-cli', version: '1.0.97' },
  ];
  const WIN_ROW = '"Claude Code, Cursor, Codex and Copilot CLI on Windows, managed install"';

  it('with no recorded row every runtime says "expected, unconfirmed"; Copilot CLI says policy.d hooks, no T2 floor', () => {
    const s = tierSummary({ platform: 'win32', runtimes: RUNTIMES });
    expect(s.os).toBe('windows');
    for (const l of s.lines) expect(l).toMatchObject({ rowId: 'windows-managed', status: 'not-measured', tier: null });
    for (const l of s.lines) expect(l.text).toContain(EXPECTED_UNCONFIRMED);
    expect(s.lines.find((l) => l.runtime === 'copilot-cli')!.text).toBe(`Copilot CLI 1.0.97: ${EXPECTED_UNCONFIRMED} (the guarantee matrix has not measured ${WIN_ROW} yet); ${COPILOT_WINDOWS_NO_FLOOR}`);
    // Even with the Copilot coverage opt-in no floor is said to be written on Windows.
    expect(tierSummary({ platform: 'win32', runtimes: [{ runtime: 'copilot-cli', version: '1.0.97', floorWritten: true }] }).lines[0]!.text).toContain('no T2 floor');
  });

  it('a recorded per-0.8 row without a section 3 update (measured-not-claimed) prints no tier and says "measured, not claimed"', () => {
    const matrix = fixture({ 'windows-managed': { status: 'measured-not-claimed', tier: null, osObserved: ['windows'] } });
    const s = tierSummary({ platform: 'win32', runtimes: RUNTIMES, matrix });
    for (const l of s.lines) {
      expect(l).toMatchObject({ status: 'measured-not-claimed', tier: null });
      expect(l.text).toContain(MEASURED_NOT_CLAIMED);
      // "no T2 floor" names a floor Copilot CLI does not have on Windows, not a tier.
      expect(claims(l.text).replace('no T2 floor', '')).not.toMatch(TIER);
    }
  });

  it('a matches row observed on Windows prints its tier, never above section 3\'s managed row for that runtime; one observed only elsewhere prints none', () => {
    // As if the maintainers updated section 3 to T3 for the Windows row.
    const t3 = tierSummary({ platform: 'win32', runtimes: RUNTIMES, matrix: fixture({ 'windows-managed': { status: 'matches', tier: 'T3', osObserved: ['windows'] } }) });
    expect(t3.lines.find((l) => l.runtime === 'claude-code')).toMatchObject({ status: 'matches', tier: 'T3', text: 'Claude Code 2.1.300: T3 (measured by the guarantee matrix on Windows)' });
    // Codex's managed row in section 3 is T4: a Windows T3 is capped at it.
    expect(t3.lines.find((l) => l.runtime === 'codex')).toMatchObject({ status: 'matches', tier: 'T4, plus T2 native rules' });
    expect(t3.lines.find((l) => l.runtime === 'codex')!.text).toContain('capped at §3\'s managed row for ChatGPT (Codex)');
    // A stronger Windows tier than Claude Code's managed row (T3) is capped too.
    const t2 = tierSummary({ platform: 'win32', runtimes: [{ runtime: 'claude-code', version: '2.1.300' }], matrix: fixture({ 'windows-managed': { status: 'matches', tier: 'T2', osObserved: ['windows'] } }) });
    expect(t2.lines[0]!.tier).toBe('T3, plus T2 native rules');
    // Observed only on Linux or macOS: no Windows tier.
    const other = tierSummary({ platform: 'win32', runtimes: RUNTIMES, matrix: fixture({ 'windows-managed': { status: 'matches', tier: 'T3', osObserved: ['linux'] } }) });
    for (const l of other.lines) expect(l).toMatchObject({ status: 'other-os', tier: null });
    // The POSIX rows never stand for Windows: measured on Linux, still no Windows tier.
    for (const l of tierSummary({ platform: 'win32', runtimes: RUNTIMES, matrix: MEASURED }).lines) expect(l.tier).toBeNull();
  });

  it('Codex with no machine-wide location is a user install (T5), its hooks written by governagents init', () => {
    const s = tierSummary({ platform: 'win32', runtimes: [{ runtime: 'codex', version: null, windowsUserInstall: true }] });
    expect(s.lines[0]).toMatchObject({ status: 'user-install', tier: 'T5', text: `ChatGPT (Codex): ${CODEX_WINDOWS_USER_INSTALL}` });
    // Off Windows the flag means nothing.
    expect(tierSummary({ platform: 'linux', runtimes: [{ runtime: 'codex', version: '0.162.1', windowsUserInstall: true }], matrix: MEASURED }).lines[0]!.tier).toBe('T4, plus T2 native rules');
  });

  it('tierRank reads the first tier number', () => {
    expect([tierRank('T3, plus T2 native rules'), tierRank('T4 if managed, otherwise T5'), tierRank('per 0.8'), tierRank(null)]).toEqual([3, 4, null, null]);
  });
});
