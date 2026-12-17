/**
 * The surface matrix: the twelve rows with §3's tiers,
 * the claim rule for tiers that wait on a measurement (the claim gate, the status), the
 * Windows rows, the Codex trust gate, the docs table and the verification refs. Imports nothing
 * from `@governagents/agent-harness`: the open package must run this on its own.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  CAPABILITIES, CAPABILITY_RUNTIMES, COLUMN_FAILURE_MODES, COPILOT_CLI_NO_FLOOR_QUALIFIER, codexHookTrustConfirmed, deriveGuaranteeMatrix, deriveSurfaces, deriveSurfaceTier, eventsForRow, failureKey,
  FAILURE_MODES, GUARANTEE_COLUMNS, GUARANTEE_MATRIX, GUARANTEE_ROWS, GUARANTEE_STATUSES, HOOK_ADAPTER_RUNTIMES, inRange, observedCellsText, PENDING_TRUST_TEXT,
  SURFACE_INSTALL_MODES, SURFACE_MATRIX, SURFACE_STATUSES, SURFACE_VERIFICATION_KINDS, SURFACES, SURFACES_DOC_BEGIN, SURFACES_DOC_END, SURFACES_INSTALL_NOTE,
  surfacesMarkdown, surfaceTierText, withSurfacesTable, DOCUMENTED_ONLY_TEXT, LIVE_NOT_RUN_TEXT, SURFACE_VERIFICATION_LABELS, verificationShownFor,
  CODEX_WINDOWS_QUALIFIER, COPILOT_CLI_WINDOWS_QUALIFIER, VSCODE_WINDOWS_QUALIFIER, WINDOWS_NOT_CLAIMED_TEXT,
  type CapabilitiesFile, type CapabilityRuntime, type FailureMode, type GuaranteeMatrixRow, type GuaranteeRow, type GuaranteeStatus, type MeasuringStep, type Surface, type SurfaceTierView,
} from '../src/index';
import { main as surfacesDocs } from '../scripts/surfaces-docs';

const ROOT = join(import.meta.dir, '..', '..', '..');
const PLAN = join(ROOT, 'docs', 'roadmap', 'coding-agent-guardrails-plan.md');
const README = join(ROOT, 'docs', 'connectors', 'README.md');
/** The monorepo (not the filtered OSS repository): every verification ref must exist there. */
const MONOREPO = existsSync(join(ROOT, 'packages', 'agent-harness'));

const clone = (): CapabilitiesFile => JSON.parse(JSON.stringify(CAPABILITIES));
const grow = (id: string) => GUARANTEE_ROWS.find((r) => r.id === id)!;
const surface = (id: string, surfaces: Surface[] = SURFACES) => surfaces.find((s) => s.id === id)!;
const landed = (s: Surface): Surface => ({ ...s, landed: true, landsIn: undefined });
/** The committed matrix with one row's status (and tier) replaced, or the row removed. */
const withStatus = (id: string, status: GuaranteeStatus | 'missing', tier: string | null = null): GuaranteeMatrixRow[] =>
  status === 'missing' ? GUARANTEE_MATRIX.filter((r) => r.id !== id) : GUARANTEE_MATRIX.map((r) => (r.id === id ? { ...r, status, tier } : r));
const tierOf = (s: Surface, row: string, matrix: GuaranteeMatrixRow[] = GUARANTEE_MATRIX, rows: GuaranteeRow[] = GUARANTEE_ROWS): SurfaceTierView => deriveSurfaceTier(s, s.tiers.find((x) => x.row === row)!, matrix, rows);

/** Fills a §3 row's cells on a record, as the runner would (the same shape `guarantees.test.ts` uses). */
function fill(record: CapabilitiesFile, r: GuaranteeRow, opts: { values?: Partial<Record<FailureMode, 'blocks' | 'proceeds'>>; measuredBy?: MeasuringStep; modes?: readonly FailureMode[]; runtime?: CapabilityRuntime } = {}): CapabilitiesFile {
  const runtime = opts.runtime ?? r.runtimes[0]!;
  const rc = record.runtimes[runtime]!;
  const version = Object.keys(rc.versions).find((v) => inRange(v, r.versions))!;
  const target = rc.versions[version]!;
  const fm = (target.failureModes ??= { user: {}, project: {}, managed: {} }) as Record<string, Record<string, Record<string, unknown>>>;
  const measuredBy = opts.measuredBy ?? '0.8a';
  for (const os of r.os) for (const install of r.installModes) for (const e of eventsForRow(r, runtime, { phase: 'pre' })) {
    for (const mode of opts.modes ?? FAILURE_MODES) {
      const col = GUARANTEE_COLUMNS.find((c) => COLUMN_FAILURE_MODES[c].includes(mode));
      const value = opts.values?.[mode] ?? (col && r.cells[col].value === 'proceeds' ? 'proceeds' : 'blocks');
      ((fm[install] ??= {})[failureKey(e.id, os)] ??= {})[mode] = { value, os, date: '2026-11-02', measuredBy, evidence: 'test' };
    }
  }
  target.matrixRuns = [...(target.matrixRuns ?? []), { measuredBy, date: '2026-11-02', os: r.os[0]!, rows: [r.id] }];
  return record;
}

/** The plan's surface matrix (3.1) as written: [surface, status, how]. */
function planSurfaceRows(): string[][] {
  const text = readFileSync(PLAN, 'utf8');
  const section = text.slice(text.indexOf('- **Surface matrix**'), text.indexOf('- **MCP from coding agents.**'));
  return section.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Surface |')).map((l) => l.slice(2, -2).split(' | '));
}

/** The plan's §3 table as written: label → tier. */
function planSection3Tiers(): Map<string, string> {
  const text = readFileSync(PLAN, 'utf8');
  const section = text.slice(text.indexOf('## 3. What we can guarantee'), text.indexOf('**The tiers, strongest first**'));
  const rows = section.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Runtime and install mode')).map((l) => l.slice(2, -2).split(' | '));
  return new Map(rows.map((c) => [c[0]!, c[4]!]));
}

/** Each runtime's hook surface: the row an adapter step lands together with its runtime. */
const HOOK_SURFACE: Record<CapabilityRuntime, string> = {
  'claude-code': 'claude-code-cli-ide', cursor: 'cursor-ide-cli', codex: 'codex-cli', 'copilot-cli': 'copilot-cli', 'copilot-vscode': 'vscode-local', 'copilot-cloud-agent': 'copilot-cloud-agent',
};

describe('SURFACES: the plan\'s matrix (3.1)', () => {
  it('has the twelve rows, each well formed', () => {
    expect(SURFACES).toHaveLength(12);
    expect(new Set(SURFACES.map((s) => s.id)).size).toBe(12);
    for (const s of SURFACES) {
      expect(SURFACE_STATUSES).toContain(s.status);
      expect(SURFACE_VERIFICATION_KINDS).toContain(s.verification.kind);
      if (s.runtime) expect(CAPABILITY_RUNTIMES).toContain(s.runtime);
      for (const tier of s.tiers) for (const m of tier.modes) expect(SURFACE_INSTALL_MODES).toContain(m);
      // a ref names what verifies the row, and `none` names nothing
      expect(s.verification.kind === 'none').toBe(s.verification.refs.length === 0);
      expect(s.verification.note.length).toBeGreaterThan(20);
      // a row that has not landed names the step that lands it, unless it is unsupported
      if (!s.landed && s.status !== 'unsupported') expect(s.landsIn).toMatch(/^\d\.\d+[a-z]?\d?$/);
      if (s.landed) expect(s.landsIn).toBeUndefined();
    }
    // every coding-agent runtime has a surface
    for (const rt of CAPABILITY_RUNTIMES) expect(SURFACES.some((s) => s.runtime === rt)).toBe(true);
  });

  it('the statuses equal the plan\'s matrix', () => {
    expect(SURFACES.map((s) => [s.surface, s.status, s.statusText])).toEqual([
      ['Claude Code CLI and IDE extensions', 'supported', 'supported'],
      ['Claude Code on the web, `claude-code-action` in CI', 'limited', 'limited'],
      ['Cursor IDE and CLI', 'supported', 'supported'],
      ['Cursor cloud and background agents', 'limited', 'limited'],
      ['Codex CLI', 'supported', 'supported'],
      ['Codex IDE extension and desktop app', 'supported', 'supported after the trust step is verified'],
      ['Codex cloud', 'limited', 'limited'],
      ['Copilot CLI', 'supported', 'supported'],
      ['VS Code agent mode, Local harness', 'supported', 'supported'],
      ['VS Code agent mode, Copilot Agent Host (1.142+)', 'limited', 'limited; its status and tier come from what measure'],
      ['Copilot cloud agent (and Agent HQ Claude or Codex)', 'supported', 'supported'],
      ['Copilot in JetBrains, Visual Studio and Xcode', 'unsupported', 'unsupported at launch'],
    ]);
    // the badge is the first word of the plan's cell
    for (const s of SURFACES) expect(s.statusText.startsWith(s.status)).toBe(true);
  });

  it.skipIf(!existsSync(PLAN))('matches the plan\'s surface matrix row for row: surface, status and how, verbatim', () => {
    const rows = planSurfaceRows();
    expect(rows).toHaveLength(12);
    expect(rows.map(([surfaceText, status, how]) => ({ surfaceText, status, how }))).toEqual(SURFACES.map((s) => ({ surfaceText: s.surface, status: s.statusText, how: s.how })));
  });

  it('the tiers equal the §3 rows, verbatim, for the install modes each row covers', () => {
    for (const s of SURFACES) for (const tier of s.tiers) {
      const g = grow(tier.row);
      expect(g).toBeDefined();
      expect(tier.section3).toBe(g.tier.section3);
      // the §3 row is about this surface's runtime, and covers the tier's install modes
      expect(g.runtimes).toContain(s.runtime!);
      for (const m of tier.modes) {
        if (m === 'windows-managed') expect(g.os.includes('windows') && g.installModes.includes('managed')).toBe(true);
        else if (m === 'cloud') expect(g.installModes).toEqual([]);
        else expect(g.installModes).toContain(m);
      }
      if (!tier.modes.includes('windows-managed')) expect(g.os).not.toContain('windows');
    }
    const tiers = (id: string) => surface(id).tiers.map((x) => [x.modes.join('+'), x.section3]);
    // the spec's examples, as §3 words them
    expect(tiers('codex-cli')).toEqual([['user+project', 'T5'], ['managed', 'T4, plus T2 native rules'], ['windows-managed', 'per 0.8; each runtime\'s tier is measured on Windows before it is claimed']]);
    expect(tiers('copilot-cli').slice(0, 2)).toEqual([['user+project', 'T5'], ['managed', 'T3 except timeout']]);
    expect(tiers('copilot-cloud-agent')).toEqual([['project', 'T3 except timeout, protected by repo rules only']]);
    expect(tiers('codex-cloud')).toEqual([['cloud', 'T6, plus T1 for network through egress']]);
    expect(tiers('vscode-local')).toEqual([
      ['user+project', 'T5'],
      ['managed', 'T4 once measured on the shipped plugin; T5 until then'],
      ['windows-managed', 'per 0.8; nothing claimed until measured'],
    ]);
    expect(tiers('vscode-agent-host')).toEqual([['managed', 'per 0.8; nothing claimed until measured']]);
    expect(tiers('claude-code-cli-ide').map((x) => x[1])).toEqual(['T5, because the user can edit the file', 'T3, plus T2 native rules', 'T4 if managed, otherwise T5', 'per 0.8; each runtime\'s tier is measured on Windows before it is claimed']);
    expect(tiers('cursor-ide-cli').map((x) => x[1]).slice(0, 2)).toEqual(['T5, because the user can edit the file', 'T3 (IDE documented; CLI parity unverified)']);
    // §3 has no row for these, so they give no tier
    for (const id of ['claude-code-web-action', 'cursor-cloud-background', 'copilot-jetbrains-vs-xcode']) expect(surface(id).tiers).toEqual([]);
  });

  it.skipIf(!existsSync(PLAN))('every tier is the plan\'s §3 tier for its row, read from the plan itself', () => {
    const plan = planSection3Tiers();
    for (const s of SURFACES) for (const tier of s.tiers) expect(plan.get(grow(tier.row).label)).toBe(tier.section3);
  });
});

describe('the tier a surface may claim today', () => {
  it('a surface that has not landed claims no tier, and says what §3 promises at launch and which step lands it', () => {
    // Landed VS Code's rows; the rule, on the Local harness row as it stood before this feature.
    const before = deriveSurfaces(CAPABILITIES, GUARANTEE_MATRIX, [{ ...surface('vscode-local'), landed: false, landsIn: '3.4b' }])[0]!;
    expect(before.tiers.map((x) => [x.claim, x.display])).toEqual([[null, 'not landed yet'], [null, 'not landed yet'], [null, 'not landed yet']]);
    expect(before.tiers[0]!.caveat).toBe(`§3 at launch: "T5"; lands in ${'3.4b'}`);
    for (const s of SURFACE_MATRIX.filter((x) => !x.landed)) for (const tier of s.tiers) expect([tier.claim, tier.display]).toEqual([null, 'not landed yet']);
  });

  it('VS Code: the Local harness claims nothing for a user or repo install until measured, and T5 with "T4 expected, unconfirmed" for the plugin; the Agent Host shows no tier claimed', () => {
    const local = SURFACE_MATRIX.find((s) => s.id === 'vscode-local')!;
    expect([local.landed, local.status]).toEqual([true, 'supported']);
    expect(local.tiers.map((x) => [x.row, x.claim, x.display, x.caveat])).toEqual([
      ['vscode-local-user-repo', null, 'no tier claimed', '§3: "T5"'],
      ['vscode-local-plugin', 'T5', 'T5', 'T4 expected, unconfirmed'],
      ['vscode-windows', null, 'not claimed until measured', `§3: "per 0.8; nothing claimed until measured"; ${VSCODE_WINDOWS_QUALIFIER}`],
    ]);
    const host = SURFACE_MATRIX.find((s) => s.id === 'vscode-agent-host')!;
    expect([host.landed, host.status]).toEqual([true, 'limited']);
    expect(host.tiers.map((x) => [x.claim, x.display])).toEqual([[null, 'no tier claimed']]);
    // Nothing says VS Code fails closed, and the Agent Host's calls through policy.d are said to be labelled copilot-cli.
    expect(JSON.stringify([local, host])).not.toMatch(/fails? closed on (a )?(crash|timeout)|blocks on (a )?(crash|timeout)/i);
    expect(host.note).toContain('labelled copilot-cli');
  });

  it('A landed surface with a fixed §3 tier claims nothing until its matrix row matches, and then shows §3\'s text verbatim', () => {
    const cc = SURFACE_MATRIX.find((s) => s.id === 'claude-code-cli-ide')!;
    expect(cc.tiers.slice(0, 3).map((x) => [x.claim, x.display, x.caveat, x.waitsOnMeasurement, x.matrix.text])).toEqual([
      [null, 'no tier claimed', '§3: "T5, because the user can edit the file"', true, 'not measured'],
      [null, 'no tier claimed', '§3: "T3, plus T2 native rules"', true, 'not measured'],
      [null, 'no tier claimed', '§3: "T4 if managed, otherwise T5"', true, 'not measured'],
    ]);
    expect(surfaceTierText(cc.tiers[1]!)).toBe(`${cc.tiers[1]!.label}: no tier claimed (§3: "T3, plus T2 native rules"; not measured)`);
    // Once the row is measured as §3 says with its gate met, the claim is the matrix's and the cell shows §3's words.
    const r = grow('claude-code-block-user-project');
    const matrix = deriveGuaranteeMatrix(fill(clone(), r));
    expect(matrix.find((m) => m.id === r.id)!.status).toBe('matches');
    expect(tierOf(landed(surface('claude-code-cli-ide')), r.id, matrix)).toMatchObject({ claim: 'T5', display: 'T5, because the user can edit the file', caveat: null, waitsOnMeasurement: false });
    // Measured but its claim gate not met: still nothing.
    expect(tierOf(landed(surface('claude-code-cli-ide')), r.id, withStatus(r.id, 'measured-not-claimed'))).toMatchObject({ claim: null, display: 'no tier claimed' });
  });

  it('The Copilot CLI managed tier always says it has no T2 floor without the opt-in, measured or not; §3\'s row text is unchanged', () => {
    const cli = SURFACE_MATRIX.find((s) => s.id === 'copilot-cli')!;
    const managed = cli.tiers.find((x) => x.row === 'copilot-cli-policy-d')!;
    expect(managed.section3).toBe('T3 except timeout');
    expect(managed.caveat).toBe(`§3: "T3 except timeout"; ${COPILOT_CLI_NO_FLOOR_QUALIFIER}`);
    expect(surfaceTierText(managed)).toContain('no T2 floor unless the Copilot coverage opt-in wrote the floor keys');
    // The user and repo tier carries no such note.
    expect(cli.tiers.find((x) => x.row === 'copilot-cli-user-repo')!.caveat).toBe('§3: "T5"');
    // Once measured as §3 says, the display is §3's words and the qualifier is still shown (the console renders the caveat).
    expect(tierOf(surface('copilot-cli'), 'copilot-cli-policy-d', withStatus('copilot-cli-policy-d', 'matches', grow('copilot-cli-policy-d').tier.claimed))).toMatchObject({ display: 'T3 except timeout', caveat: COPILOT_CLI_NO_FLOOR_QUALIFIER });
  });

  it('No row claims a tier its guarantee-matrix row does not (the coverage view and docs/connectors/guarantees.md say the same)', () => {
    for (const s of SURFACE_MATRIX) for (const t of s.tiers) {
      const m = GUARANTEE_MATRIX.find((x) => x.id === t.row);
      const g = grow(t.row);
      // the only claim without a matching row is §3's own value for while the plugin row is unclaimed
      if (!m || m.tier === null) expect({ surface: s.id, row: t.row, claim: t.claim }).toEqual({ surface: s.id, row: t.row, claim: g?.tier.whileUnclaimed && s.landed && m?.status !== 'differs' ? g.tier.whileUnclaimed : null });
    }
    // Codex today: the CLI's user and managed rows and Codex cloud claim nothing, as guarantees.md shows them.
    const codex = SURFACE_MATRIX.filter((s) => s.id === 'codex-cli' || s.id === 'codex-cloud').flatMap((s) => s.tiers.map((t) => [t.row, t.claim, t.display]));
    expect(codex).toEqual([
      ['codex-user-project', null, 'no tier claimed'],
      ['codex-managed', null, 'no tier claimed'],
      ['windows-managed', null, 'not claimed until measured'],
      ['codex-cloud', null, 'no tier claimed'],
    ]);
  });

  it('a row the harness found to differ from §3 shows no tier, whatever §3 says', () => {
    const r = grow('claude-code-block-user-project');
    const rec = fill(clone(), r, { values: { signal: 'proceeds' } });
    const matrix = deriveGuaranteeMatrix(rec);
    expect(matrix.find((m) => m.id === r.id)!.status).toBe('differs');
    const v = deriveSurfaces(rec, matrix).find((s) => s.id === 'claude-code-cli-ide')!.tiers[0]!;
    expect([v.claim, v.display]).toEqual([null, 'no tier claimed']);
    expect(v.caveat).toContain('differs from §3');
    expect(v.matrix.text).toBe('differs from §3');
  });

  describe('the VS Code plugin row (T4 once measured on the shipped plugin; T5 until then)', () => {
    const vscode = landed(surface('vscode-local'));
    it('shows only the weaker value when its matrix row is missing, not measured or measured but not claimed', () => {
      for (const status of ['missing', 'not-measured', 'measured-not-claimed'] as const) {
        const v = tierOf(vscode, 'vscode-local-plugin', withStatus('vscode-local-plugin', status, status === 'measured-not-claimed' ? 'T5' : null));
        expect([status, v.claim, v.display, v.caveat]).toEqual([status, 'T5', 'T5', 'T4 expected, unconfirmed']);
        expect(v.waitsOnMeasurement).toBe(true);
      }
      expect(tierOf(vscode, 'vscode-local-plugin', withStatus('vscode-local-plugin', 'missing')).matrix).toMatchObject({ status: 'missing', cells: null, observed: false });
    });

    it('never shows the stronger value when its row differs: no tier at all', () => {
      const v = tierOf(vscode, 'vscode-local-plugin', withStatus('vscode-local-plugin', 'differs'));
      expect([v.claim, v.display]).toEqual([null, 'no tier claimed']);
      expect(v.claim).not.toBe('T4');
    });

    it('shows T4 only when the row matches §3 with its gate met', () => {
      expect(tierOf(vscode, 'vscode-local-plugin', withStatus('vscode-local-plugin', 'matches', 'T4'))).toMatchObject({ claim: 'T4', display: 'T4', caveat: null });
    });

    it('end to end on a record: T5 while and the shipped-plugin run are missing, T4 once both are recorded', () => {
      const plugin = grow('vscode-local-plugin');
      // every cell observed as §3 says by only: T5, the T4 unconfirmed
      let rec = fill(clone(), plugin);
      expect(tierOf(vscode, plugin.id, deriveGuaranteeMatrix(rec))).toMatchObject({ claim: 'T5', caveat: 'T4 expected, unconfirmed', matrix: { status: 'measured-not-claimed' } });
      // then the runs on the test plugin and on the shipped plugin are recorded (the row the test builds the same way)
      const after: GuaranteeRow = plugin;
      const rows = GUARANTEE_ROWS.map((r) => (r.id === after.id ? after : r));
      rec = fill(fill(fill(clone(), after, { modes: ['explicit-deny'] }), after, { measuredBy: '3.4a' }), after, { measuredBy: '3.4a-shipped-plugin' });
      const matrix = deriveGuaranteeMatrix(rec, rows);
      expect(tierOf(vscode, after.id, matrix, rows)).toMatchObject({ claim: 'T4', display: 'T4' });
      // the user or repo row next to it was not measured here, so it claims nothing
      expect(tierOf(vscode, 'vscode-local-user-repo', matrix, rows)).toMatchObject({ claim: null, display: 'no tier claimed', caveat: '§3: "T5"' });
    });
  });

  describe('the Agent Host row (per 0.8)', () => {
    const host = landed(surface('vscode-agent-host'));
    it('shows "no tier claimed" for every status', () => {
      for (const status of [...GUARANTEE_STATUSES, 'missing'] as const) {
        const v = tierOf(host, 'vscode-agent-host', withStatus('vscode-agent-host', status, status === 'matches' ? 'T3' : null));
        expect([status, v.claim, v.display]).toEqual([status, null, 'no tier claimed']);
        expect(v.caveat).toBe(status === 'differs' ? 'differs from §3: shown as observed in the coverage view, the table needs a correction' : '§3: "per 0.8; nothing claimed until measured"');
      }
    });

    it('with its observed cells once a run recorded them', () => {
      const now = tierOf(host, 'vscode-agent-host');
      expect(now.matrix.observed).toBe(false);
      expect(observedCellsText(now)).toBeNull();
      const rec = fill(clone(), grow('vscode-agent-host'), { values: { 'missing-binary': 'blocks', crash: 'blocks', signal: 'blocks', timeout: 'proceeds', 'invalid-output': 'blocks', 'explicit-deny': 'blocks' } });
      const v = tierOf(host, 'vscode-agent-host', deriveGuaranteeMatrix(rec));
      expect([v.claim, v.display, v.matrix.status, v.matrix.observed]).toEqual([null, 'no tier claimed', 'measured-not-claimed', true]);
      expect(observedCellsText(v)).toBe('observed: blocks / proceeds / blocks');
      expect(surfaceTierText(v)).toContain('no tier claimed (§3: "per 0.8; nothing claimed until measured"; measured, not claimed; observed: ');
    });
  });

  it('The Windows managed modes use §3\'s two texts exactly, and show "not claimed until measured" and no tier until their row is matches', () => {
    const windows = SURFACES.filter((s) => s.tiers.some((x) => x.modes.includes('windows-managed')));
    expect(windows.map((s) => s.id)).toEqual(['claude-code-cli-ide', 'cursor-ide-cli', 'codex-cli', 'copilot-cli', 'vscode-local']);
    for (const s of windows) {
      const tier = s.tiers.find((x) => x.modes.includes('windows-managed'))!;
      expect(tier.modes).toEqual(['windows-managed']);
      expect(tier.section3).toBe(s.id === 'vscode-local' ? 'per 0.8; nothing claimed until measured' : 'per 0.8; each runtime\'s tier is measured on Windows before it is claimed');
      // the rows are on: no pending mark
      expect(grow(tier.row).pending).toBeUndefined();
      // landed or not, it claims nothing and says it is not measured
      const v = tierOf(landed(s), tier.row);
      expect([v.claim, v.display, v.matrix.status, v.matrix.text]).toEqual([null, WINDOWS_NOT_CLAIMED_TEXT, 'not-measured', 'not measured']);
    }
    // Copilot CLI says it has no T2 floor on Windows; Codex names its Windows file and the T5 fallback (16)
    expect(surface('copilot-cli').tiers.find((x) => x.modes.includes('windows-managed'))!.qualifier).toBe(COPILOT_CLI_WINDOWS_QUALIFIER);
    expect(COPILOT_CLI_WINDOWS_QUALIFIER).toContain('policy.d hooks, no T2 floor');
    expect(surface('codex-cli').tiers.find((x) => x.modes.includes('windows-managed'))!.qualifier).toBe(CODEX_WINDOWS_QUALIFIER);
    expect(CODEX_WINDOWS_QUALIFIER).toContain('user install (T5)');
    // measured on Windows: still no tier (per 0.8, measured, not claimed) until the maintainers update §3
    const win = grow('windows-managed');
    let rec = clone();
    for (const runtime of win.runtimes) rec = fill(rec, win, { runtime, measuredBy: 'W.5' });
    const v = tierOf(landed(surface('copilot-cli')), 'windows-managed', deriveGuaranteeMatrix(rec));
    expect([v.claim, v.display, v.matrix.status]).toEqual([null, WINDOWS_NOT_CLAIMED_TEXT, 'measured-not-claimed']);
    expect(v.caveat).toContain('no T2 floor');
  });

  it('never shows a tier stronger than §3: across a record with every row observed, only §3\'s own texts appear', () => {
    const rec = clone();
    // every row with a recorded version in its range (Claude Code before v2.1.295 has none in the record)
    for (const r of GUARANTEE_ROWS.filter((x) => !x.pending && !x.measurement.none)) if (Object.keys(rec.runtimes[r.runtimes[0]!]!.versions).some((v) => inRange(v, r.versions))) fill(rec, r);
    const views = deriveSurfaces(rec, deriveGuaranteeMatrix(rec), SURFACES.map(landed));
    for (const s of views) for (const v of s.tiers) {
      const g = grow(v.row);
      expect([v.section3, g.tier.claimed, g.tier.whileUnclaimed, null]).toContain(v.claim);
      // a conditional tier never shows its stronger value unless its row matches
      if (v.waitsOnMeasurement && v.matrix.status !== 'matches') expect(v.claim === null || v.claim === g.tier.whileUnclaimed).toBe(true);
      // VS Code's plugin and Agent Host tiers, and the Windows tiers, never reach their stronger value here
      if (['vscode-local-plugin', 'vscode-agent-host', 'windows-managed', 'vscode-windows'].includes(v.row)) expect(v.claim === null || v.claim === 'T5').toBe(true);
    }
  });
});

describe('the Codex trust gate', () => {
  it('the IDE extension and desktop app show "pending trust verification" until a 0.4 run records the trust probe', () => {
    expect(codexHookTrustConfirmed()).toBe(false);
    const ide = SURFACE_MATRIX.find((s) => s.id === 'codex-ide-desktop')!;
    expect([ide.statusShown, ide.statusGateOpen]).toEqual([PENDING_TRUST_TEXT, false]);
    // landed with the gate closed: no tier
    const gated = deriveSurfaces(CAPABILITIES, GUARANTEE_MATRIX, [landed(surface('codex-ide-desktop'))])[0]!;
    expect(gated.tiers.map((x) => [x.claim, x.display])).toEqual([[null, PENDING_TRUST_TEXT], [null, PENDING_TRUST_TEXT]]);
    // a documented value is not a confirmation; a recorded run is
    const rec = clone();
    const entry = Object.values(rec.runtimes.codex!.versions)[0]!;
    entry.hookTrust = { untrustedHook: { ...entry.hookTrust!.untrustedHook, value: 'proceeds', os: 'linux', date: '2026-11-02', measuredBy: '0.4b', evidence: 'test' } };
    expect(codexHookTrustConfirmed(rec)).toBe(true);
    const open = deriveSurfaces(rec, GUARANTEE_MATRIX, [landed(surface('codex-ide-desktop'))])[0]!;
    // the gate open, the tier follows the matrix: nothing until the row is measured, T5 once it matches
    expect([open.statusShown, open.statusGateOpen, open.tiers[0]!.claim, open.tiers[0]!.display]).toEqual(['supported after the trust step is verified', true, null, 'no tier claimed']);
    const measured = deriveSurfaces(rec, deriveGuaranteeMatrix(fill(clone(), grow('codex-user-project'))), [landed(surface('codex-ide-desktop'))])[0]!;
    expect(measured.tiers[0]!.claim).toBe('T5');
    // an observation without the step that recorded it does not count
    delete entry.hookTrust!.untrustedHook.measuredBy;
    expect(codexHookTrustConfirmed(rec)).toBe(false);
    // the other rows have no gate
    for (const s of SURFACE_MATRIX.filter((x) => x.id !== 'codex-ide-desktop')) expect([s.statusShown, s.statusGateOpen]).toEqual([s.statusText, true]);
  });
});

describe('verification', () => {
  it('every supported row that has landed has a verification ref that points to an existing file', () => {
    const supported = SURFACES.filter((s) => s.status === 'supported' && s.landed);
    // This lands codex-cli with its adapter, copilot-cli.
    const codexLanded = (HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('codex');
    // This lands the Copilot cloud agent with its adapter (recorded-fixture verification; the sandbox-repo run is live).
    const cloudLanded = (HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-cloud-agent');
    // This lands the Codex IDE extension and desktop app row with its per-release checklist (its status gate still closed).
    const codexIdeLanded = SURFACES.find((s) => s.id === 'codex-ide-desktop')!.landed;
    // This lands VS Code's Local harness row with its adapter (recorded-fixture verification; the VS Code leg's runs are live).
    const vscodeLanded = (HOOK_ADAPTER_RUNTIMES as readonly string[]).includes('copilot-vscode');
    expect(supported.map((s) => s.id)).toEqual(['claude-code-cli-ide', 'cursor-ide-cli', ...(codexLanded ? ['codex-cli'] : []), ...(codexIdeLanded ? ['codex-ide-desktop'] : []), 'copilot-cli', ...(vscodeLanded ? ['vscode-local'] : []), ...(cloudLanded ? ['copilot-cloud-agent'] : [])]);
    for (const s of supported) {
      expect(s.verification.kind).not.toBe('none');
      expect(s.verification.refs.some((ref) => existsSync(join(ROOT, ref)))).toBe(true);
    }
  });

  it.skipIf(!MONOREPO)('in the monorepo, every ref of every row exists', () => {
    for (const s of SURFACES) for (const ref of s.verification.refs) expect(`${s.id}: ${ref} ${existsSync(join(ROOT, ref)) ? 'exists' : 'is missing'}`).toBe(`${s.id}: ${ref} exists`);
  });

  it('a runtime\'s hook surface has landed exactly when its adapter is in HOOK_ADAPTER_RUNTIMES', () => {
    for (const [runtime, id] of Object.entries(HOOK_SURFACE)) {
      expect(`${id} landed: ${surface(id).landed}`).toBe(`${id} landed: ${(HOOK_ADAPTER_RUNTIMES as readonly string[]).includes(runtime)}`);
    }
  });

  it('the derived state counts recorded fixtures and the matrix runs on the row\'s §3 rows, never a declared value', () => {
    expect(SURFACE_MATRIX.find((s) => s.id === 'claude-code-cli-ide')!.verificationState).toEqual({ recordedFixtures: 0, matrixRuns: 0, summary: 'no recorded fixtures yet; no live run recorded yet' });
    // Codex-cli is verified by recorded fixtures, and none is recorded yet; a row with no verification says so.
    expect(SURFACE_MATRIX.find((s) => s.id === 'codex-cli')!.verificationState.summary).toBe('no recorded fixtures yet; no live run recorded yet');
    expect(SURFACE_MATRIX.find((s) => s.id === 'vscode-local')!.verificationState.summary).toBe('no recorded fixtures yet; no live run recorded yet');
    expect(SURFACE_MATRIX.find((s) => s.id === 'copilot-jetbrains-vs-xcode')!.verificationState.summary).toBe('nothing verifies it yet');
    const rec = fill(clone(), grow('claude-code-block-user-project'));
    fill(rec, grow('codex-user-project'));
    Object.values(rec.runtimes['claude-code']!.versions)[0]!.payloads = { PreToolUse: ['test/fixtures/claude-code/2.1.299/PreToolUse-1.json', 'test/fixtures/claude-code/2.1.299/PreToolUse-2.json'] };
    const views = deriveSurfaces(rec);
    expect(views.find((s) => s.id === 'claude-code-cli-ide')!.verificationState).toEqual({ recordedFixtures: 2, matrixRuns: 1, summary: '2 recorded fixture(s); 1 matrix run(s) recorded' });
    // the Cursor row counts nothing from Claude Code's runs
    expect(views.find((s) => s.id === 'cursor-ide-cli')!.verificationState.matrixRuns).toBe(0);
  });

  it('A recorded row with no capture says it is verified on documented payloads only; the kind stays recorded for 3.1e', () => {
    for (const s of SURFACE_MATRIX) {
      if (s.verification.kind === 'recorded' && s.verificationState.recordedFixtures === 0) expect({ id: s.id, shown: s.verificationShown }).toEqual({ id: s.id, shown: DOCUMENTED_ONLY_TEXT });
      // A live row with no matrix run recorded says the leg is built, not that it was run
      else if (s.verification.kind === 'live' && s.verificationState.matrixRuns === 0) expect({ id: s.id, shown: s.verificationShown }).toEqual({ id: s.id, shown: LIVE_NOT_RUN_TEXT });
      else expect({ id: s.id, shown: s.verificationShown }).toEqual({ id: s.id, shown: SURFACE_VERIFICATION_LABELS[s.verification.kind] });
    }
    expect(SURFACE_MATRIX.find((s) => s.id === 'codex-cli')).toMatchObject({ verification: { kind: 'recorded' }, verificationShown: DOCUMENTED_ONLY_TEXT });
    // once a capture is in the record, the label is the kind's
    const rec = clone();
    Object.values(rec.runtimes.codex!.versions)[0]!.payloads = { PreToolUse: ['test/fixtures/codex/0.162.1/PreToolUse-1.json'] };
    expect(deriveSurfaces(rec).find((s) => s.id === 'codex-cli')!.verificationShown).toBe('recorded fixtures');
    // the docs table never says "recorded" for a row with no capture
    for (const line of surfacesMarkdown().split('\n').filter((l) => l.startsWith('| Codex CLI'))) expect(line).toContain(`| ${DOCUMENTED_ONLY_TEXT}: `);
  });
});

/** Where a runtime's live records go (the incident library and the 50-command sample, the bridge record). */
const resultsDir = (runtime: CapabilityRuntime) => `packages/agent-harness/results/${runtime}/`;

describe('the surface verification gate', () => {
  const launch = SURFACES.filter((s) => s.status !== 'unsupported');
  const supported = SURFACES.filter((s) => s.status === 'supported');

  it('no supported row has landed: false or verification: none', () => {
    expect(supported.map((s) => s.id)).toEqual(['claude-code-cli-ide', 'cursor-ide-cli', 'codex-cli', 'codex-ide-desktop', 'copilot-cli', 'vscode-local', 'copilot-cloud-agent']);
    for (const s of supported) expect({ id: s.id, landed: s.landed, none: s.verification.kind === 'none' }).toEqual({ id: s.id, landed: true, none: false });
    // and the mutation bites: a supported row that has not landed, or has nothing verifying it, is caught by the same filter
    const broken = [{ ...surface('codex-cli'), landed: false }, { ...surface('copilot-cli'), verification: { kind: 'none' as const, refs: [], note: 'x'.repeat(30) } }];
    expect(broken.filter((s) => s.status === 'supported' && (!s.landed || s.verification.kind === 'none')).map((s) => s.id)).toEqual(['codex-cli', 'copilot-cli']);
  });

  it('every row that ships at launch (supported or limited) has landed, names what verifies it, and waits on no step', () => {
    expect(launch).toHaveLength(11);
    for (const s of launch) {
      expect({ id: s.id, landed: s.landed, landsIn: s.landsIn ?? null }).toEqual({ id: s.id, landed: true, landsIn: null });
      expect({ id: s.id, refs: s.verification.refs.length > 0 }).toEqual({ id: s.id, refs: true });
    }
    // the one row that does not ship at launch
    expect(SURFACES.filter((s) => !s.landed).map((s) => [s.id, s.status])).toEqual([['copilot-jetbrains-vs-xcode', 'unsupported']]);
    // the two limited cloud rows say what is not built or not driven, and never that they are live-verified
    expect(surface('claude-code-web-action').verification.note).toContain('No packaged action step is built');
    for (const id of ['claude-code-web-action', 'cursor-cloud-background']) expect(surface(id).verification.note).toMatch(/(not|neither is) live-verified/);
  });

  it('exit criterion 9: every supported surface has a live or recorded test, and its runtime\'s spawn tests', () => {
    for (const s of supported) {
      const tests = s.verification.refs.filter((r) => r.endsWith('.test.ts'));
      // a live or recorded row, or (the Codex IDE extension and desktop app) a checklist row whose hooks have a recorded test
      expect({ id: s.id, live: ['live', 'recorded'].includes(s.verification.kind) || tests.length > 0 }).toEqual({ id: s.id, live: true });
      // the hook conformance on recorded fixtures and the spawn tests on the compiled binary (1.8, every runtime in HOOK_RUNTIMES)
      for (const ref of ['packages/connectors/test/hook-conformance.test.ts', 'packages/cli/test/hook-spawn.test.ts']) expect({ id: s.id, ref, has: s.verification.refs.includes(ref) }).toEqual({ id: s.id, ref, has: true });
      if (MONOREPO) for (const ref of tests) expect(`${s.id}: ${ref} ${existsSync(join(ROOT, ref)) ? 'exists' : 'is missing'}`).toBe(`${s.id}: ${ref} exists`);
    }
    // every runtime with a supported surface is a hook adapter runtime, so the spawn tests and the equivalence tests cover it
    expect([...new Set(supported.map((s) => s.runtime))].sort()).toEqual([...HOOK_ADAPTER_RUNTIMES].sort());
  });

  it('no surface reads as live-verified before a run is recorded', () => {
    expect(verificationShownFor('live', { recordedFixtures: 0, matrixRuns: 0 })).toBe(LIVE_NOT_RUN_TEXT);
    expect(verificationShownFor('live', { recordedFixtures: 0, matrixRuns: 1 })).toBe('live harness');
    expect(verificationShownFor('recorded', { recordedFixtures: 0, matrixRuns: 3 })).toBe(DOCUMENTED_ONLY_TEXT);
    expect(verificationShownFor('recorded', { recordedFixtures: 2, matrixRuns: 0 })).toBe('recorded fixtures');
    expect(verificationShownFor('manual-checklist', { recordedFixtures: 0, matrixRuns: 0 })).toBe('manual checklist');
    for (const s of SURFACE_MATRIX) if (s.verificationShown === SURFACE_VERIFICATION_LABELS.live) expect({ id: s.id, runs: s.verificationState.matrixRuns > 0 }).toEqual({ id: s.id, runs: true });
    // today: the two live rows (Claude Code, Cursor) have no run recorded
    expect(SURFACE_MATRIX.filter((s) => s.verification.kind === 'live').map((s) => [s.id, s.verificationShown])).toEqual([['claude-code-cli-ide', LIVE_NOT_RUN_TEXT], ['cursor-ide-cli', LIVE_NOT_RUN_TEXT]]);
    // once a run is recorded on the row's §3 rows, the label is the harness's
    const rec = fill(clone(), grow('claude-code-block-user-project'));
    expect(deriveSurfaces(rec).find((s) => s.id === 'claude-code-cli-ide')!.verificationShown).toBe('live harness');
    // the docs table says the same
    const md = surfacesMarkdown();
    expect(md.split('\n').find((l) => l.startsWith('| Claude Code CLI and IDE extensions |'))).toContain(`| ${LIVE_NOT_RUN_TEXT}: `);
  });

  it('no surface shows a VS Code tier stronger than its measurement allows', () => {
    const local = SURFACE_MATRIX.find((s) => s.id === 'vscode-local')!;
    const host = SURFACE_MATRIX.find((s) => s.id === 'vscode-agent-host')!;
    const plugin = local.tiers.find((x) => x.row === 'vscode-local-plugin')!;
    const pluginMatrix = GUARANTEE_MATRIX.find((m) => m.id === 'vscode-local-plugin');
    // T4 only on a matching row after the shipped-plugin run; until then T5 with the T4 unconfirmed
    if (pluginMatrix?.status === 'matches') expect([plugin.claim, plugin.caveat]).toEqual(['T4', null]);
    else expect([plugin.claim, plugin.display, plugin.caveat]).toEqual(['T5', 'T5', 'T4 expected, unconfirmed']);
    // the Agent Host claims nothing until the maintainers update §3 from the measurement
    expect(host.tiers.map((x) => [x.claim, x.display])).toEqual([[null, 'no tier claimed']]);
    for (const s of [local, host]) for (const v of s.tiers) if (v.row !== 'vscode-local-plugin') expect({ row: v.row, claim: v.claim }).toEqual({ row: v.row, claim: v.matrix.status === 'matches' ? v.claim : null });
    expect(surfacesMarkdown()).not.toMatch(/plugin \(5\.10\): T4/);
  });

  it.skipIf(!existsSync(README))('each runtime guide links to its verification records, and the README lists them', () => {
    const readme = readFileSync(README, 'utf8');
    expect(readme).toContain('## Verification records');
    for (const runtime of CAPABILITY_RUNTIMES) {
      const guide = join(ROOT, 'docs', 'connectors', `${runtime}.md`);
      expect({ runtime, guide: existsSync(guide) }).toEqual({ runtime, guide: true });
      const text = readFileSync(guide, 'utf8');
      expect({ runtime, links: text.includes('## Verification record') && text.includes(resultsDir(runtime)) && text.includes('packages/agent-harness/results/README.md') }).toEqual({ runtime, links: true });
      expect({ runtime, readme: readme.includes(resultsDir(runtime)) }).toEqual({ runtime, readme: true });
    }
  });
});

describe('the docs table (docs/connectors/README.md)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'surfaces-docs-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('renders every row once, with the counts', () => {
    const md = surfacesMarkdown();
    const lines = md.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Surface |'));
    expect(lines).toHaveLength(12);
    SURFACES.forEach((s, i) => expect(lines[i]!.startsWith(`| ${s.surface} |`)).toBe(true));
    // Claude Code, Cursor and Copilot CLI, plus Codex CLI once admits it.
    // This lands Codex cloud (no hook adapter: egress-only routing and evidence import).
    // Every row that ships at launch has landed (the `init --repo` landed the two limited cloud rows); only the unsupported row has not.
    expect(md).toContain('12 surfaces: 7 supported, 4 limited, 1 unsupported; 11 landed.');
    expect(md).toContain('supported after the trust step is verified (today: pending trust verification)');
    expect(md).toContain('none: §3 has no row for this surface');
    // The plugin row shows T5 until the shipped-plugin run records T4; the Agent Host claims nothing.
    expect(md).toContain('VS Code Local harness with the force-enabled Govern Agents plugin (5.10): T5 (T4 expected, unconfirmed; not measured)');
    expect(md).toContain('VS Code 1.142+ on the Copilot Agent Host, managed (5.10), local workspaces only: no tier claimed (§3: "per 0.8; nothing claimed until measured"; not measured)');
    // a landed per-0.8 tier says it is not measured
    expect(md).toContain('Claude Code, Cursor, Codex and Copilot CLI on Windows, managed install: not claimed until measured (§3: "per 0.8; each runtime\'s tier is measured on Windows before it is claimed"; not measured)');
    // nothing in the table shows a tier stronger than §3: T4 for VS Code appears only inside §3's own words
    expect(md).not.toMatch(/plugin \(5\.10\): T4/);
  });

  it.skipIf(!existsSync(README))('the table in docs/connectors/README.md matches SURFACES', () => {
    const doc = readFileSync(README, 'utf8');
    expect(doc).toContain(SURFACES_DOC_BEGIN);
    expect(doc).toContain(SURFACES_DOC_END);
    const table = doc.slice(doc.indexOf(SURFACES_DOC_BEGIN) + SURFACES_DOC_BEGIN.length, doc.indexOf(SURFACES_DOC_END)).trim();
    // stale: run `pnpm --filter @governagents/connectors run surfaces:docs` and commit the README
    expect(table).toBe(surfacesMarkdown());
    expect(withSurfacesTable(doc)).toBe(doc);
    // the sentences the step asks for
    expect(doc).toContain('A user install is best effort (T5)');
    expect(doc).toContain('Where a tier waits on a measurement, the table says so.');
    expect(SURFACES_INSTALL_NOTE).toContain('Controlled execution (T1, opt-in per tenant)');
  });

  it('surfaces:docs rewrites a stale copy, --check fails on it and passes once written, and refuses a file without the markers', () => {
    const copy = join(dir, 'README.md');
    writeFileSync(copy, `# x\n\n${SURFACES_DOC_BEGIN}\n| old |\n${SURFACES_DOC_END}\n\ntail\n`);
    const out: string[] = [];
    expect(surfacesDocs(['--doc', copy, '--check'], (l) => out.push(l))).toBe(1);
    expect(out.at(-1)).toContain('is stale');
    expect(surfacesDocs(['--doc', copy], (l) => out.push(l))).toBe(0);
    expect(out.at(-1)).toStartWith('wrote ');
    expect(readFileSync(copy, 'utf8')).toBe(`# x\n\n${SURFACES_DOC_BEGIN}\n\n${surfacesMarkdown()}\n\n${SURFACES_DOC_END}\n\ntail\n`);
    expect(surfacesDocs(['--doc', copy, '--check'], (l) => out.push(l))).toBe(0);
    expect(out.at(-1)).toContain('is current');
    expect(surfacesDocs(['--doc', copy], (l) => out.push(l))).toBe(0);
    expect(out.at(-1)).toStartWith('unchanged ');
    const bare = join(dir, 'bare.md');
    writeFileSync(bare, '# no markers\n');
    expect(surfacesDocs(['--doc', bare], (l) => out.push(l))).toBe(1);
    expect(out.at(-1)).toContain('must hold the markers');
    expect(() => withSurfacesTable('nothing')).toThrow('must hold the markers');
  });
});
