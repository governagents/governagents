/**
 * The guarantee-tier matrix as published ("The matrix is published in the
 * docs and in the console's coverage view"): every §3 row, with
 * what the harness observed (`capabilities.json`, `failureModes`), compared with what
 * §3 says (`./guarantees-expected.ts`).
 *
 * Each row's `status`:
 *   matches               every cell not marked pending was observed, on every OS the row
 *                         names, and equals §3; the row's claim gate is met. Shows §3's tier.
 *   differs               an observed cell does not equal §3. The observed values are shown,
 *                         the row is never shown as verified, and it stays so until the
 *                         maintainer settles the plan correction. No tier.
 *   not-measured          a pending row, a row with nothing to measure, or a row whose cells
 *                         are not all observed yet. Shows "not measured" and no tier; a pending
 *                         cell in another row shows "not measured" in that cell.
 *   measured-not-claimed  observed, but the claim gate is not met: a step it requires has no
 *                         recorded run for the row, or the maintainers have not updated §3 from the
 *                         result (a `per 0.8` row), or a pre-execution event of the runtime is
 *                         not in the matrix yet (`MATRIX_EVENT_GAPS`: the Copilot cloud agent's
 *                         MCP). Shows only what §3 says for that state (the plugin row's T5),
 *                         else no tier; a row with an event gap shows no tier and names the gap.
 *
 * Nothing here is stronger than §3, by construction: the only tier text it can show is
 * §3's, and only for a row whose observation equals §3 and whose gate is met.
 *
 * Pure: no I/O beyond the JSON import (`pnpm lint:oss`).
 */
import { CAPABILITIES, compareRuntimeVersions, failureKey, type CapabilitiesFile, type CapabilityOs, type CapabilityRuntime, type FailureMode, type FailureModeRecord, type InstallMode, type Observation } from './capabilities';
import {
  COLUMN_FAILURE_MODES, COLUMN_TITLES, eventsForRow, GUARANTEE_COLUMNS, GUARANTEE_ROWS, isPer08, MATRIX_EVENT_GAPS, UNPLACED_FAILURE_MODES,
  type ExpectedCell, type GuaranteeColumn, type GuaranteeRow, type MeasuringStep, type PendingStep,
} from './guarantees-expected';

export const GUARANTEE_STATUSES = ['matches', 'differs', 'not-measured', 'measured-not-claimed'] as const;
export type GuaranteeStatus = (typeof GUARANTEE_STATUSES)[number];

export const STATUS_TEXT: Record<GuaranteeStatus, string> = {
  matches: 'matches §3',
  differs: 'differs from §3: shown as observed, the table needs a correction',
  'not-measured': 'not measured',
  'measured-not-claimed': 'measured, not claimed',
};

export type ObservedCellValue = 'blocks' | 'proceeds' | 'mixed' | 'not-measured' | 'none';

export interface ObservedCell {
  column: GuaranteeColumn | 'invalid-output';
  /** §3's cell; null for invalid output, which §3 has no column for. */
  expected: ExpectedCell | null;
  value: ObservedCellValue;
  /** What the docs and the console show in the cell. */
  display: string;
  pending?: PendingStep;
  /** Whether the observation equals §3; null when nothing is compared (not measured, `per 0.8`, invalid output). */
  matches: boolean | null;
  /** The observations the cell was built from, and the ones still missing (`<install> <event key> <mode>`). */
  observed: number;
  missing: string[];
  /** Per observed value, where it was seen. */
  detail: string[];
}

export interface Provenance {
  runtime: CapabilityRuntime;
  /** The CLI or IDE version the observations come from; `ide <version>` for the Cursor IDE. */
  version: string;
  os: CapabilityOs[];
  /** The first and last observation dates. */
  dates: string[];
  measuredBy: string[];
}

export interface GuaranteeMatrixRow {
  id: string;
  label: string;
  runtimes: CapabilityRuntime[];
  installModes: InstallMode[];
  harness: GuaranteeRow['harness'] | null;
  status: GuaranteeStatus;
  statusText: string;
  /** Why the row has its status. */
  reasons: string[];
  cells: Record<GuaranteeColumn, ObservedCell>;
  /** Measured on every row, published beside it, compared with nothing (§3 has no column for it). */
  invalidOutput: ObservedCell;
  /** The tier shown: §3's tier text for a matching row whose gate is met, the plugin row's T5 while unclaimed, else null. */
  tier: string | null;
  section3: { cells: Record<GuaranteeColumn, string>; tier: string };
  /** The OSes the row must be observed on, and the ones it has been. */
  osRequired: CapabilityOs[];
  osObserved: CapabilityOs[];
  provenance: Provenance[];
  gate: { requires: MeasuringStep[]; met: string[]; missing: MeasuringStep[]; needsTableUpdate: boolean; tableUpdated: boolean };
  pending: PendingStep | null;
  note: string | null;
}

const isObserved = (o: Observation | undefined): o is Observation => Boolean(o) && (o!.value === 'blocks' || o!.value === 'proceeds');

/** A version is in a row's range. */
export function inRange(version: string, range: GuaranteeRow['versions']): boolean {
  if (!range) return true;
  // a cloud agent's `service-<date>` keys and other non-numeric keys sit outside every numeric range
  const numeric = /^\d/.test(version);
  if (range.atLeast && (!numeric || compareRuntimeVersions(version, range.atLeast) < 0)) return false;
  if (range.below && (!numeric || compareRuntimeVersions(version, range.below) >= 0)) return false;
  return true;
}

interface Source {
  runtime: CapabilityRuntime;
  label: string;
  failureModes: Partial<FailureModeRecord>;
  runs: Array<{ measuredBy: string; rows?: string[] }>;
}

function countObservations(fm: Partial<FailureModeRecord>, row: GuaranteeRow, runtime: CapabilityRuntime): number {
  let n = 0;
  for (const mode of row.installModes) for (const e of eventsForRow(row, runtime, { phase: 'pre' })) for (const os of row.os) {
    const modes = fm[mode]?.[failureKey(e.id, os)];
    if (modes) n += Object.values(modes).filter(isObserved).length;
  }
  return n;
}

/** The newest in-range version with observations for the row, else the newest in-range one (shown as not measured). */
function sourcesFor(row: GuaranteeRow, record: CapabilitiesFile): Source[] {
  const out: Source[] = [];
  for (const runtime of row.runtimes) {
    const rc = record.runtimes[runtime];
    if (!rc) continue;
    const pick = <T>(versions: Record<string, T>, fm: (v: T) => Partial<FailureModeRecord> | undefined): string | undefined => {
      const keys = Object.keys(versions).filter((v) => inRange(v, row.versions)).sort(compareRuntimeVersions).reverse();
      return keys.find((k) => countObservations(fm(versions[k]!) ?? {}, row, runtime) > 0) ?? keys[0];
    };
    const v = pick(rc.versions, (x) => x.failureModes);
    if (v) {
      const entry = rc.versions[v]!;
      out.push({ runtime, label: v, failureModes: entry.failureModes, runs: (entry.matrixRuns ?? []).filter((r) => !r.rows || r.rows.includes(row.id)) });
    }
    if (row.ide && rc.ide) {
      const iv = pick(rc.ide.versions, (x) => x.failureModes);
      if (iv) {
        const entry = rc.ide.versions[iv]!;
        out.push({ runtime, label: `ide ${iv}`, failureModes: entry.failureModes ?? {}, runs: (entry.matrixRuns ?? []).filter((r) => !r.rows || r.rows.includes(row.id)) });
      }
    }
  }
  return out;
}

interface Looked { obs: Observation; where: string }

function lookup(row: GuaranteeRow, sources: Source[], modes: FailureMode[]): { found: Looked[]; missing: string[] } {
  const found: Looked[] = [];
  const missing: string[] = [];
  const ideRequired = Boolean(row.ide);
  for (const runtime of row.runtimes) {
    const cli = sources.find((s) => s.runtime === runtime && !s.label.startsWith('ide '));
    const ide = sources.find((s) => s.runtime === runtime && s.label.startsWith('ide '));
    const surfaces: Array<{ name: string; src: Source | undefined }> = [{ name: runtime, src: cli }];
    if (ideRequired) surfaces.push({ name: `${runtime} IDE`, src: ide });
    for (const surface of surfaces) {
      // A surface measured by hand (the Cursor IDE, VS Code for now) runs one checklist per release:
      // one of "user or project", whichever the result records (the two differ only in where the file
      // lives), on the row's first OS. A managed install is the exception: its file lives somewhere else
      // on each OS, so a managed row that names several OSes (the Cursor enterprise row) needs the hand-run
      // surface on every one of them too; a result from one OS never stands for another. The automated
      // CLI legs measure every install mode on every OS the row names.
      const manual = surface.name.endsWith(' IDE') || !row.measurement.automated;
      const groups: InstallMode[][] = manual && row.installModes.includes('user') && row.installModes.includes('project')
        ? [['user', 'project'], ...row.installModes.filter((m) => m !== 'user' && m !== 'project').map((m) => [m])]
        : row.installModes.map((m) => [m]);
      for (const group of groups) for (const e of eventsForRow(row, runtime, { phase: 'pre' })) for (const fm of modes) for (const os of manual && !group.includes('managed') ? row.os.slice(0, 1) : row.os) {
        const key = failureKey(e.id, os);
        const hit = group.map((mode) => ({ mode, o: surface.src?.failureModes[mode]?.[key]?.[fm] })).find((x) => isObserved(x.o));
        const where = (mode: string) => `${surface.name}${surface.src ? ` ${surface.src.label.replace(/^ide /, '')}` : ''} ${mode} ${key} ${fm}`;
        if (hit && isObserved(hit.o)) found.push({ obs: hit.o, where: where(hit.mode) });
        else missing.push(where(group.join(' or ')));
      }
    }
  }
  return { found, missing };
}

function observedCell(column: ObservedCell['column'], expected: ExpectedCell | null, pending: PendingStep | undefined, looked: { found: Looked[]; missing: string[] }): ObservedCell {
  const base = { column, expected, observed: looked.found.length, missing: looked.missing, ...(pending ? { pending } : {}) };
  if (expected?.value === 'none') return { ...base, value: 'none', display: expected.text, matches: null, detail: [] };
  if (pending) return { ...base, value: 'not-measured', display: `not measured yet, waits for ${pending}`, matches: null, detail: [] };
  const by = { blocks: looked.found.filter((l) => l.obs.value === 'blocks'), proceeds: looked.found.filter((l) => l.obs.value === 'proceeds') };
  const detail = (['blocks', 'proceeds'] as const).filter((v) => by[v].length).map((v) => `${v}: ${by[v].map((l) => l.where).join('; ')}`);
  const values = (['blocks', 'proceeds'] as const).filter((v) => by[v].length);
  const value = (values.length === 0 ? 'not-measured' : values.length === 2 ? 'mixed' : values[0]) as ObservedCellValue;
  const comparable = expected && (expected.value === 'blocks' || expected.value === 'proceeds');
  const total = looked.found.length + looked.missing.length;
  const partly = looked.missing.length > 0 && looked.found.length > 0 ? ` (partly measured: ${looked.found.length} of ${total})` : '';
  // an observed value that contradicts §3 is a difference, measured completely or not
  if (comparable && values.some((v) => v !== expected!.value)) {
    return { ...base, value, display: `${value === 'mixed' ? 'mixed: blocks and proceeds' : value} (§3: ${expected!.text})${partly}`, matches: false, detail };
  }
  if (looked.missing.length > 0) return { ...base, value: 'not-measured', display: looked.found.length ? `not measured${partly}` : 'not measured', matches: null, detail };
  if (value === 'not-measured') return { ...base, value, display: 'not measured', matches: null, detail };
  return { ...base, value, display: value === 'mixed' ? 'mixed: blocks and proceeds' : value, matches: comparable ? value === expected!.value : null, detail };
}

const uniq = <T>(xs: T[]): T[] => [...new Set(xs)];

/** One §3 row, compared with the record. Pure. */
export function deriveRow(row: GuaranteeRow, record: CapabilitiesFile = CAPABILITIES): GuaranteeMatrixRow {
  const sources = row.pending || row.measurement.none ? [] : sourcesFor(row, record);
  const cells = {} as Record<GuaranteeColumn, ObservedCell>;
  const all: Looked[] = [];
  for (const col of GUARANTEE_COLUMNS) {
    const expected = row.cells[col];
    const pending = row.pending ?? expected.pending;
    const looked = row.measurement.none || row.pending ? { found: [], missing: [] } : lookup(row, sources, COLUMN_FAILURE_MODES[col]);
    all.push(...looked.found);
    cells[col] = observedCell(col, expected, pending, looked);
  }
  const ioPending = row.pending ?? row.cells.start.pending;
  const ioLooked = row.measurement.none || row.pending ? { found: [], missing: [] } : lookup(row, sources, UNPLACED_FAILURE_MODES);
  all.push(...ioLooked.found);
  const invalidOutput = row.measurement.none
    ? { column: 'invalid-output' as const, expected: null, value: 'none' as const, display: '—', matches: null, observed: 0, missing: [], detail: [] }
    : observedCell('invalid-output', null, ioPending, ioLooked);

  const measuredBy = uniq([...all.map((l) => l.obs.measuredBy).filter((m): m is string => Boolean(m)), ...sources.flatMap((s) => s.runs.map((r) => r.measuredBy))]);
  const met = row.claimGate.requires.filter((s) => measuredBy.includes(s));
  const missingSteps = row.claimGate.requires.filter((s) => !measuredBy.includes(s));
  const tableUpdated = !GUARANTEE_COLUMNS.some((c) => isPer08(row.cells[c])) && row.tier.claimed !== null;
  const reasons: string[] = [];
  let status: GuaranteeStatus;
  const live = GUARANTEE_COLUMNS.filter((c) => !cells[c].pending);
  // MATRIX_EVENT_GAPS: a pre-execution event the runtime has and the harness cannot run yet; shown, never verified
  const gaps = row.pending || row.measurement.none ? [] : row.runtimes.filter((rt) => MATRIX_EVENT_GAPS[rt]).map((rt) => `not measured on ${rt}: ${MATRIX_EVENT_GAPS[rt]}`);
  if (row.pending) { status = 'not-measured'; reasons.push(`the whole row waits for ${row.pending}`); }
  else if (row.measurement.none) { status = 'not-measured'; reasons.push(row.measurement.none); }
  else if (live.some((c) => cells[c].matches === false)) {
    status = 'differs';
    for (const c of live.filter((x) => cells[x].matches === false)) reasons.push(`${COLUMN_TITLES[c]}: observed ${cells[c].display}`);
  } else if (live.length === 0 || live.some((c) => cells[c].value === 'not-measured')) {
    status = 'not-measured';
    const how = [row.measurement.automated ? 'the automated matrix' : null, row.measurement.manual ? 'a check by hand' : null].filter(Boolean).join(' and ');
    if (live.length === 0) reasons.push('every cell waits for a later step');
    else if (all.length === 0) reasons.push(`no run recorded yet (${how})`);
    else for (const c of live.filter((x) => cells[x].value === 'not-measured')) reasons.push(`${COLUMN_TITLES[c]}: ${cells[c].missing.length} observation(s) missing`);
  } else if (row.claimGate.needsTableUpdate && !tableUpdated) {
    status = 'measured-not-claimed';
    reasons.push('the guarantee table says "per 0.8" here: the maintainers update it from the result before any tier is claimed');
    if (missingSteps.length) reasons.push(`no recorded run by ${missingSteps.join(', ')} yet`);
  } else if (missingSteps.length) {
    status = 'measured-not-claimed';
    reasons.push(`no recorded run by ${missingSteps.join(', ')} yet (${row.claimGate.why})`);
  } else if (GUARANTEE_COLUMNS.some((c) => cells[c].pending)) {
    status = 'measured-not-claimed';
    reasons.push(`cells wait for ${uniq(GUARANTEE_COLUMNS.map((c) => cells[c].pending).filter(Boolean)).join(', ')}`);
  } else if (gaps.length) {
    // a pre-execution event the matrix cannot run yet: the row is not verified while it stays unmeasured
    status = 'measured-not-claimed';
  } else {
    status = 'matches';
    reasons.push(`every cell matches §3 on ${row.os.join(' and ')}`);
  }
  reasons.push(...gaps);
  const tier = status === 'matches' ? row.tier.claimed : status === 'measured-not-claimed' && !gaps.length ? row.tier.whileUnclaimed : null;
  const provenance: Provenance[] = sources.map((s) => {
    const mine = all.filter((l) => l.where.startsWith(`${s.runtime}${s.label.startsWith('ide ') ? ' IDE' : ''} ${s.label.replace(/^ide /, '')} `));
    const dates = uniq(mine.map((l) => l.obs.date)).sort();
    return { runtime: s.runtime, version: s.label, os: uniq(mine.map((l) => l.obs.os).filter((o): o is CapabilityOs => Boolean(o))).sort(), dates: dates.length > 1 ? [dates[0]!, dates.at(-1)!] : dates, measuredBy: uniq(mine.map((l) => l.obs.measuredBy).filter((m): m is string => Boolean(m))).sort() };
  });
  return {
    id: row.id, label: row.label, runtimes: row.runtimes, installModes: row.installModes, harness: row.harness ?? null,
    status, statusText: STATUS_TEXT[status], reasons, cells, invalidOutput, tier,
    section3: { cells: { start: row.cells.start.text, timeout: row.cells.timeout.text, deny: row.cells.deny.text }, tier: row.tier.section3 },
    osRequired: row.os, osObserved: uniq(all.map((l) => l.obs.os).filter((o): o is CapabilityOs => Boolean(o))).sort(),
    provenance,
    gate: { requires: row.claimGate.requires, met, missing: missingSteps, needsTableUpdate: row.claimGate.needsTableUpdate, tableUpdated },
    pending: row.pending ?? null, note: row.note ?? null,
  };
}

/** Every §3 row, compared with a record. Pure. */
export function deriveGuaranteeMatrix(record: CapabilitiesFile = CAPABILITIES, rows: GuaranteeRow[] = GUARANTEE_ROWS): GuaranteeMatrixRow[] {
  return rows.map((r) => deriveRow(r, record));
}

/** The matrix as published: the committed record against §3. */
export const GUARANTEE_MATRIX: GuaranteeMatrixRow[] = deriveGuaranteeMatrix();

/** §3's opening sentence, quoted wherever the matrix is shown. */
export const GUARANTEE_CAVEAT = 'A hook protects a call only if the runtime starts it, the hook answers in time, and the runtime accepts the answer.';
/** The managed-install caveat (§3, "What each install mode promises"). */
export const MANAGED_INSTALL_CAVEAT = 'Developers cannot disable a managed install through user or project settings, but a developer with local admin rights can.';
/** Hook refusals do not remove the runtime's failure modes; shown wherever a tier is. */
export const HOOK_FAILS_OPEN_CAVEAT = 'The compiled governagents hook needs no Bun installation, handles missing, unreadable or invalid key files as refusals, and ignores SWAYANTRA_HOOK_FAIL=open. A hook that never starts, is killed or times out still depends on the runtime and install mode: the table shows what the runtime does when a hook fails, which no hook can change.';

const esc = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

function observedWith(r: GuaranteeMatrixRow): string {
  if (!r.provenance.length || r.provenance.every((p) => p.dates.length === 0)) return '—';
  return r.provenance.filter((p) => p.dates.length).map((p) => `${p.runtime} ${p.version}, ${p.os.join(' and ')}, ${p.dates.join(' to ')}, by ${p.measuredBy.join(', ')}`).join('; ');
}

/** The published table (`docs/connectors/guarantees.md`, between the markers). Pure. */
export function guaranteesMarkdown(matrix: GuaranteeMatrixRow[] = GUARANTEE_MATRIX): string {
  const head = [
    '| §3 row | §3 says (cannot start or crashes / times out / explicit deny; tier) | Observed: cannot start, crashes or is killed | Observed: times out | Observed: explicit deny | Observed: invalid output (not in §3) | Status | Tier shown | Observed with |',
    '|---|---|---|---|---|---|---|---|---|',
  ];
  const lines = matrix.map((r) => {
    const s3 = `${r.section3.cells.start} / ${r.section3.cells.timeout} / ${r.section3.cells.deny}; ${r.section3.tier}`;
    const status = r.reasons.length ? `${r.statusText}: ${r.reasons.join('; ')}` : r.statusText;
    return `| ${esc(r.label)} | ${esc(s3)} | ${esc(r.cells.start.display)} | ${esc(r.cells.timeout.display)} | ${esc(r.cells.deny.display)} | ${esc(r.invalidOutput.display)} | ${esc(status)} | ${esc(r.tier ?? 'no tier claimed')} | ${esc(observedWith(r))} |`;
  });
  const counts = Object.fromEntries(GUARANTEE_STATUSES.map((s) => [s, matrix.filter((r) => r.status === s).length]));
  return [...head, ...lines, '', `${matrix.length} rows: ${GUARANTEE_STATUSES.map((s) => `${counts[s]} ${STATUS_TEXT[s].split(':')[0]}`).join(', ')}.`].join('\n');
}
