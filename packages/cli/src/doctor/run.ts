/**
 * Running `governagents doctor`'s checks and printing what they found.
 *
 * Checks run one after another, in list order, so their output is stable. A check that throws is
 * reported as a `fail` of that check (doctor itself never stops on one). The JSON form (`--json`)
 * is `{ doctor: 1, ok, counts, results: [{ check, status, message, fix?, runtime?, path? }] }`;
 * `ok` is false when any result is `fail`.
 */
import type { DoctorContext } from './context';
import type { ProtectionReport } from '@governagents/connectors';
import { DOCTOR_STATUSES, type DoctorCheck, type DoctorResult, type DoctorStatus } from './types';

export const DOCTOR_JSON_VERSION = 1;

export async function runDoctor(checks: readonly DoctorCheck[], ctx: DoctorContext): Promise<DoctorResult[]> {
  const out: DoctorResult[] = [];
  for (const check of checks) {
    try {
      for (const f of await check.run(ctx)) out.push({ check: check.id, ...f });
    } catch (e) {
      out.push({ check: check.id, status: 'fail', message: `the check itself failed: ${e instanceof Error ? e.message : String(e)}`, fix: 'report it, with the output of governagents doctor --json' });
    }
  }
  return out;
}

export function countResults(results: readonly DoctorResult[]): Record<DoctorStatus, number> {
  const counts = { ok: 0, warn: 0, fail: 0 };
  for (const r of results) counts[r.status]++;
  return counts;
}

export function doctorJson(results: readonly DoctorResult[], protectionReports?: readonly ProtectionReport[]): string {
  const counts = countResults(results);
  return JSON.stringify({ doctor: DOCTOR_JSON_VERSION, ok: counts.fail === 0, counts, results, ...(protectionReports ? { protectionReports } : {}) }, null, 2);
}

const MARK: Readonly<Record<DoctorStatus, string>> = { ok: 'ok  ', warn: 'warn', fail: 'FAIL' };

/** The text form: one line per result (`ok  `, `warn`, `FAIL`, the check id, the message), the fix under it, and the counts. */
export function doctorText(results: readonly DoctorResult[], header: string): string {
  const width = Math.max(0, ...results.map((r) => r.check.length));
  const lines = [header, ''];
  for (const r of results) {
    lines.push(`${MARK[r.status]}  ${r.check.padEnd(width)}  ${r.message}`);
    if (r.fix && r.status !== 'ok') lines.push(`${' '.repeat(width + 8)}fix: ${r.fix}`);
  }
  const c = countResults(results);
  lines.push('', DOCTOR_STATUSES.map((s) => `${c[s]} ${s}`).join(', '));
  return lines.join('\n');
}
