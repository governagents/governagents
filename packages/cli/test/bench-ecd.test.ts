import { expect, it } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

it('runs the compiled digest benchmark and writes its measured report', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sy-bench-ecd-report-'));
  try {
    const reportPath = path.join(dir, 'report.json');
    const child = Bun.spawn([process.execPath, path.resolve(import.meta.dir, '../scripts/bench-ecd.ts'), '--runs', '10', '--out', reportPath], { stdout: 'pipe', stderr: 'pipe' });
    const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    expect({ code, stderr }).toEqual({ code: 0, stderr: '' });
    const report = JSON.parse(readFileSync(reportPath, 'utf8'));
    expect(report).toMatchObject({ platform: `${process.platform}-${process.arch}`, runs: 10, commands: process.platform === 'win32' ? 10 : 5, binary: `compiled bun-${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch}`, budgetMs: 5 });
    for (const key of ['p50', 'p95', 'p99', 'max']) expect(Number.isFinite(report[key])).toBe(true);
    expect(report.withinBudget).toBe(report.p99 <= report.budgetMs);
    expect(JSON.parse(stdout.trim().split('\n')[0]!)).toEqual(report);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 30_000);
