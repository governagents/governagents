/**
 * The detector quality report: `scripts/secret-quality.ts`
 * scores our labelled corpus, and CredData when given, and prints recall and
 * precision. The 95 % / 90 % gate turns on in 2.7 (`--gate`).
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  codePointIndex,
  combine,
  CORPUS_PATH,
  CREDDATA_COMMIT,
  CREDDATA_MAX_SKIPPED,
  credDataGateProblems,
  credDataLicenceProblems,
  meetsTargets,
  parseCsvLine,
  run,
  readCorpus,
  readCredDataMeta,
  renderReport,
  scoreCorpus,
  scoreCredData,
  scoreText,
  TARGETS,
} from '../scripts/secret-quality';

const SCRIPT = join(import.meta.dir, '..', 'scripts', 'secret-quality.ts');
const fake = (...parts: string[]) => parts.join('');
const LIVE = fake('sk_', 'live_', 'Zq8R2mXv7LpK4nTd9WcY3bHf');

describe('the labelled corpus', () => {
  const rows = readCorpus();

  it('is base64-chunked, with unique ids, positives and negatives, and every expected value inside its text', () => {
    for (const line of readFileSync(CORPUS_PATH, 'utf8').split('\n').filter(Boolean)) {
      const r = JSON.parse(line) as { text: string[]; secrets: string[][] };
      for (const c of [...r.text, ...r.secrets.flat()]) expect(c.length).toBeLessThanOrEqual(8);
    }
    expect(new Set(rows.map((r) => r.id)).size).toBe(rows.length);
    expect(rows.filter((r) => r.secrets.length > 0).length).toBeGreaterThan(50);
    expect(rows.filter((r) => r.secrets.length === 0).length).toBeGreaterThan(30);
    for (const r of rows) for (const s of r.secrets) expect({ id: r.id, inside: r.text.includes(s) }).toEqual({ id: r.id, inside: true });
  });

  it('is scored with recall and precision, and the report names misses by id, never by value', () => {
    const report = scoreCorpus(rows);
    expect(report.texts).toBe(rows.length);
    expect(report.tp + report.fn).toBe(rows.reduce((n, r) => n + r.secrets.length, 0));
    expect(report.recall).toBeGreaterThan(0.9);
    expect(report.precision).toBeGreaterThan(0.9);
    // The known gaps are labelled as such, so the number stays honest.
    for (const m of report.misses) expect(m.note).toMatch(/known gap/);
  });
});

describe('scoring', () => {
  it('counts a found value, a missed value and an unexpected finding', () => {
    expect(scoreText(`k=${LIVE}`, [LIVE])).toMatchObject({ tp: 1, fn: 0, fp: 0 });
    expect(scoreText('nothing here', ['nothing'])).toMatchObject({ tp: 0, fn: 1, fp: 0, missed: [0] });
    expect(scoreText(`k=${LIVE}`, [])).toMatchObject({ tp: 0, fn: 0, fp: 1, extra: ['secret.stripe-live-key'] });
    // A widened mask (Bearer <key>) still counts as finding the value it covers.
    expect(scoreText(`Authorization: Bearer ${LIVE}`, [LIVE])).toMatchObject({ tp: 1, fp: 0 });
    expect(() => scoreText('abc', ['xyz'])).toThrow(/does not occur/);
  });

  it('the targets are the plan\'s, and meetsTargets combines every set', () => {
    expect(TARGETS).toEqual({ recall: 0.95, precision: 0.9 });
    const set = (tp: number, fn: number, fp: number) => ({ name: 's', texts: 1, tp, fn, fp, recall: 0, precision: 0, misses: [], falsePositives: [] });
    expect(meetsTargets([set(95, 5, 10)])).toBe(true);
    expect(meetsTargets([set(94, 6, 0)])).toBe(false);
    expect(meetsTargets([set(90, 0, 11)])).toBe(false);
    expect(meetsTargets([set(50, 0, 0), set(45, 5, 0)])).toBe(true);
  });
});

describe('CredData', () => {
  const APACHE = '                                 Apache License\n                           Version 2.0, January 2004\n';

  function credDataDir(): string {
    const dir = mkdtempSync(join(tmpdir(), 'creddata-'));
    writeFileSync(join(dir, 'LICENSE'), APACHE);
    mkdirSync(join(dir, 'meta'));
    mkdirSync(join(dir, 'data', 'r1', 'src'), { recursive: true });
    writeFileSync(join(dir, 'data', 'r1', 'src', 'f1.env'), [`STRIPE_SECRET_KEY=${LIVE}`, 'NODE_ENV=production', 'note="hello, world"', 'TOKEN=abc'].join('\n'));
    const header = 'Id,FileID,Domain,RepoName,FilePath,LineStart,LineEnd,GroundTruth,ValueStart,ValueEnd,CryptographyKey,PredefinedPattern,Category';
    writeFileSync(
      join(dir, 'meta', 'r1.csv'),
      [
        header,
        `1,f1,GitHub,r1,data/r1/src/f1.env,1,1,T,18,${18 + LIVE.length},,,Key`,
        '2,f1,GitHub,r1,data/r1/src/f1.env,2,2,F,,,,,Key',
        '3,f1,GitHub,r1,"data/r1/src/f1.env",4,4,T,6,9,,,Token',
        '4,f9,GitHub,r1,data/r1/src/missing.py,1,1,T,0,4,,,Key',
      ].join('\n'),
    );
    return dir;
  }

  it('reads the meta rows, quoted fields included', () => {
    expect(parseCsvLine('a,"b,c",,"d ""q"""')).toEqual(['a', 'b,c', '', 'd "q"']);
    const dir = credDataDir();
    try {
      const rows = readCredDataMeta(dir);
      expect(rows.map((r) => [r.id, r.positive, r.valueStart])).toEqual([['1', true, 18], ['2', false, null], ['3', true, 6], ['4', true, 0]]);
      expect(rows.map((r) => r.categories)).toEqual([['Key'], ['Key'], ['Token'], ['Key']]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('scores labelled lines and skips rows whose file is missing', () => {
    const dir = credDataDir();
    try {
      const r = scoreCredData(dir);
      expect(r).toMatchObject({ tp: 1, fn: 1, fp: 0, skipped: 1, texts: 3 });
      expect(r.misses.map((m) => m.id)).toEqual(['3']);
      // A rule with no finding shows no precision rather than 0 %.
      expect(renderReport([r], false).join('\n')).toMatch(/\n {4}Token: recall 0\.0 % \(0\/1\), precision n\/a \(0\/0\), 0 negative row\(s\)/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reads ValueStart and ValueEnd as code points, as CredData (Python) writes them, not UTF-16 units', () => {
    expect(codePointIndex('abc', 2)).toBe(2);
    expect(codePointIndex('\u{1F511}x', 1)).toBe(2);
    expect(codePointIndex('\u{1F511}x', 9)).toBe(3);
    const dir = credDataDir();
    try {
      // Eighty emoji before the value: CredData's offsets count each as one character, JavaScript as two, so the
      // raw offset lands eighty units before the value, inside the emoji, and the found key used to be a miss.
      const emoji = '\u{1F511}'.repeat(80);
      const line = `# ${emoji} STRIPE_SECRET_KEY=${LIVE}`;
      const cpStart = [...line].length - LIVE.length;
      writeFileSync(join(dir, 'data', 'r1', 'src', 'f2.env'), line);
      writeFileSync(join(dir, 'meta', 'r1.csv'), [readFileSync(join(dir, 'meta', 'r1.csv'), 'utf8').split('\n')[0], `5,f2,GitHub,r1,data/r1/src/f2.env,1,1,T,${cpStart},${cpStart + LIVE.length},,,Key`].join('\n'));
      expect(scoreCredData(dir)).toMatchObject({ tp: 1, fn: 0, fp: 0, texts: 1 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a finding that found a T value is never also a false positive of a negative row on the same line; findings on a negative row each count', () => {
    const dir = credDataDir();
    try {
      // One line: the key is labelled T, the variable name F (CredData marks both). The finding covers the
      // value and its mask reaches into the name, so before the fix it was a true positive and a false positive.
      const line = `Authorization: Bearer ${LIVE}`;
      const second = `TOKEN_A=${LIVE} TOKEN_B=${fake('rk_', 'live_', 'Hq2V8nWc5TzK1pRm7XyD4bLf')}`;
      writeFileSync(join(dir, 'data', 'r1', 'src', 'f3.txt'), [line, second].join('\n'));
      const at = line.indexOf(LIVE);
      writeFileSync(
        join(dir, 'meta', 'r1.csv'),
        [
          readFileSync(join(dir, 'meta', 'r1.csv'), 'utf8').split('\n')[0],
          `6,f3,GitHub,r1,data/r1/src/f3.txt,1,1,T,${at},${at + LIVE.length},,,Bearer Authorization:Auth`,
          `7,f3,GitHub,r1,data/r1/src/f3.txt,1,1,F,0,${at},,,Auth`,
          // A whole-line negative with two findings: two false positives, on one negative row.
          '8,f3,GitHub,r1,data/r1/src/f3.txt,2,2,F,,,,,Token',
        ].join('\n'),
      );
      const r = scoreCredData(dir);
      expect(r).toMatchObject({ tp: 1, fn: 0, fp: 2, fpRows: 1, negatives: 2, texts: 3 });
      expect(r.falsePositives.map((f) => f.id)).toEqual(['8', '8']);
      // Per CredData rule name: a row counts under each of its names.
      const cat = Object.fromEntries(r.categories.map((c) => [c.category, { tp: c.tp, fn: c.fn, fp: c.fp, negatives: c.negatives }]));
      expect(cat).toEqual({ 'Bearer Authorization': { tp: 1, fn: 0, fp: 0, negatives: 0 }, Auth: { tp: 1, fn: 0, fp: 0, negatives: 1 }, Token: { tp: 0, fn: 0, fp: 2, negatives: 1 } });
      const text = renderReport([r], true).join('\n');
      expect(text).toMatch(/negative rows: 2 scored, 1 with a false-positive finding \(2 findings\)/);
      expect(text).toMatch(/by CredData rule .*\n {4}(Bearer Authorization|Auth): recall 100\.0 % \(1\/1\)/);
      expect(text).not.toContain(LIVE);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('the gate fails closed on a partial download: no row scored, or more than 2 % skipped (review of 2.7)', async () => {
    const dir = credDataDir();
    const errors: string[] = [];
    const lines: string[] = [];
    const log = console.log;
    const error = console.error;
    console.log = (...a: unknown[]) => void lines.push(a.join(' '));
    console.error = (...a: unknown[]) => void errors.push(a.join(' '));
    try {
      // Every row's data file missing: 0 texts. The combined number would fall back to our corpus (which meets the targets).
      rmSync(join(dir, 'data'), { recursive: true });
      const empty = scoreCredData(dir);
      expect(empty).toMatchObject({ texts: 0, skipped: 4, tp: 0, fn: 0, fp: 0, recall: 0, precision: 0 });
      expect(meetsTargets([scoreCorpus(readCorpus()), empty])).toBe(true);
      expect(credDataGateProblems(empty).join('\n')).toMatch(/scored no labelled row \(4 skipped/);
      expect(await run(['--gate', '--creddata', dir], { requirePinned: false })).toBe(1);
      expect(errors.join('\n')).toMatch(/gate refused: CredData scored no labelled row/);
      expect(lines.join('\n')).toMatch(/0 texts, 0 expected secrets, 4 labelled row\(s\) skipped/);
      // Without --gate the report still runs (and says what was skipped).
      expect(await run(['--creddata', dir], { requirePinned: false })).toBe(0);
    } finally {
      console.log = log;
      console.error = error;
      rmSync(dir, { recursive: true, force: true });
    }
    // The skipped share: 2 % passes, more refuses.
    expect(CREDDATA_MAX_SKIPPED).toBe(0.02);
    expect(credDataGateProblems({ texts: 98, skipped: 2 })).toEqual([]);
    expect(credDataGateProblems({ texts: 97, skipped: 3 }).join('\n')).toMatch(/skipped 3 of 100 labelled rows \(3\.0 %, over 2 %\)/);
    // An empty set can never meet a target.
    expect(combine([{ name: 'empty', texts: 0, tp: 0, fn: 0, fp: 0, recall: 0, precision: 0, misses: [], falsePositives: [] }])).toMatchObject({ recall: 0, precision: 0 });
    expect(meetsTargets([{ name: 'empty', texts: 0, tp: 0, fn: 0, fp: 0, recall: 0, precision: 0, misses: [], falsePositives: [] }])).toBe(false);
  });

  it('the gate passes a complete download that meets the targets (unpinned only in this test)', async () => {
    const dir = credDataDir();
    const log = console.log;
    const error = console.error;
    console.log = () => {};
    console.error = () => {};
    try {
      // Drop the missing-file row and the known miss, so the fixture is complete and meets the targets.
      const meta = join(dir, 'meta', 'r1.csv');
      writeFileSync(meta, readFileSync(meta, 'utf8').split('\n').filter((l) => !/^(3|4),/.test(l)).join('\n'));
      // The approved tiered gate also needs a non-empty structured/Tier 1 denominator. Duplicate the found
      // fixture value on a separate labelled line with its provider category; no tier can pass by being empty.
      const source = join(dir, 'data', 'r1', 'src', 'f1.env');
      writeFileSync(source, readFileSync(source, 'utf8') + `\nSTRIPE_SECRET_KEY=${LIVE}`);
      writeFileSync(meta, readFileSync(meta, 'utf8') + `\n5,f1,GitHub,r1,data/r1/src/f1.env,5,5,T,18,${18 + LIVE.length},,,Stripe Credentials`);
      expect(scoreCredData(dir)).toMatchObject({ texts: 3, skipped: 0, tp: 2, fn: 0 });
      expect(await run(['--gate', '--creddata', dir], { requirePinned: false })).toBe(0);
    } finally {
      console.log = log;
      console.error = error;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('the licence check runs first: Apache-2.0 LICENSE, a meta directory and the pinned commit', () => {
    const dir = credDataDir();
    try {
      expect(credDataLicenceProblems(dir, { requirePinned: false })).toEqual([]);
      expect(credDataLicenceProblems(dir).join('\n')).toContain(`not the pinned ${CREDDATA_COMMIT}`);
      writeFileSync(join(dir, 'LICENSE'), 'MIT License\n');
      expect(credDataLicenceProblems(dir, { requirePinned: false }).join('\n')).toMatch(/not the Apache License 2\.0/);
      rmSync(join(dir, 'LICENSE'));
      rmSync(join(dir, 'meta'), { recursive: true });
      expect(credDataLicenceProblems(dir, { requirePinned: false })).toEqual([expect.stringMatching(/LICENSE is missing/), expect.stringMatching(/meta is missing/)]);
      // The CLI refuses an unpinned checkout before reading any data.
      const res = spawnSync(process.execPath, [SCRIPT, '--creddata', dir], { encoding: 'utf8' });
      expect(res.status).toBe(1);
      expect(res.stderr).toMatch(/LICENSE is missing/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('the script', () => {
  it('`bun packages/policy/scripts/secret-quality.ts` runs and reports recall and precision', () => {
    const res = spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' });
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/labelled corpus: \d+ texts, \d+ expected secrets/);
    expect(res.stdout).toMatch(/recall \d+\.\d %.*precision \d+\.\d %/);
    expect(res.stdout).toMatch(/gate off; pass --gate, as CI's secret-quality job does \(2\.7\)/);
    // Nothing key-shaped is printed.
    expect(res.stdout).not.toMatch(/sk_live_|ghp_|AKIA[0-9A-Z]{8}/);
  });

  it('runs in process: the report and JSON; the gate refuses to run without CredData (our corpus meets the targets today)', async () => {
    const lines: string[] = [];
    const errors: string[] = [];
    const log = console.log;
    const error = console.error;
    console.log = (...a: unknown[]) => void lines.push(a.join(' '));
    console.error = (...a: unknown[]) => void errors.push(a.join(' '));
    try {
      expect(await run([])).toBe(0);
      expect(await run(['--json'])).toBe(0);
      expect(await run(['--gate'])).toBe(1);
    } finally {
      console.log = log;
      console.error = error;
    }
    expect(lines.some((l) => /combined recall/.test(l))).toBe(true);
    expect(lines.some((l) => /CredData not measured/.test(l))).toBe(true);
    expect(lines.some((l) => l.includes('"targets"'))).toBe(true);
    expect(errors.some((l) => /--gate needs a CredData run/.test(l))).toBe(true);
    expect(meetsTargets([scoreCorpus(readCorpus())])).toBe(true);
  });

  it('--json is machine-readable, and the corpus round-trips through --decode-corpus and --encode-corpus', () => {
    const json = spawnSync(process.execPath, [SCRIPT, '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(json.stdout) as { combined: { recall: number; precision: number } };
    expect(parsed.combined.recall).toBeGreaterThan(0);
    const plain = spawnSync(process.execPath, [SCRIPT, '--decode-corpus'], { encoding: 'utf8' }).stdout;
    const encoded = spawnSync(process.execPath, [SCRIPT, '--encode-corpus'], { input: plain, encoding: 'utf8' }).stdout;
    expect(encoded).toBe(readFileSync(CORPUS_PATH, 'utf8'));
  });
});
