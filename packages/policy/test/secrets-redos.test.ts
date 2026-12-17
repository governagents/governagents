import { describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildCatalog, compileRuleFiles, probeEntries, probeIsolated, ruleFiles, type ProbeEntry } from '../scripts/port-secret-rules';
import { translateRe2 } from '../src/secrets/re2';
import { PROBE_BUDGET_MS, probeInputs, probeRegex, probeSamples, staticRedosCheck, type RedosIssue } from '../src/secrets/redos';
import type { SecretRuleFile, SecretRuleSpec } from '../src/secrets/rule';

const kinds = (pattern: string) => staticRedosCheck(translateRe2(pattern).ast).map((i) => i.kind);
const seeded = (spec: Partial<SecretRuleSpec> & Pick<SecretRuleSpec, 'regex'>): SecretRuleFile => ({
  source: 'clean-room',
  licence: 'Apache-2.0',
  sourceCommit: null,
  rules: [{ id: 'secret.seeded', description: 'seeded rule', keywords: ['token='], confidence: 'low', secretClass: 'live', providerHosts: [], ...spec }],
});

describe('every catalog rule passes the ReDoS check', () => {
  const { rules, errors } = compileRuleFiles(ruleFiles());

  it('passes the static nested-quantifier check (no compile errors at all)', () => {
    expect(errors).toEqual([]);
    expect(rules.length).toBeGreaterThan(0);
  });

  it('passes the timed probe within its budget, allow patterns included, in an isolated process', () => {
    const entries = rules.flatMap(probeEntries);
    expect(entries.length).toBeGreaterThan(rules.length);
    const outcomes = probeIsolated(entries);
    const failed = outcomes.filter((o) => !o.ok);
    expect(failed).toEqual([]);
    for (const o of outcomes) expect(o.ms).toBeLessThanOrEqual(PROBE_BUDGET_MS);
  }, 60_000);
});

describe('seeded rules fail it', () => {
  it('a nested-quantifier rule fails the static check and never reaches the probe', () => {
    const { rules, errors } = compileRuleFiles([seeded({ regex: String.raw`(?i)token=([a-z0-9]+)+$`, secretGroup: 1 })]);
    expect(rules).toEqual([]);
    expect(errors).toEqual([expect.stringMatching(/^secret\.seeded \(clean-room\): ReDoS \(nested-quantifier\)/)]);
    const out = buildCatalog([seeded({ regex: String.raw`(\w+\s?)*$` })], { previous: null });
    expect(out.ok).toBe(false);
    expect(out.probes).toEqual([]);
  });

  it('an overlapping alternation under a repetition fails the static check', () => {
    expect(compileRuleFiles([seeded({ regex: String.raw`token=(?:a|ab)*c` })]).errors.join('\n')).toMatch(/overlapping-alternation/);
  });

  it('an allow pattern is checked too', () => {
    expect(compileRuleFiles([seeded({ regex: 'token=x', allow: [String.raw`^(a+)+$`] })]).errors.join('\n')).toMatch(/allow 0: ReDoS \(nested-quantifier\)/);
  });

  it('a quadratic rule passes the static check but fails the timed probe', () => {
    const file = seeded({ regex: '[a-z]+=', keywords: [] });
    expect(compileRuleFiles([file]).errors).toEqual([]);
    const out = buildCatalog([file], { previous: null });
    expect(out.ok).toBe(false);
    expect(out.problems.join('\n')).toMatch(/^secret\.seeded: ReDoS \(probe\): .* took \d+(\.\d+)? ms/m);
  }, 60_000);
});

describe('staticRedosCheck', () => {
  const flagged: Array<[string, RedosIssue['kind']]> = [
    ['(a+)+$', 'nested-quantifier'],
    ['([a-z]+)*=', 'nested-quantifier'],
    [String.raw`(\w+\s?)*$`, 'nested-quantifier'],
    ['(a?){2,9}', 'nested-quantifier'],
    [String.raw`(?:\s*,\s*)+x`, 'nested-quantifier'],
    ['(?:a|a)+', 'overlapping-alternation'],
    ['(?:x?|y?)+z', 'overlapping-alternation'],
    ['(?:(?:ab)|(?:cd)*)+', 'nested-quantifier'],
    ['(?:x|y|)+', 'nested-quantifier'],
    ['(?:a(?:b|c)|(?:x|)y)+', 'nested-quantifier'],
  ];
  for (const [p, kind] of flagged) it(`flags ${p}`, () => expect(kinds(p)).toContain(kind));

  const safe = [
    '(?:-[a-z0-9]+)+',
    String.raw`(?:[a-z]+\.)*com`,
    '(?:[a-z0-9]{4}-){3}',
    String.raw`FlyV1 (fm2_[A-Za-z0-9+/=]{20,})(?:,fm2_[A-Za-z0-9+/=]{20,})*`,
    '(?:ab|cd)+',
    '(?:a+)?',
    String.raw`\bHRKU-[0-9A-Za-z_-]{20,128}`,
    '[a-z]+=',
    String.raw`(?:\bx|y\b)+`,
    '(?:-(?:)[a-z]+)+',
    '(?:,(?:a|b)+)+',
    '(?:a{0}b)+',
  ];
  for (const p of safe) it(`passes ${p}`, () => expect(kinds(p)).toEqual([]));
});

describe('probe inputs', () => {
  it('samples characters from the pattern and keywords in both cases', () => {
    const t = translateRe2(String.raw`(?i)token=[0-9a-f]{8}`);
    const samples = probeSamples(t.ast);
    expect(samples).toEqual(expect.arrayContaining(['t', 'T', '=', '0', '9', 'a', 'f']));
    const inputs = probeInputs(samples, ['token'], 64);
    expect(inputs.every((i) => i.text.length <= 64)).toBe(true);
    expect(inputs.map((i) => i.name)).toEqual(expect.arrayContaining(['"token" repeated', '"TOKEN=" repeated', 'legacy probe', 'sample cycle']));
  });
  it('probes a linear pattern under budget and reports the slowest input', () => {
    const r = probeRegex(/HRKU-[0-9A-Za-z]{20}/, ['a', 'H'], ['hrku-'], { sizes: [256] });
    expect(r.ok).toBe(true);
    expect(r.worst).toMatch(/at 256 chars$/);
    expect(r.failure).toBeUndefined();
  });
  it('fails a pattern over budget', () => {
    const r = probeRegex(/[a-z]+=/, ['a'], [], { sizes: [4096], budgetMs: 0.0001 });
    expect(r.ok).toBe(false);
    expect(r.failure?.size).toBe(4096);
  });
});

describe('probeIsolated', () => {
  const dir = mkdtempSync(join(tmpdir(), 'secret-probe-'));
  const entry = (key: string): ProbeEntry => ({ key, source: 'x', flags: 'g', samples: ['x'], keywords: [] });

  it('kills a child that passes the hard timeout, fails that entry and probes the rest in a new child', () => {
    const child = join(dir, 'hang.ts');
    writeFileSync(
      child,
      [
        "import { readFileSync, writeSync } from 'node:fs';",
        "const { entries } = JSON.parse(readFileSync(0, 'utf8'));",
        'for (const e of entries) {',
        '  writeSync(1, `start\\t${e.key}\\n`);',
        "  if (e.key === 'secret.hang') for (;;) {}",
        '  writeSync(1, `done\\t${e.key}\\t1\\t0.5\\tslowest: x\\n`);',
        '}',
      ].join('\n'),
    );
    const out = probeIsolated([entry('secret.a'), entry('secret.hang'), entry('secret.b')], { hardTimeoutMs: 1500, command: [process.execPath, child] });
    expect(out.map((o) => [o.key, o.ok])).toEqual([['secret.a', true], ['secret.hang', false], ['secret.b', true]]);
    expect(out[1]!.detail).toMatch(/hard timeout of 1500 ms/);
  }, 20_000);

  it('fails every remaining entry when the child exits without results', () => {
    const child = join(dir, 'crash.ts');
    writeFileSync(child, "console.error('boom'); process.exit(3);\n");
    const out = probeIsolated([entry('secret.a'), entry('secret.b')], { command: [process.execPath, child] });
    expect(out.every((o) => !o.ok && /exited 3: boom/.test(o.detail))).toBe(true);
  });

  it('cleans up', () => {
    rmSync(dir, { recursive: true, force: true });
  });
});
