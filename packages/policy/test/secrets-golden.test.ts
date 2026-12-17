/**
 * Golden test for the secret-detector catalog: every
 * manifest id has a true-positive and a placeholder-negative fixture, each true
 * positive is detected with the expected secret, each negative is not, and the
 * generated files are in sync with a fresh run of the build pipeline.
 */
import { describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildCatalog,
  CATALOG_VERSION,
  CHUNK_BYTES,
  checkCatalog,
  decodeFixture,
  decodeText,
  encodeFixture,
  encodeText,
  PATHS,
  renderFixture,
  versionProblem,
  type BuildOutput,
  type EncodedFixture,
  type Manifest,
} from '../scripts/port-secret-rules';
import { findSecrets, keywordHit } from '../src/secrets/rule';
import { SECRET_CATALOG_HASH, SECRET_CATALOG_VERSION, SECRET_RULES } from '../src/secrets/rules.generated';

const manifest = JSON.parse(readFileSync(PATHS.manifest, 'utf8')) as Manifest;
const fixtureFiles = readdirSync(PATHS.fixtures).filter((f) => f.endsWith('.json')).sort();
const rulesById = new Map(SECRET_RULES.map((r) => [r.id, r]));
const MAX_CHUNK = Math.ceil(CHUNK_BYTES / 3) * 4;

describe('manifest and generated catalog', () => {
  it('list the same rules, in the same order, under the same version and hash', () => {
    expect(SECRET_RULES.map((r) => r.id)).toEqual(manifest.rules.map((r) => r.id));
    expect(SECRET_CATALOG_VERSION).toBe(manifest.catalogVersion);
    expect(SECRET_CATALOG_VERSION).toBe(CATALOG_VERSION);
    expect(SECRET_CATALOG_HASH).toBe(manifest.catalogHash);
    expect(new Set(manifest.rules.map((r) => r.id)).size).toBe(manifest.rules.length);
  });

  it('every manifest id has a fixture file, and every fixture file names a manifest id', () => {
    expect(fixtureFiles).toEqual(manifest.rules.map((r) => `${r.id}.json`).sort());
  });
});

describe('fixtures', () => {
  for (const file of fixtureFiles) {
    const text = readFileSync(join(PATHS.fixtures, file), 'utf8');
    const encoded = JSON.parse(text) as EncodedFixture;
    const id = file.replace(/\.json$/, '');
    const rule = rulesById.get(id);

    describe(id, () => {
      it('is a base64-chunked fixture for its own rule, with at least one of each kind', () => {
        expect(encoded.rule).toBe(id);
        expect(rule).toBeDefined();
        expect(encoded.truePositives.length).toBeGreaterThan(0);
        expect(encoded.placeholderNegatives.length).toBeGreaterThan(0);
        const chunks = [...encoded.truePositives.flatMap((t) => [...t.input, ...t.expect]), ...encoded.placeholderNegatives.flatMap((n) => n.input)];
        for (const c of chunks) {
          expect(c).toMatch(/^[A-Za-z0-9+/]*={0,2}$/);
          expect(c.length).toBeLessThanOrEqual(MAX_CHUNK);
        }
        expect(renderFixture(encoded)).toBe(text);
      });

      const plain = decodeFixture(encoded);
      for (const [i, tp] of plain.truePositives.entries()) {
        it(`detects true positive ${i + 1} (${tp.note})`, () => {
          const found = findSecrets(rule!, tp.input);
          expect(found.map((f) => tp.input.slice(f.secretStart, f.secretEnd))).toContain(tp.expect);
          // The prefilter only runs a rule when one of its keywords appears.
          expect(keywordHit(rule!, tp.input.toLowerCase())).toBe(true);
        });
      }
      for (const [i, neg] of plain.placeholderNegatives.entries()) {
        it(`does not detect placeholder negative ${i + 1} (${neg.note})`, () => {
          expect(findSecrets(rule!, neg.input)).toEqual([]);
        });
      }
    });
  }
});

describe('build pipeline', () => {
  // One fresh run (it probes every rule in a child process) shared by the in-process checks.
  let fresh: BuildOutput | undefined;
  const freshBuild = () => (fresh ??= buildCatalog());

  it('the committed generated files match a fresh run (--check), in process', () => {
    expect(checkCatalog(freshBuild())).toEqual([]);
  }, 60_000);

  it('`bun packages/policy/scripts/port-secret-rules.ts --check` exits 0', () => {
    const res = spawnSync(process.execPath, [PATHS.script, '--check'], { encoding: 'utf8' });
    expect(res.stderr).toBe('');
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/up to date/);
  }, 60_000);

  it('--check reports a generated file that drifted', () => {
    const out = freshBuild();
    expect(checkCatalog({ ...out, generated: `${out.generated}// drift\n` })).toEqual([expect.stringMatching(/rules\.generated\.ts is out of date/)]);
    expect(checkCatalog({ ...out, manifest: '{}\n' })).toEqual([expect.stringMatching(/manifest\.json is out of date/)]);
  }, 60_000);

  it('refuses a changed catalog under an unchanged or lower version', () => {
    expect(versionProblem(null, 1, 'sha256:a')).toBeNull();
    expect(versionProblem({ catalogVersion: 1, catalogHash: 'sha256:a' }, 1, 'sha256:a')).toBeNull();
    expect(versionProblem({ catalogVersion: 1, catalogHash: 'sha256:a' }, 2, 'sha256:b')).toBeNull();
    expect(versionProblem({ catalogVersion: 1, catalogHash: 'sha256:a' }, 1, 'sha256:b')).toMatch(/bump CATALOG_VERSION/);
    expect(versionProblem({ catalogVersion: 3, catalogHash: 'sha256:a' }, 2, 'sha256:a')).toMatch(/lower than the committed 3/);
    const out = buildCatalog(undefined, { previous: { ...manifest, catalogHash: 'sha256:other' } });
    expect(out.ok).toBe(false);
    expect(out.problems).toEqual([expect.stringMatching(/bump CATALOG_VERSION/)]);
  }, 60_000);
});

describe('fixture encoding', () => {
  it('round-trips text, multi-byte characters split across chunks included', () => {
    const s = 'clé: ⟦secret⟧ ünïcode';
    const chunks = encodeText(s);
    expect(chunks.every((c) => Buffer.from(c, 'base64').length <= CHUNK_BYTES)).toBe(true);
    expect(decodeText(chunks)).toBe(s);
    expect(encodeText('')).toEqual([]);
  });

  it('refuses an unknown encoding', () => {
    expect(() => decodeFixture({ rule: 'secret.x', encoding: 'plain' as 'base64-chunks-v1', truePositives: [], placeholderNegatives: [] })).toThrow(/unknown fixture encoding/);
  });

  it('`--encode-fixture` turns a plain fixture into the committed form', () => {
    const plain = { rule: 'secret.x', truePositives: [{ note: 'n', input: 'k=v-1234', expect: 'v-1234' }], placeholderNegatives: [{ note: 'm', input: 'k=<v>' }] };
    const res = spawnSync(process.execPath, [PATHS.script, '--encode-fixture'], { input: JSON.stringify(plain), encoding: 'utf8' });
    expect(res.status).toBe(0);
    expect(res.stdout).toBe(renderFixture(encodeFixture(plain)));
    expect(decodeFixture(JSON.parse(res.stdout) as EncodedFixture)).toEqual(plain);
  });
});
