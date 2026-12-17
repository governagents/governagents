/**
 * The readings the build computed for the built-in detectors' patterns
 * (`src/secrets/regex-readings.generated.ts`, written by `scripts/gen-regex-readings.ts`). The engine uses an entry only
 * for exactly its flags, source and keywords (`test/secrets-engine-differential.test.ts` proves a changed pattern is read
 * again); this file proves every entry is what the reader reads today, so the engine never takes a stale one, and that
 * the file is what the generator writes (run it after `port-secret-rules.ts` changes the catalog, or after a change to
 * the reader).
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { READINGS_PATH, readings, render, tablesOf } from '../scripts/gen-regex-readings';
import { BUILTIN_DETECTORS } from '../src/classify';
import { REGEX_READINGS } from '../src/secrets/regex-readings.generated';
import { anchorOf, asciiTableHex, asciiTableOfHex, atomAsciiTable, requiredChars } from '../src/secrets/required-chars';

describe('the generated regex readings', () => {
  it('are what the generator writes (bun packages/policy/scripts/gen-regex-readings.ts)', () => {
    expect(readFileSync(READINGS_PATH, 'utf8')).toBe(render(readings()));
  });

  it('hold one entry for every built-in detector, equal to what the reader reads from its pattern now', () => {
    const key = (flags: string, keywords: readonly string[], source: string) => `${flags}\u0000${keywords.join('\u0001')}\u0000${source}`;
    const byKey = new Map(REGEX_READINGS.map((r) => [key(r.flags, r.keywords, r.source), r]));
    let anchored = 0;
    for (const d of BUILTIN_DETECTORS) {
      const r = byKey.get(key(d.re.flags, d.keywords ?? [], d.re.source));
      expect([d.id, r !== undefined]).toEqual([d.id, true]);
      const anchor = anchorOf(d.re, d.keywords ?? []);
      expect([d.id, r!.required, r!.anchor, r!.tables]).toEqual([d.id, requiredChars(d.re), anchor, tablesOf(anchor)]);
      if (anchor) anchored += 1;
    }
    expect(anchored).toBeGreaterThan(60);
  });

  it('carry each atom\'s ASCII table as the regex engine answers it, and as the reader evaluates it', () => {
    let tables = 0;
    for (const r of REGEX_READINGS) {
      for (const [src, hex] of Object.entries(r.tables)) {
        tables += 1;
        const t = asciiTableOfHex(hex)!;
        const re = new RegExp(`^(?:${src})$`, r.anchor!.atomFlags);
        expect([r.id, src, [...t]]).toEqual([r.id, src, Array.from({ length: 128 }, (_, c) => (re.test(String.fromCharCode(c)) ? 1 : 0))]);
        expect([r.id, src, [...(atomAsciiTable(src, r.anchor!.atomFlags) ?? [])]]).toEqual([r.id, src, [...t]]);
      }
    }
    expect(tables).toBeGreaterThan(100);
  });

  it('write a table as 32 hex digits and read it back, refusing anything else', () => {
    const t = Uint8Array.from({ length: 128 }, (_, c) => (c % 3 === 0 || c === 127 ? 1 : 0));
    const hex = asciiTableHex(t);
    expect(hex).toMatch(/^[0-9a-f]{32}$/);
    expect([...asciiTableOfHex(hex)!]).toEqual([...t]);
    for (const bad of ['', '0'.repeat(31), '0'.repeat(33), `${'0'.repeat(31)}g`, `${'0'.repeat(31)}-`]) expect(asciiTableOfHex(bad)).toBeNull();
  });
});
