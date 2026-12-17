/**
 * Govern Agents' own token family in the detector catalog.
 *
 * The spec puts these cases in `secrets-classes.test.ts`, which owns and was writing
 * at the same time; they live here so the two steps do not edit one file at once, and can be
 * folded in when both have merged.
 *
 *   - every kind (`swy<letter>_`, including a letter no kind uses yet) is detected, on every
 *     shape of text a surface carries, by `secret.swayantra-token`, at high confidence;
 *   - a value whose checksum fails is a placeholder: no finding, so it causes no deny;
 *   - the forms minted before the family are detected by their own rules, also high;
 *   - this package's checksum is the family's (the minting side is
 *     `@swayantra/agent-identity/token-family`; `apps/app/test/token-family-conformance.test.ts`
 *     checks the two against each other with real minted tokens).
 */
import { describe, expect, it } from 'bun:test';
import { BUILTIN_DETECTORS, classifyArguments, redactText, scanText } from '../src/classify';
import { SECRET_CLASS_TABLE } from '../src/secrets/classes';
import { SECRET_RULES } from '../src/secrets/rules.generated';
import { findSecrets, swyTokenChecksum, VALIDATORS } from '../src/secrets/rule';
import { SWAYANTRA_TOKEN_RULE_IDS } from '../src/secrets/swayantra-tokens';

const FAMILY = 'secret.swayantra-token';
const B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const B64URL = `${B62}-_`;
const pick = (alphabet: string, n: number) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => alphabet[b % alphabet.length]).join('');
/** A random-kind token: 32 base62 characters and the family checksum. */
const randomToken = (letter: string) => {
  const body = pick(B62, 32);
  return `swy${letter}_${body}${swyTokenChecksum(body)}`;
};
/** A signed-kind token: `<base64url(claims)>.<86-character signature>` and the checksum. */
const signedToken = (letter: string, claimsJson = '{"v":1,"iss":"agent-root","sub":"agent-child"}') => {
  const body = `${Buffer.from(claimsJson).toString('base64url')}.${pick(B64URL, 86)}`;
  return `swy${letter}_${body}${swyTokenChecksum(body)}`;
};
const flipLast = (t: string) => t.slice(0, -1) + (t.endsWith('A') ? 'B' : 'A');

/** The kinds the table defines (`@swayantra/agent-identity/token-family`), by letter. */
const RANDOM_LETTERS = { api: 'a', gateway: 'g', cli: 'c', fleet: 'f', enrollment: 'e', 'approval-link': 'v' } as const;
const SIGNED_LETTERS = { delegation: 'd', license: 'o' } as const;

const secretFindings = (text: string) => scanText(text).filter((f) => f.cls === 'secret');

describe('the family rule', () => {
  const rule = SECRET_RULES.find((r) => r.id === FAMILY)!;

  it('is in the catalog and in BUILTIN_DETECTORS (the proxy, the tenant profile and the hook all start from it)', () => {
    expect(rule).toBeDefined();
    expect(rule.validate).toBe('swy-checksum');
    expect(BUILTIN_DETECTORS.some((d) => d.id === FAMILY)).toBe(true);
    for (const id of SWAYANTRA_TOKEN_RULE_IDS) expect({ id, inCatalog: SECRET_RULES.some((r) => r.id === id) }).toEqual({ id, inCatalog: true });
  });

  it('every kind is detected high, on every shape of text a surface carries', () => {
    const tokens = [
      ...Object.values(RANDOM_LETTERS).map(randomToken),
      ...Object.values(SIGNED_LETTERS).map((l) => signedToken(l)),
      randomToken('q'), // a kind a later step adds: still a Govern Agents token
    ];
    for (const token of tokens) {
      for (const text of [
        token,
        `curl -H "Authorization: Bearer ${token}" https://app.swayantra.example/t/acme/api/v1/decisions`,
        `export SWAYANTRA_TOKEN=${token}`,
        `{"headers":{"x-swayantra-delegation":"${token}"}}`,
        `open https://app.swayantra.example/t/acme/approve/${token}?from=email`,
        `MY_TOKEN_${token}`,
        `...${'pad '.repeat(6_000)}${token}`,
      ]) {
        const found = secretFindings(text);
        expect({ token: token.slice(0, 8), text: text.slice(0, 24), ids: found.map((f) => f.detector) }).toEqual({ token: token.slice(0, 8), text: text.slice(0, 24), ids: [FAMILY] });
        const f = found[0]!;
        expect(text.slice(f.valueStart ?? f.start, f.valueEnd ?? f.end)).toBe(token);
      }
    }
    expect(SECRET_CLASS_TABLE[FAMILY]).toMatchObject({ confidence: 'high' });
  });

  it('a long signed token (a license with many tenants and features) keeps its full extent', () => {
    const claims = JSON.stringify({ v: 1, licensee: 'Big Co', tenants: Array.from({ length: 120 }, (_, i) => `tenant-${i}`), features: ['*'] });
    const token = signedToken('o', claims);
    expect(token.length).toBeGreaterThan(1_500);
    const found = secretFindings(`SWAYANTRA_LICENSE=${token}`);
    expect(found.map((f) => f.detector)).toEqual([FAMILY]);
    expect(found[0]!.end - (found[0]!.valueStart ?? found[0]!.start)).toBe(token.length);
  });

  it('a value with a bad checksum is a placeholder: no finding, so no deny', () => {
    for (const token of [randomToken('a'), randomToken('c'), signedToken('d'), signedToken('o')]) {
      const bad = flipLast(token);
      expect(VALIDATORS['swy-checksum'](token)).toBe(true);
      expect(VALIDATORS['swy-checksum'](bad)).toBe(false);
      expect(secretFindings(`token ${bad} end`)).toEqual([]);
      expect(classifyArguments({ value: bad })).not.toContain('secret');
    }
    for (const placeholder of [`swya_${'x'.repeat(38)}`, 'swya_${SWAYANTRA_API_TOKEN}', 'swyc_<token>', 'swya_3kP9...', `swyv_${'0'.repeat(38)}`]) {
      expect({ placeholder, found: secretFindings(placeholder).map((f) => f.detector) }).toEqual({ placeholder, found: [] });
    }
  });

  it('the checksum is the whole test: a real token whose random body holds a placeholder marker is still found', () => {
    for (const marker of ['xXxX', 'XXXX', 'xxxxx', 'Example', 'REDACTED']) {
      const body = `${marker}${pick(B62, 32 - marker.length)}`;
      const token = `swya_${body}${swyTokenChecksum(body)}`;
      expect({ marker, ids: secretFindings(`Authorization: Bearer ${token}`).map((f) => f.detector) }).toEqual({ marker, ids: [FAMILY] });
    }
  });

  it('the validator matches the documented checksum (CRC-32 check value 0xCBF43926 in base62)', () => {
    let v = 0xcbf43926;
    let expected = '';
    for (let i = 0; i < 6; i++) { expected = B62[v % 62] + expected; v = Math.floor(v / 62); }
    expect(swyTokenChecksum('123456789')).toBe(expected);
    expect(swyTokenChecksum('')).toBe('000000');
    expect(findSecrets(rule, `swyz_123456789${expected}`).length).toBe(1);
  });

  it('redaction masks the whole token', () => {
    const token = randomToken('a');
    expect(redactText(`Bearer ${token} ok`).text).not.toContain(token.slice(5, 20));
  });
});

describe('the forms minted before the family', () => {
  const hex = pick('0123456789abcdef', 64);
  const b64 = pick(B64URL, 42) + 'A';
  const legacy: Record<string, string> = {
    'secret.swayantra-legacy-api-token': `Authorization: Bearer swyt_acme-corp_${b64}`,
    'secret.swayantra-legacy-gateway-token': `Authorization: Bearer swy_acme_${b64}`,
    'secret.swayantra-legacy-enrollment-token': `{"token":"syet_${b64}"}`,
    'secret.swayantra-legacy-approval-link': `https://app.swayantra.example/t/acme/approve/syal_${hex}`,
    'secret.swayantra-legacy-delegation-token': `x-swayantra-delegation: syd1.${Buffer.from('{"v":1,"iss":"a","sub":"b"}').toString('base64url')}.${pick(B64URL, 86)}`,
    'secret.swayantra-legacy-license': `SWAYANTRA_LICENSE=syl1.${Buffer.from('{"v":1,"kid":"lic_1"}').toString('base64url')}.${pick(B64URL, 86)}`,
  };

  for (const [id, text] of Object.entries(legacy)) {
    it(`${id}: detected high, by its own rule`, () => {
      expect(secretFindings(text).map((f) => f.detector)).toEqual([id]);
      expect(SECRET_CLASS_TABLE[id]).toMatchObject({ confidence: 'high' });
    });
  }

  it('repo test values in the old forms are not findings', () => {
    for (const v of ['Bearer swyt_nope_xyz', 'Bearer swyt_acme_x', 'Bearer swy_nope_nope', 'syet_not-a-real-enrollment-token', '/approve/syal_0123456789abcdef', 'x-swayantra-delegation: syd1.nope', '# Paste the syl1... token']) {
      expect({ v, found: secretFindings(v).filter((f) => f.detector.startsWith('secret.swayantra')).map((f) => f.detector) }).toEqual({ v, found: [] });
    }
  });
});
