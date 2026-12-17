/**
 * Govern Agents' own token family: the checksum round trip,
 * a one-character change fails, the kinds table, and the legacy forms with their sunsets.
 */
import { describe, expect, it } from 'bun:test';
import {
  acceptedTokenForm,
  mintProxyCredential,
  proxyAwsAccessKeyId,
  proxyAwsKeyRoute,
  crc32,
  hasTokenPrefix,
  isSwyToken,
  LEGACY_TOKEN_FORMS,
  legacyFormAccepted,
  legacyTokenForm,
  mintSwyToken,
  mintProxyCredential,
  ONE_RELEASE_LEGACY_WINDOW_OPEN,
  parseSwyToken,
  proxyCredentialRoute,
  RESERVED_SWY_KIND_LETTERS,
  SWY_RANDOM_BODY_LENGTH,
  SWY_TOKEN_KIND_NAMES,
  SWY_TOKEN_KINDS,
  swyChecksum,
  swyKindForLetter,
  swyTokenDisplayPrefix,
  swyTokenPrefix,
  unwrapSwyToken,
  wrapSwyToken,
  type SwyTokenKind,
} from '../src/token-family';
import * as fromIndex from '../src/index';

const RANDOM_KINDS = SWY_TOKEN_KIND_NAMES.filter((k) => SWY_TOKEN_KINDS[k].form === 'random');
const SIGNED_KINDS = SWY_TOKEN_KIND_NAMES.filter((k) => SWY_TOKEN_KINDS[k].form === 'signed');
const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

/** Every single-character substitution of `token` at index `i` (a few alternatives per position). */
function mutations(token: string, i: number): string[] {
  const alts = ['A', 'z', '0', '_', '-', '.'].filter((c) => c !== token[i]);
  return alts.map((c) => token.slice(0, i) + c + token.slice(i + 1));
}

describe('CRC-32 and the checksum', () => {
  it('is the IEEE CRC-32 (the standard check value and zlib agree)', () => {
    expect(crc32('123456789')).toBe(0xcbf43926);
    expect(crc32('')).toBe(0);
    expect(crc32('The quick brown fox jumps over the lazy dog')).toBe(0x414fa339);
  });

  it('is 6 base62 characters, zero-padded, most significant first', () => {
    expect(swyChecksum('')).toBe('000000');
    expect(swyChecksum('123456789')).toMatch(/^[0-9A-Za-z]{6}$/);
    // 0xCBF43926 = 3421780262; in base62 with this alphabet:
    let v = 3421780262;
    let expected = '';
    for (let i = 0; i < 6; i++) { expected = ALNUM[v % 62] + expected; v = Math.floor(v / 62); }
    expect(swyChecksum('123456789')).toBe(expected);
  });
});

describe('the kinds table', () => {
  it('names API, gateway, CLI, fleet, enrollment, approval-link, delegation and license tokens', () => {
    expect([...SWY_TOKEN_KIND_NAMES].sort()).toEqual(['api', 'approval-link', 'approver-device', 'approver-pairing', 'cli', 'delegation', 'enrollment', 'fleet', 'gateway', 'lease', 'license', 'mcp-oauth-access', 'mcp-oauth-refresh', 'model-key', 'proxy']);
    for (const k of SWY_TOKEN_KIND_NAMES) {
      const spec = SWY_TOKEN_KINDS[k];
      expect(spec.kind).toBe(k);
      expect(spec.letter).toMatch(/^[a-z]$/);
      expect(spec.prefix).toBe(`swy${spec.letter}_`);
      expect(swyTokenPrefix(k)).toBe(spec.prefix);
      expect(swyKindForLetter(spec.letter)).toBe(k);
    }
  });

  it('uses each letter once and never a reserved one', () => {
    const letters = SWY_TOKEN_KIND_NAMES.map((k) => SWY_TOKEN_KINDS[k].letter);
    expect(new Set(letters).size).toBe(letters.length);
    for (const l of Object.keys(RESERVED_SWY_KIND_LETTERS)) expect(letters).not.toContain(l);
    expect(Object.keys(RESERVED_SWY_KIND_LETTERS)).toContain('t'); // never collide with legacy swyt_
  });

  it('keeps the CLI prefix (swyc_) and the fleet prefix (swyf_)', () => {
    expect(SWY_TOKEN_KINDS.cli.prefix).toBe('swyc_');
    expect(SWY_TOKEN_KINDS.fleet.prefix).toBe('swyf_');
    // MCP sign-in's access and refresh tokens.
    expect(SWY_TOKEN_KINDS['mcp-oauth-access'].prefix).toBe('swym_');
    expect(SWY_TOKEN_KINDS['mcp-oauth-refresh'].prefix).toBe('swyr_');
  });

  it('is re-exported from the package index', () => {
    expect(fromIndex.mintSwyToken).toBe(mintSwyToken);
    expect(fromIndex.parseSwyToken).toBe(parseSwyToken);
  });
});

describe('proxy credentials', () => {
  const tenant = 'f7bd3da3-fc2f-4b3c-a8f5-f53c7cf5cf4a';
  const lease = 'd1020947-e1de-4f2b-83df-93c26b527082';

  it('carries public routing ids and fresh random material inside the existing checksummed family', () => {
    const token = mintProxyCredential(tenant.toUpperCase(), lease);
    expect(token).toHaveLength(107);
    expect(token.startsWith(`swyp_${tenant.replaceAll('-', '')}${lease.replaceAll('-', '')}`)).toBe(true);
    expect(proxyCredentialRoute(token)).toEqual({ tenantId: tenant, leaseId: lease });
    expect(acceptedTokenForm('proxy', token)).toBe('family');
    expect(mintProxyCredential(tenant, lease)).not.toBe(token);
    expect(fromIndex.mintProxyCredential).toBe(mintProxyCredential);
  });

  it('rejects a single-character mutation anywhere in the routing ids, random material or checksum', () => {
    const token = mintProxyCredential(tenant, lease);
    for (let i = 0; i < token.length; i++) {
      for (const value of mutations(token, i)) expect(proxyCredentialRoute(value)).toBeNull();
    }
    expect(proxyCredentialRoute(token + '0')).toBeNull();
    expect(proxyCredentialRoute(mintSwyToken('lease'))).toBeNull();
  });

  it('refuses malformed routing ids and bodies rather than guessing a tenant', () => {
    expect(() => mintProxyCredential('not-a-tenant', lease)).toThrow();
    expect(() => mintProxyCredential(tenant, '../lease')).toThrow();
    expect(() => mintSwyToken('proxy')).toThrow(/routing ids/);
    expect(() => wrapSwyToken('proxy', 'a'.repeat(95))).toThrow();
    const malformed = 'g'.repeat(64) + 'a'.repeat(32);
    expect(proxyCredentialRoute(`swyp_${malformed}${swyChecksum(malformed)}`)).toBeNull();
  });
});

describe('random kinds', () => {
  for (const k of RANDOM_KINDS) {
    it(`${k}: mints swy<kind>_ + 32 base62 + checksum, and parses back`, () => {
      const t = mintSwyToken(k);
      expect(t).toMatch(new RegExp(`^${SWY_TOKEN_KINDS[k].prefix}[0-9A-Za-z]{${SWY_RANDOM_BODY_LENGTH + 6}}$`));
      const p = parseSwyToken(t);
      expect(p).toEqual({ kind: k, letter: SWY_TOKEN_KINDS[k].letter, prefix: SWY_TOKEN_KINDS[k].prefix, body: t.slice(5, -6), checksum: t.slice(-6) });
      expect(isSwyToken(t, k)).toBe(true);
      expect(acceptedTokenForm(k, t)).toBe('family');
      expect(mintSwyToken(k)).not.toBe(t);
    });
  }

  it('a one-character change anywhere fails', () => {
    for (const k of RANDOM_KINDS) {
      const t = mintSwyToken(k);
      for (let i = 0; i < t.length; i++) {
        for (const m of mutations(t, i)) expect({ k, i, m, ok: isSwyToken(m, k) }).toEqual({ k, i, m, ok: false });
      }
      // Dropping or adding a character fails too.
      expect(isSwyToken(t.slice(0, -1), k)).toBe(false);
      expect(isSwyToken(`${t}0`, k)).toBe(false);
      expect(isSwyToken(t.slice(1), k)).toBe(false);
    }
  });

  it('the checksum covers the body only, so the CLI tokens minted in this shape before the family parse as family tokens', () => {
    // packages/tenant/src/cli-identity.ts mintCliTokenValue: swyc_ + 32 base62 + base62 CRC-32 of the 32.
    const body = 'Q7mZ2pLx9KvB4nRt8WcY1hJs6DfG3aEu';
    const cli = `swyc_${body}${swyChecksum(body)}`;
    expect(isSwyToken(cli, 'cli')).toBe(true);
  });

  it('is unbiased enough: every base62 character appears, and a deterministic source gives a deterministic token', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) for (const c of mintSwyToken('api').slice(5, -6)) seen.add(c);
    expect(seen.size).toBe(62);
    let n = 0;
    const counter = (len: number) => Uint8Array.from({ length: len }, () => n++ % 256);
    n = 0;
    const a = mintSwyToken('fleet', counter);
    n = 0;
    expect(mintSwyToken('fleet', counter)).toBe(a);
    // Bytes 248..255 are rejected (no modulo bias), so a source that only yields them never gives a character.
    let calls = 0;
    const skewed = (len: number) => (calls++ < 3 ? new Uint8Array(len).fill(250) : Uint8Array.from({ length: len }, (_, i) => i));
    expect(mintSwyToken('api', skewed).slice(5, 15)).toBe('0123456789');
  });

  it('refuses signed kinds and bodies of the wrong shape', () => {
    expect(() => mintSwyToken('delegation')).toThrow(/signed/);
    expect(() => mintSwyToken('license')).toThrow(/signed/);
    expect(() => wrapSwyToken('api', 'has.a.dot')).toThrow();
    expect(() => mintSwyToken('nope' as SwyTokenKind)).toThrow(/unknown/);
  });
});

describe('signed kinds', () => {
  const body = 'eyJ2IjoxLCJpc3MiOiJyb290In0.c2lnbmF0dXJlLWJ5dGVzLWhlcmUtNjQtYnl0ZXMtZXRj_-';
  for (const k of SIGNED_KINDS) {
    it(`${k}: wraps a signed body and unwraps it`, () => {
      const t = wrapSwyToken(k, body);
      expect(t.startsWith(SWY_TOKEN_KINDS[k].prefix)).toBe(true);
      expect(unwrapSwyToken(t, k)).toBe(body);
      expect(isSwyToken(t, k)).toBe(true);
      for (let i = 0; i < t.length; i += 3) for (const m of mutations(t, i)) expect(unwrapSwyToken(m, k)).toBeNull();
      expect(() => wrapSwyToken(k, 'no-dot-here')).toThrow();
    });
  }
});

describe('parsing', () => {
  it('rejects legacy forms, placeholders, unrelated prefixes and oversized input', () => {
    for (const v of ['swyt_acme_abc', 'syal_00', 'syet_x', 'syd1.a.b', 'syl1.a.b', 'swy_acme_x', 'swya_', 'swya_123456', 'swya_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'SWYA_abc', 'swyA_abc', 'ghp_abc', '', `swya_${'a'.repeat(20_000)}`]) {
      expect({ v: v.slice(0, 40), p: parseSwyToken(v) }).toEqual({ v: v.slice(0, 40), p: null });
    }
    expect(parseSwyToken(undefined as unknown as string)).toBeNull();
  });

  it('a valid checksum under a letter no kind uses is still a Govern Agents token, of no known kind', () => {
    const body = 'abcdefghijklmnopqrstuvwxyzABCDEF';
    // The first letter no kind uses and none is reserved for (so a new kind never breaks this test).
    const free = 'abcdefghijklmnopqrstuvwxyz'.split('').find((l) => !swyKindForLetter(l) && !(l in RESERVED_SWY_KIND_LETTERS))!;
    const t = `swy${free}_${body}${swyChecksum(body)}`;
    expect(parseSwyToken(t)).toMatchObject({ kind: null, letter: free, body });
    expect(acceptedTokenForm('api', t)).toBeNull();
  });

  it('a random kind needs exactly 32 body characters to be accepted', () => {
    const short = `swya_abc${swyChecksum('abc')}`;
    expect(parseSwyToken(short)?.kind).toBe('api');
    expect(isSwyToken(short, 'api')).toBe(false);
  });

  it('shows only the prefix and 8 body characters in a listing', () => {
    const t = mintSwyToken('api');
    expect(swyTokenDisplayPrefix(t)).toBe(t.slice(0, 13));
  });
});

describe('legacy forms', () => {
  it('lists swyt_, swy_, syet_ and syal_ for one release, syd1. and syl1. until their own expiry', () => {
    const byPrefix = Object.fromEntries(LEGACY_TOKEN_FORMS.map((f) => [f.prefix, [f.kind, f.sunset]]));
    expect(byPrefix).toEqual({
      'swyt_': ['api', 'one-release'],
      'swy_': ['gateway', 'one-release'],
      'syet_': ['enrollment', 'one-release'],
      'syal_': ['approval-link', 'one-release'],
      'syd1.': ['delegation', 'token-expiry'],
      'syl1.': ['license', 'token-expiry'],
    });
    expect(ONE_RELEASE_LEGACY_WINDOW_OPEN).toBe(true);
  });

  it('no legacy prefix is a prefix of a family prefix or of another legacy prefix', () => {
    const family = SWY_TOKEN_KIND_NAMES.map((k) => SWY_TOKEN_KINDS[k].prefix);
    for (const f of LEGACY_TOKEN_FORMS) {
      for (const p of family) expect({ legacy: f.prefix, p, clash: p.startsWith(f.prefix) || f.prefix.startsWith(p) }).toEqual({ legacy: f.prefix, p, clash: false });
      for (const g of LEGACY_TOKEN_FORMS) if (g !== f) expect(g.prefix.startsWith(f.prefix)).toBe(false);
    }
  });

  it('accepts a legacy form for its own kind only, by prefix, while it is accepted', () => {
    expect(acceptedTokenForm('api', 'swyt_acme_abc')).toBe('legacy');
    expect(acceptedTokenForm('gateway', 'swy_acme_abc')).toBe('legacy');
    expect(acceptedTokenForm('enrollment', 'syet_abc')).toBe('legacy');
    expect(acceptedTokenForm('approval-link', 'syal_abc')).toBe('legacy');
    expect(acceptedTokenForm('delegation', 'syd1.a.b')).toBe('legacy');
    expect(acceptedTokenForm('license', 'syl1.a.b')).toBe('legacy');
    expect(acceptedTokenForm('gateway', 'swyt_acme_abc')).toBeNull();
    expect(acceptedTokenForm('api', 'swy_acme_abc')).toBeNull();
    expect(acceptedTokenForm('api', 'syal_abc')).toBeNull();
    expect(acceptedTokenForm('api', '')).toBeNull();
    expect(legacyTokenForm('swya_abc')).toBeNull();
  });

  it('after the one-release window, swyt_, swy_, syet_ and syal_ are refused and syd1. and syl1. still accepted', () => {
    const after = { oneReleaseLegacyWindowOpen: false };
    expect(acceptedTokenForm('api', 'swyt_acme_abc', after)).toBeNull();
    expect(acceptedTokenForm('gateway', 'swy_acme_abc', after)).toBeNull();
    expect(acceptedTokenForm('enrollment', 'syet_abc', after)).toBeNull();
    expect(acceptedTokenForm('approval-link', 'syal_abc', after)).toBeNull();
    expect(acceptedTokenForm('delegation', 'syd1.a.b', after)).toBe('legacy');
    expect(acceptedTokenForm('license', 'syl1.a.b', after)).toBe('legacy');
    for (const f of LEGACY_TOKEN_FORMS) expect(legacyFormAccepted(f, after)).toBe(f.sunset === 'token-expiry');
    const t = mintSwyToken('api');
    expect(acceptedTokenForm('api', t, after)).toBe('family');
  });

  it('routes a bearer by prefix (family or accepted legacy) without the checksum', () => {
    expect(hasTokenPrefix('api', 'swya_whatever')).toBe(true);
    expect(hasTokenPrefix('api', 'swyt_acme_x')).toBe(true);
    expect(hasTokenPrefix('api', 'swyt_acme_x', { oneReleaseLegacyWindowOpen: false })).toBe(false);
    expect(hasTokenPrefix('api', 'swyg_whatever')).toBe(false);
    expect(hasTokenPrefix('gateway', 'swy_acme_x')).toBe(true);
    expect(hasTokenPrefix('api', 'Bearer x')).toBe(false);
  });
});

describe('AWS proxy access key id', () => {
  it('routes a proxy credential to its tenant and lease, and refuses anything else', () => {
    const tenantId = crypto.randomUUID(), leaseId = crypto.randomUUID();
    const keyId = proxyAwsAccessKeyId(mintProxyCredential(tenantId, leaseId))!;
    expect(keyId).toMatch(/^SWYP[0-9A-F]{64}$/);
    expect(keyId).toHaveLength(68);
    expect(proxyAwsKeyRoute(keyId)).toEqual({ tenantId, leaseId });
    expect(proxyAwsAccessKeyId('swyp_not-a-token')).toBeNull();
    for (const bad of ['AKIAEXAMPLE', keyId.toLowerCase(), `${keyId}0`, keyId.slice(0, -1), `SWYQ${keyId.slice(4)}`]) expect(proxyAwsKeyRoute(bad)).toBeNull();
  });
});
