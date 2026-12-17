import { describe, expect, it } from 'bun:test';
import { complement, foldCase, intersects, normalize, parseRe2, Re2Error, renderSet, translateRe2 } from '../src/secrets/re2';
import { acceptSecret, findSecrets, keywordHit, shannonEntropy, VALIDATORS, type SecretRule } from '../src/secrets/rule';

const js = (p: string) => translateRe2(p).source;
const re = (p: string) => new RegExp(js(p), 'g');
const full = (p: string, s: string) => new RegExp(`^(?:${js(p)})$`).test(s);

describe('translateRe2: flags', () => {
  it('folds case for a global (?i) without the JavaScript i flag', () => {
    expect(js('(?i)abc')).toBe('[Aa][Bb][Cc]');
    expect(full('(?i)sk_live', 'SK_LIVE')).toBe(true);
  });
  it('scopes (?i:…) and (?-i:…) to their group', () => {
    expect(js('(?i)abc(?-i:DEF)ghi')).toBe('[Aa][Bb][Cc](?:DEF)[Gg][Hh][Ii]');
    expect(full('a(?i:b)c', 'aBc')).toBe(true);
    expect(full('a(?i:b)c', 'aBC')).toBe(false);
  });
  it('carries a mid-group (?i) to the end of the group, across |, as Go does', () => {
    expect(js('a(?i)b|c')).toBe('a[Bb]|[Cc]');
    expect(js('(?:x(?i)y)z')).toBe('(?:x[Yy])z');
  });
  it('folds classes before negating them', () => {
    expect(full('(?i)[^k]', 'K')).toBe(false);
    expect(full('(?i)[a-c]', 'B')).toBe(true);
  });
  it('makes . match newline only under s', () => {
    expect(js('.')).toBe('[^\\n]');
    expect(js('(?s).')).toBe('[\\s\\S]');
    expect(full('.', '\r')).toBe(true);
  });
  it('turns ^ and $ into line assertions under m', () => {
    expect(js('(?m)^a$')).toBe('(?<![^\\n])a(?![^\\n])');
    expect([...'x\na\ny'.matchAll(re('(?m)^a$'))].length).toBe(1);
  });
  it('swaps greediness under U', () => {
    expect(js('(?U)a+b*?')).toBe('a+?b*');
  });
});

describe('translateRe2: syntax', () => {
  it('renames (?P<name>…) and maps \\A and \\z', () => {
    expect(js('(?P<key>x)\\z')).toBe('(?<key>x)$');
    expect(js('\\Ax')).toBe('^x');
    expect(translateRe2('(a)(?:b)(?P<c>d)').groups).toBe(2);
  });
  it('expands POSIX classes, negated ones included', () => {
    expect(js('[[:alnum:]_]+')).toBe('\\w+');
    expect(full('[[:^space:]]', ' ')).toBe(false);
    expect(full('[[:xdigit:]]{2}', 'aF')).toBe(true);
  });
  it('renders RE2 \\s as ASCII whitespace only', () => {
    expect(full('\\s', '\u00a0')).toBe(false);
    expect(full('\\s', '\u000b')).toBe(false);
    expect(full('\\S', '\u00a0')).toBe(true);
  });
  it('quotes \\Q…\\E literally, a following repetition applying to the last character', () => {
    expect(js('\\Qa.b\\E+')).toBe('a\\.b+');
    expect(js('x\\Q*?')).toBe('x\\*\\?');
    expect(js('\\Q\\E')).toBe('(?:)');
  });
  it('reads hex, braced hex, octal and control escapes', () => {
    expect(full('\\x41\\x{42}\\103', 'ABC')).toBe(true);
    expect(full('\\t\\n\\r\\f\\v\\a', '\t\n\r\f\v\x07')).toBe(true);
    expect(full('\\0', '\0')).toBe(true);
  });
  it('treats ] first in a class, - at either end and escaped punctuation as literals', () => {
    expect(full('[]a]', ']')).toBe(true);
    expect(full('[^]a]', 'b')).toBe(true);
    expect(full('[a-]', '-')).toBe(true);
    expect(full('[\\d-z]', '-')).toBe(true);
    expect(full('\\.\\-\\ ', '.- ')).toBe(true);
    expect(full('[\\]\\\\]', '\\')).toBe(true);
  });
  it('keeps a { that is not a repeat as a literal, and } ] outside classes', () => {
    expect(full('a{,3}', 'a{,3}')).toBe(true);
    expect(full('x{2}', 'xx')).toBe(true);
    expect(full('a}]', 'a}]')).toBe(true);
  });
  it('escapes / and control characters so the source works as a regex literal', () => {
    expect(js('a/b')).toBe('a\\/b');
    expect(js('\\x00\\x{7f}\\x{e9}\\x{2028}')).toBe('\\x00\\x7f\\xe9\\u2028');
  });
  it('renders lazy and bounded repeats, empty alternatives and empty groups', () => {
    expect(js('x{2,}?y{3}z{1,4}')).toBe('x{2,}?y{3}z{1,4}');
    expect(js('a|')).toBe('a|');
    expect(js('()')).toBe('()');
    expect(js('(?:)*')).toBe('(?:)*');
  });
  it('folds non-ASCII letters in narrow ranges', () => {
    expect(full('(?i)é', 'É')).toBe(true);
  });
});

describe('translateRe2: refusals', () => {
  const refused: Array<[string, RegExp]> = [
    ['(?=x)', /lookaround/],
    ['(?!x)', /lookaround/],
    ['(?<=x)', /lookaround/],
    ['(?<!x)', /lookaround/],
    ['(a)\\1', /backreference/],
    ['\\pL', /Unicode classes/],
    ['\\P{Greek}', /Unicode classes/],
    ['\\C', /\\C/],
    ['\\q', /invalid escape/],
    ['\\é', /invalid escape/],
    ['a**', /nested repetition/],
    ['a+?+', /nested repetition/],
    ['*a', /missing argument/],
    ['{2}a', /missing argument/],
    ['x{1001}', /above 1000/],
    ['x{3,2}', /invalid repeat/],
    ['^*', /assertion/],
    ['(a', /missing \)/],
    ['a)', /unexpected \)/],
    ['[a', /missing \]/],
    ['[z-a]', /invalid range/],
    ['[a-\\d]', /invalid range/],
    ['[[:nope:]]', /unknown POSIX/],
    ['[\\Qa\\E]', /\\Q inside a class/],
    ['(?P<1x>a)', /invalid group name/],
    ['(?P<n>a)(?P<n>b)', /duplicate group name/],
    ['(?x)a', /group flags/],
    ['(?)a', /empty flag group/],
    ['(?i-)a', /missing flags/],
    ['\\x{110000}', /Basic Multilingual Plane/],
    ['\u{1F600}', /Basic Multilingual Plane/],
    ['\\xZ1', /invalid \\x/],
    ['a\\', /trailing backslash/],
  ];
  for (const [pattern, why] of refused) {
    it(`refuses ${JSON.stringify(pattern)}`, () => {
      let err: unknown;
      try {
        translateRe2(pattern);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Re2Error);
      expect((err as Error).message).toMatch(why);
      expect((err as Re2Error).pattern).toBe(pattern);
    });
  }
  it('parses without rendering, for the ReDoS check', () => {
    expect(parseRe2('a').ast).toEqual({ t: 'set', ranges: [[0x61, 0x61]] });
  });
});

describe('character sets', () => {
  it('normalizes, complements, intersects and folds', () => {
    expect(normalize([[5, 9], [1, 3], [4, 4], [20, 30], [25, 26]])).toEqual([[1, 9], [20, 30]]);
    expect(complement([[0, 9], [20, 0xffff]])).toEqual([[10, 19]]);
    expect(intersects([[1, 3]], [[3, 5]])).toBe(true);
    expect(intersects([[1, 3], [10, 12]], [[4, 9], [13, 20]])).toBe(false);
    expect(foldCase([[0x61, 0x63]])).toEqual([[0x41, 0x43], [0x61, 0x63]]);
  });
  it('renders the shortest of the set and its complement', () => {
    expect(renderSet([[0x30, 0x39]])).toBe('\\d');
    expect(renderSet(complement([[0x30, 0x39]]))).toBe('\\D');
    expect(renderSet(complement([[0x30, 0x39], [0x41, 0x5a], [0x5f, 0x5f], [0x61, 0x7a]]))).toBe('\\W');
    expect(renderSet(complement([[0x22, 0x22]]))).toBe('[^"]');
    expect(renderSet([[0x61, 0x62], [0x2d, 0x2d]])).toBe('[\\-ab]');
    expect(renderSet([])).toBe('[]');
  });
});

const rule = (over: Partial<SecretRule> & Pick<SecretRule, 're'>): SecretRule => ({
  id: 'secret.test',
  secretGroup: 0,
  keywords: [],
  entropy: null,
  allow: [],
  stopwords: [],
  validate: null,
  confidence: 'high',
  secretClass: 'live',
  providerHosts: [],
  bodyLengths: null,
  ...over,
});

describe('secret rule matcher', () => {
  it('measures Shannon entropy in bits per character', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(shannonEntropy('aaaa')).toBe(0);
    expect(shannonEntropy('abab')).toBe(1);
    expect(shannonEntropy('abcd')).toBe(2);
  });
  it('reports the secret group span through match indices', () => {
    const r = rule({ re: /key=([a-z0-9]{6})/dg, secretGroup: 1 });
    expect(findSecrets(r, 'x key=abc123 y key=def456')).toEqual([
      { rule: 'secret.test', start: 2, end: 12, secretStart: 6, secretEnd: 12 },
      { rule: 'secret.test', start: 15, end: 25, secretStart: 19, secretEnd: 25 },
    ]);
    expect(r.re.lastIndex).toBe(0);
  });
  it('uses the whole match when secretGroup is 0, skips empty matches and stops at the limit', () => {
    expect(findSecrets(rule({ re: /x*/g }), 'axxb')).toEqual([{ rule: 'secret.test', start: 1, end: 3, secretStart: 1, secretEnd: 3 }]);
    expect(findSecrets(rule({ re: /a/g }), 'aaaa', 2)).toHaveLength(2);
  });
  it('skips a match whose secret group did not take part', () => {
    expect(findSecrets(rule({ re: /k(=(\w+))?/dg, secretGroup: 2 }), 'k k=v1')).toEqual([{ rule: 'secret.test', start: 2, end: 6, secretStart: 4, secretEnd: 6 }]);
  });
  it('applies the entropy floor, stopwords, allow patterns and validators', () => {
    const r = rule({ re: /\w+/g, entropy: 2, stopwords: ['example'], allow: [/^skip/] });
    expect(acceptSecret(r, 'aaaaaaaa')).toBe(false);
    expect(acceptSecret(r, 'myEXAMPLEkey')).toBe(false);
    expect(acceptSecret(r, 'skip9Xq2')).toBe(false);
    expect(acceptSecret(r, 'k3Yq9Xw2')).toBe(true);
    expect(acceptSecret(r, '')).toBe(false);
    expect(acceptSecret(rule({ re: /x/g, validate: 'not-identifier' }), 'build_cache')).toBe(false);
  });
  it('runs a rule only when a keyword appears, or always without keywords', () => {
    expect(keywordHit(rule({ re: /x/g, keywords: ['hrku-'] }), 'export k=hrku-abc')).toBe(true);
    expect(keywordHit(rule({ re: /x/g, keywords: ['hrku-'] }), 'nothing here')).toBe(false);
    expect(keywordHit(rule({ re: /x/g }), 'anything')).toBe(true);
  });
  it('validates Basic credentials and token bodies', () => {
    const b64 = (s: string) => Buffer.from(s).toString('base64');
    expect(VALIDATORS['basic-auth'](b64('deploy:Zq8wP1x'))).toBe(true);
    expect(VALIDATORS['basic-auth'](b64(':Zq8wP1x'))).toBe(true);
    expect(VALIDATORS['basic-auth'](b64('username:password'))).toBe(false);
    expect(VALIDATORS['basic-auth'](b64('nocolon'))).toBe(false);
    expect(VALIDATORS['basic-auth'](b64('u:ab'))).toBe(false);
    expect(VALIDATORS['basic-auth'](b64('u:\u0001\u0002\u0003'))).toBe(false);
    expect(VALIDATORS['basic-auth']('***')).toBe(false);
    expect(VALIDATORS['not-identifier']('cache_settings-for-preview')).toBe(false);
    expect(VALIDATORS['not-identifier']('aB')).toBe(true);
    expect(VALIDATORS['not-identifier']('a1')).toBe(true);
  });
});
