/**
 * The execution-context digest's shared shape
 * (`src/hooks/ecd.ts`): the hook and the server hash the same bytes, and the
 * server takes only a well-formed, bounded digest.
 */
import { describe, expect, it } from 'bun:test';
import { canonicalJson, changedEcdParts, driftedEcdParts, ECD_LIMITS, ecdDigestInput, ecdHashText, parseExecutionContextDigest } from '../src/hooks/ecd';

const enc = new TextEncoder();
const part = (c: string) => `h1:${c.repeat(52)}`;
const digest = `ecd1:${'b'.repeat(52)}`;

describe('the shared digest shape', () => {
  it('base32 (RFC 4648 vectors, lower case, no padding) and canonical JSON', () => {
    for (const [i, o] of [['', ''], ['f', 'my'], ['fo', 'mzxq'], ['foo', 'mzxw6'], ['foob', 'mzxw6yq'], ['fooba', 'mzxw6ytb'], ['foobar', 'mzxw6ytboi']] as const) expect(ecdHashText(enc.encode(i))).toBe(o);
    expect(ecdHashText(new Uint8Array(32))).toHaveLength(52);
    expect(canonicalJson({ b: 1, a: [{ d: 2, c: undefined, e: null }] })).toBe('{"a":[{"d":2,"e":null}],"b":1}');
    expect(ecdDigestInput({ z: part('a'), a: part('b') })).toBe(`{"parts":{"a":"${part('b')}","z":"${part('a')}"},"v":"ecd1"}`);
  });

  it('parses a well-formed digest and refuses anything else', () => {
    const ok = { v: 'ecd1', digest, parts: { command: part('a'), 'env.DATABASE_URL': part('c'), 'terraform.planFile': `sha256:${'f'.repeat(64)}` }, display: { 'git.branch': 'main', bad: 1, 'Not A Name': 'x', 'kube.context': 'a\u0007b', 'aws.profile': 'x'.repeat(ECD_LIMITS.displayValueChars + 1) }, unresolved: ['b', 'a', 'a', 7, 'x'.repeat(ECD_LIMITS.unresolvedChars + 1)] };
    expect(parseExecutionContextDigest(ok)).toEqual({ v: 'ecd1', digest, parts: ok.parts, display: { 'git.branch': 'main' }, unresolved: ['a', 'b'] });
    for (const bad of [
      null, 'ecd1', [], { ...ok, v: 'ecd2' }, { ...ok, digest: 'ecd1:short' }, { ...ok, digest: `ecd1:${'0'.repeat(64)}` }, { ...ok, parts: [] },
      { ...ok, parts: { command: 'h1:XYZ' } }, { ...ok, parts: { 'Bad Name': part('a') } }, { ...ok, parts: { command: `sha256:${'g'.repeat(64)}` } },
      { ...ok, parts: Object.fromEntries(Array.from({ length: ECD_LIMITS.parts + 1 }, (_, i) => [`p${i}`, part('a')])) },
    ]) expect(parseExecutionContextDigest(bad)).toBeNull();
    // display and unresolved are optional
    expect(parseExecutionContextDigest({ v: 'ecd1', digest, parts: {} })).toEqual({ v: 'ecd1', digest, parts: {}, display: {}, unresolved: [] });
  });

  it('names the parts that changed, never values', () => {
    expect(changedEcdParts({ a: part('a'), b: part('b'), c: part('c') }, { a: part('a'), b: part('x'), d: part('d') })).toEqual(['b', 'c', 'd']);
    expect(changedEcdParts({ a: part('a') }, { a: part('a') })).toEqual([]);
    // After the run, the files the command's own steps may have written are left out; before it they count.
    const [before, after] = [{ files: part('a'), 'files.steps': part('a') }, { files: part('b'), 'files.steps': part('b') }];
    expect(changedEcdParts(before, after)).toEqual(['files', 'files.steps']);
    expect(driftedEcdParts(before, after)).toEqual(['files']);
  });
});
