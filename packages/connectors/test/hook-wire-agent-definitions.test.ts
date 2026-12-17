/**
 * The agent definition report's wire shape (`src/hooks/wire.ts`):
 * `swayantra_agent_definitions` is one of the hook's own fields, and `parseWireAgentDefinitions` accepts exactly the
 * entry shape within its limits and keeps everything else as malformed (never throws), for the server to escalate.
 */
import { describe, expect, it } from 'bun:test';
import { AGENT_DEFINITION_MAX_BYTES } from '@governagents/policy/commands';
import { parseWireAgentDefinitions, WIRE_AGENT_DEFINITION_LIMITS, WIRE_AGENT_DEFINITIONS_FIELD, WIRE_ALLOWLISTS, WIRE_HOOK_FIELDS, wireUtf8Bytes } from '../src/hooks';

const write = (fields: Record<string, unknown> = {}) => ({ v: 1, path: '/w/.claude/agents/reviewer.md', op: 'write', text: '---\nname: reviewer\ndescription: Reviews\n---\nBody\n', previous: { exists: false }, symlink: false, links: 0, ...fields });
const del = (fields: Record<string, unknown> = {}) => ({ v: 1, path: '.codex/agents/old.toml', op: 'delete', previous: { exists: true, text: 'name = "old"\n' }, symlink: false, links: 1, ...fields });

describe('The report field', () => {
  it('is one of the hook\'s own fields, and no runtime rule names it', () => {
    expect(WIRE_AGENT_DEFINITIONS_FIELD).toBe('swayantra_agent_definitions');
    expect((WIRE_HOOK_FIELDS as readonly string[]).includes(WIRE_AGENT_DEFINITIONS_FIELD)).toBe(true);
    for (const rules of Object.values(WIRE_ALLOWLISTS)) {
      const names = [...Object.keys(rules!.envelope), ...Object.values(rules!.events).flatMap((e) => Object.keys(e.fields))];
      expect(names).not.toContain(WIRE_AGENT_DEFINITIONS_FIELD);
    }
  });

  it('its limits: 8 entries, the inspector\'s 64 KiB a text, four of them together', () => {
    expect(WIRE_AGENT_DEFINITION_LIMITS).toMatchObject({ entries: 8, textBytes: AGENT_DEFINITION_MAX_BYTES, reportBytes: 4 * AGENT_DEFINITION_MAX_BYTES, pathChars: 4_096 });
    expect(AGENT_DEFINITION_MAX_BYTES).toBe(65_536);
    expect(Object.isFrozen(WIRE_AGENT_DEFINITION_LIMITS)).toBe(true);
  });

  it('counts UTF-8 bytes as Buffer.byteLength does, lone surrogates included', () => {
    for (const s of ['', 'abc', 'é', '€', '😀', 'a\ud800b', '\udc00', 'x'.repeat(1000) + '日本']) expect(wireUtf8Bytes(s)).toBe(Buffer.byteLength(s, 'utf8'));
  });
});

describe('ParseWireAgentDefinitions', () => {
  it('accepts a write, a delete and a write over an unreadable file, and returns fresh objects with only the known fields', () => {
    const input = [write(), del(), write({ path: '/w/.github/agents/b.md', previous: { exists: true, unreadable: true }, links: 2, symlink: true })];
    const r = parseWireAgentDefinitions(input);
    expect(r).toEqual({ ok: true, entries: input as never });
    if (!r.ok) throw new Error('expected ok');
    expect(r.entries[0]).not.toBe(input[0] as never);
  });

  it('keeps every malformed or oversized report as malformed, with a reason, and never throws', () => {
    const big = 'x'.repeat(WIRE_AGENT_DEFINITION_LIMITS.textBytes + 1);
    const cases: Array<[string, unknown]> = [
      ['not a list', { entries: [] }],
      ['empty', []],
      ['too many entries', Array.from({ length: 9 }, (_, i) => write({ path: `/w/.claude/agents/a${i}.md` }))],
      ['an entry that is not an object', [null]],
      ['an unknown field', [write({ reason: 'x' })]],
      ['v', [write({ v: 2 })]],
      ['no path', [write({ path: '' })]],
      ['a path with a control character', [write({ path: '/w/.claude/agents/a\u0000.md' })]],
      ['a path over the limit', [write({ path: `/${'a'.repeat(4_096)}.md` })]],
      ['a path named twice', [write(), write()]],
      ['op', [write({ op: 'append' })]],
      ['a write without text', [(({ text: _t, ...rest }) => rest)(write())]],
      ['a write with a non-string text', [write({ text: 42 })]],
      ['a delete with text', [del({ text: 'x' })]],
      ['previous missing', [write({ previous: undefined })]],
      ['previous with an unknown field', [write({ previous: { exists: false, size: 1 } })]],
      ['previous.exists not a boolean', [write({ previous: { exists: 'yes' } })]],
      ['previous that does not exist with text', [write({ previous: { exists: false, text: 'x' } })]],
      ['previous that does not exist, unreadable', [write({ previous: { exists: false, unreadable: true } })]],
      ['previous that exists with neither', [write({ previous: { exists: true } })]],
      ['previous that exists with both', [write({ previous: { exists: true, text: 'x', unreadable: true } })]],
      ['previous.unreadable not true', [write({ previous: { exists: true, unreadable: false } })]],
      ['symlink', [write({ symlink: 'no' })]],
      ['links negative', [write({ links: -1 })]],
      ['links not an integer', [write({ links: 1.5 })]],
      ['links on a file that does not exist', [write({ links: 1 })]],
      ['a text over 64 KiB', [write({ text: big })]],
      ['a previous text over 64 KiB', [write({ previous: { exists: true, text: big }, links: 1 })]],
      ['the texts over the report limit together', Array.from({ length: 5 }, (_, i) => write({ path: `/w/.claude/agents/a${i}.md`, text: 'é'.repeat(WIRE_AGENT_DEFINITION_LIMITS.textBytes / 2) }))],
    ];
    for (const [label, v] of cases) {
      const r = parseWireAgentDefinitions(v);
      expect({ label, ok: r.ok }).toEqual({ label, ok: false });
      if (!r.ok) expect(r.reason.length).toBeGreaterThan(0);
    }
    // Hostile inputs: a getter that throws, a prototype key, a sparse list.
    const hostile = [write()];
    Object.defineProperty(hostile[0], 'text', { get: () => { throw new Error('boom'); }, enumerable: true });
    expect(parseWireAgentDefinitions(hostile)).toEqual({ ok: false, reason: 'unreadable' });
    expect(parseWireAgentDefinitions([JSON.parse('{"__proto__": {"v": 1}}')]).ok).toBe(false);
    // eslint-disable-next-line no-sparse-arrays
    expect(parseWireAgentDefinitions([, write()]).ok).toBe(false);
  });

  it('a text of exactly 64 KiB, and four of them together, are within the limits', () => {
    const exact = 'é'.repeat(WIRE_AGENT_DEFINITION_LIMITS.textBytes / 2);
    expect(wireUtf8Bytes(exact)).toBe(WIRE_AGENT_DEFINITION_LIMITS.textBytes);
    const four = [0, 1].map((i) => write({ path: `/w/.claude/agents/a${i}.md`, text: exact, previous: { exists: true, text: exact }, links: 1 }));
    expect(parseWireAgentDefinitions(four).ok).toBe(true);
  });
});
