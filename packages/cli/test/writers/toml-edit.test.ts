/**
 * The line-by-line TOML editor behind the Codex writer: the scanner
 * follows what `Bun.TOML.parse` follows (multi-line strings and arrays whose lines look like
 * headers), each edit changes only the statements of the key or table it names, and every other line
 * stays byte for byte, line ends included.
 */
import { describe, expect, it } from 'bun:test';
import { definingStatement, parseToml, pruneEmptyTables, renderTomlTable, renderTomlValue, scanToml, tableBlocks, tomlRemoveTable, tomlReplaceTable, tomlRestoreKey, tomlSetKey } from '../../src/writers/toml-edit';

const lines = (t: string) => t.split('\n');
/** The lines of `after` that are not in `before` (and the other way round), as multisets. */
function changedLines(before: string, after: string): { added: string[]; removed: string[] } {
  const count = (xs: string[]) => { const m = new Map<string, number>(); for (const x of xs) m.set(x, (m.get(x) ?? 0) + 1); return m; };
  const b = count(lines(before));
  const a = count(lines(after));
  const added: string[] = [];
  const removed: string[] = [];
  for (const [l, n] of a) for (let i = 0; i < n - (b.get(l) ?? 0); i++) added.push(l);
  for (const [l, n] of b) for (let i = 0; i < n - (a.get(l) ?? 0); i++) removed.push(l);
  return { added, removed };
}

const TRICKY = `# top comment
model = "o3"
notes = """
[features]
hooks = false
"""
raw = '''
[mcp_servers.swayantra]
'''
matrix = [
  ["a", "b"], # a nested array on its own line
  ['c'],
]
quoted."dotted key" = 'x # not a comment'

[features]   # the table
other = { nested = [1, 2] }

[[profiles]]
name = "a"

[mcp_servers.docs]
command = "npx"
`;

describe('scanToml', () => {
  it('follows multi-line strings and arrays: only real headers and keys are statements', () => {
    expect(parseToml(TRICKY)).toBeTruthy();
    const scan = scanToml(TRICKY)!;
    expect(scan).not.toBeNull();
    const headers = scan.statements.filter((s) => s.kind === 'header').map((s) => [s.table.join('.'), s.array]);
    expect(headers).toEqual([['features', false], ['profiles', true], ['mcp_servers.docs', false]]);
    const keys = scan.statements.filter((s) => s.kind === 'kv').map((s) => [s.table.join('.'), s.key!.join('.'), s.first, s.last]);
    expect(keys).toEqual([['', 'model', 1, 1], ['', 'notes', 2, 5], ['', 'raw', 6, 8], ['', 'matrix', 9, 12], ['', 'quoted.dotted key', 13, 13], ['features', 'other', 16, 16], ['profiles', 'name', 19, 19], ['mcp_servers.docs', 'command', 22, 22]]);
    // the header inside the multi-line string is not a definition
    expect(definingStatement(scan, ['features', 'hooks'])).toBeNull();
  });

  it('gives up on a line it cannot follow, rather than guess', () => {
    expect(scanToml('a = "open\n')).toBeNull();
    expect(scanToml('[unclosed\n')).toBeNull();
    expect(scanToml('a = [1,\n')).toBeNull();
    expect(scanToml('just words\n')).toBeNull();
    expect(scanToml('a = ]\n')).toBeNull();
  });
});

describe('tomlSetKey and tomlRestoreKey', () => {
  it('replaces the defining statement in place, keeping its indent and key spelling; restore puts the line back byte for byte', () => {
    const before = 'model = "o3"\n\n[features]\n  hooks = false # off\nother = 1\n';
    const r = tomlSetKey(before, ['features', 'hooks'], true);
    expect(r.text).toBe('model = "o3"\n\n[features]\n  hooks = true\nother = 1\n');
    expect(r.edit).toEqual({ line: '  hooks = true', original: '  hooks = false # off', createdTable: false });
    expect(tomlRestoreKey(r.text, ['features', 'hooks'], r.edit)).toEqual({ text: before, changed: true });
    // a dotted root key is replaced as written
    const dotted = tomlSetKey('features.hooks = false\n[x]\na = 1\n', ['features', 'hooks'], true);
    expect(dotted.text).toBe('features.hooks = true\n[x]\na = 1\n');
  });

  it('adds a missing key right under its table\'s header, or appends the table; restore takes both out again', () => {
    const before = '[features]\nother = 1\n\n[x]\na = 1\n';
    const r = tomlSetKey(before, ['features', 'hooks'], true);
    expect(r.text).toBe('[features]\nhooks = true\nother = 1\n\n[x]\na = 1\n');
    expect(tomlRestoreKey(r.text, ['features', 'hooks'], r.edit).text).toBe(before);
    for (const start of ['model = "o3"\n', 'model = "o3"', 'model = "o3"\n\n', '']) {
      const a = tomlSetKey(start, ['features', 'hooks'], true);
      expect(a.edit.createdTable).toBe(true);
      expect(parseToml(a.text)).toEqual({ ...parseToml(start), features: { hooks: true } });
      expect(a.text.endsWith('[features]\nhooks = true\n')).toBe(true);
      const back = tomlRestoreKey(a.text, ['features', 'hooks'], a.edit);
      expect(parseToml(back.text)).toEqual(parseToml(start));
      expect(back.text.trim()).toBe(start.trim());
    }
    // a root key goes before the first header
    expect(tomlSetKey('# c\n[t]\na = 1\n', ['top'], 1).text).toBe('# c\ntop = 1\n[t]\na = 1\n');
  });

  it('leaves a statement the user changed since alone', () => {
    const r = tomlSetKey('[features]\nhooks = false\n', ['features', 'hooks'], true);
    const edited = r.text.replace('hooks = true', 'hooks = true # mine now');
    expect(tomlRestoreKey(edited, ['features', 'hooks'], r.edit)).toEqual({ text: edited, changed: false });
    const appended = tomlSetKey('', ['features', 'hooks'], true);
    // a user line added to the table we created keeps the table
    const withMore = appended.text.replace('hooks = true\n', 'hooks = true\nmine = 2\n');
    expect(parseToml(tomlRestoreKey(withMore, ['features', 'hooks'], appended.edit).text)).toEqual({ features: { mine: 2 } });
  });

  it('keeps CRLF line ends on the lines it writes and every other line', () => {
    const before = 'model = "o3"\r\n[features]\r\nhooks = false\r\n';
    const r = tomlSetKey(before, ['features', 'hooks'], true);
    expect(r.text).toBe('model = "o3"\r\n[features]\r\nhooks = true\r\n');
    expect(tomlRestoreKey(r.text, ['features', 'hooks'], r.edit).text).toBe(before);
    const a = tomlSetKey('model = "o3"\r\n', ['features', 'hooks'], true);
    expect(a.text).toBe('model = "o3"\r\n\r\n[features]\r\nhooks = true\r\n');
  });
});

describe('tables', () => {
  const ENTRY = { command: '/usr/bin/env', args: ['-i', '/opt/sy/swayantra', 'mcp', '--runtime', 'codex', '--tool-timeout', '600'], tool_timeout_sec: 600 };

  it('renders TOML that parses back to the entry (quoted keys, DEL escaped)', () => {
    const block = renderTomlTable(['mcp_servers', 'swayantra'], ENTRY);
    expect(block).toEqual(['[mcp_servers.swayantra]', 'command = "/usr/bin/env"', 'args = ["-i", "/opt/sy/swayantra", "mcp", "--runtime", "codex", "--tool-timeout", "600"]', 'tool_timeout_sec = 600']);
    expect(parseToml(`${block.join('\n')}\n`)).toEqual({ mcp_servers: { swayantra: ENTRY } });
    expect(parseToml(`${renderTomlTable(['a b', 'c.d'], { 'k"q': 'x\u007fy\n' }).join('\n')}\n`)).toEqual({ 'a b': { 'c.d': { 'k"q': 'x\u007fy\n' } } });
    expect(renderTomlValue({ a: [true, 1.5], b: {} })).toBe('{ a = [true, 1.5], b = {} }');
    expect(() => renderTomlValue(Number.NaN)).toThrow('finite');
  });

  it('appends a new table, replaces one in place with its sub-tables, and removes it leaving the rest byte for byte', () => {
    const before = '[mcp_servers.docs]\ncommand = "npx"\n\n[profiles.a]\nmodel = "o3"\n';
    const block = renderTomlTable(['mcp_servers', 'swayantra'], ENTRY);
    const added = tomlReplaceTable(before, ['mcp_servers', 'swayantra'], block);
    expect(changedLines(before, added)).toEqual({ added: ['', ...block], removed: [] });
    expect(tomlRemoveTable(added, ['mcp_servers', 'swayantra'])).toEqual({ text: before, removed: true });
    // in place: the old table and its env sub-table become the new block, where the old one was
    const old = '[mcp_servers.swayantra]\ncommand = "old"\n# note\nargs = []\n\n[mcp_servers.swayantra.env]\nA = "1"\n\n[after]\nx = 1\n';
    const replaced = tomlReplaceTable(old, ['mcp_servers', 'swayantra'], block);
    expect(replaced).toBe(`${block.join('\n')}\n\n\n[after]\nx = 1\n`);
    expect(parseToml(replaced)).toEqual({ mcp_servers: { swayantra: ENTRY }, after: { x: 1 } });
    expect(tableBlocks(scanToml(old)!, ['mcp_servers', 'swayantra'])).toEqual([{ first: 0, last: 3 }, { first: 5, last: 6 }]);
    // an entry that is not in [table] form is not found (the caller then refuses)
    expect(tomlRemoveTable('[mcp_servers]\nswayantra = { command = "x" }\n', ['mcp_servers', 'swayantra']).removed).toBe(false);
  });

  it('pruneEmptyTables drops what TOML cannot tell from nothing', () => {
    expect(pruneEmptyTables({ a: {}, b: { c: {} }, d: [{}], e: 1 })).toEqual({ d: [{}], e: 1 });
  });
});
