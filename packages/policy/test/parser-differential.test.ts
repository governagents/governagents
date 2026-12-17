/**
 * The differential parser: every
 * corpus command is parsed by `unbash` (the classifier's parser, through
 * `parseCommand`) and by `tree-sitter-bash` (CI only, never shipped), and
 * reduced to the same projection (`helpers/parser-projection.ts`).
 *
 * Every disagreement must be listed in `corpus/parser-disagreements.json`
 * with a non-empty reviewer and reason. A listed entry that no longer
 * disagrees, or now disagrees differently from what was reviewed, fails too,
 * so the file stays honest. The corpus is every `*.jsonl` under `corpus/`
 * with a string `command` (2.2 and 2.7 add theirs there), except the secret
 * corpus and Windows dialects (2b.1).
 */
import { beforeAll, describe, expect, it } from 'bun:test';
import { createRequire } from 'node:module';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import type { Parser } from 'web-tree-sitter';
import { loadTreeSitter, projectTreeSitter, projectUnbash, sameProjection, type Projection } from './helpers/parser-projection';

const CORPUS = join(import.meta.dir, 'corpus');
const DISAGREEMENTS = join(CORPUS, 'parser-disagreements.json');
/** Corpus directories that hold no shell commands. */
const NOT_COMMANDS = new Set(['secrets']);
/** Dialects the bash parsers do not parse (2b.1 adds its own check). */
const OTHER_DIALECTS = new Set(['powershell', 'pwsh', 'cmd']);

interface Disagreement {
  command: string;
  unbash: Projection;
  treeSitter: Projection;
  reviewer: string;
  reason: string;
}

interface CorpusCommand {
  file: string;
  line: number;
  command: string;
}

function jsonlFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (!NOT_COMMANDS.has(name)) out.push(...jsonlFiles(p));
    } else if (name.endsWith('.jsonl')) out.push(p);
  }
  return out;
}

/** Every distinct shell command in the corpus, with where it first appears. */
function corpusCommands(): CorpusCommand[] {
  const seen = new Set<string>();
  const out: CorpusCommand[] = [];
  for (const file of jsonlFiles(CORPUS)) {
    readFileSync(file, 'utf8').split('\n').forEach((text, i) => {
      if (!text.trim()) return;
      const row = JSON.parse(text) as { command?: unknown; dialect?: unknown };
      if (typeof row.command !== 'string') return; // argv arrays are not shell-parsed
      if (typeof row.dialect === 'string' && OTHER_DIALECTS.has(row.dialect)) return;
      if (seen.has(row.command)) return;
      seen.add(row.command);
      out.push({ file: relative(CORPUS, file), line: i + 1, command: row.command });
    });
  }
  return out;
}

/** The version of the package that `entry` belongs to (packages that do not export `./package.json`). */
function installedVersion(entry: string, name: string): string {
  for (let dir = dirname(entry); dir !== dirname(dir); dir = dirname(dir)) {
    const file = join(dir, 'package.json');
    if (!existsSync(file)) continue;
    const pkg = JSON.parse(readFileSync(file, 'utf8')) as { name?: string; version?: string };
    if (pkg.name === name) return pkg.version ?? '';
  }
  return '';
}

const listed = JSON.parse(readFileSync(DISAGREEMENTS, 'utf8')) as Disagreement[];
let parser: Parser;

beforeAll(async () => {
  parser = await loadTreeSitter();
});

describe('the corpus', () => {
  it('has the seed parser corpus, every line valid JSON with a command', () => {
    const commands = corpusCommands();
    expect(commands.length).toBeGreaterThanOrEqual(150);
    expect(commands.some((c) => c.file === join('parser', 'commands.jsonl'))).toBe(true);
    for (const file of jsonlFiles(CORPUS)) {
      for (const text of readFileSync(file, 'utf8').split('\n')) {
        if (!text.trim()) continue;
        const row = JSON.parse(text) as { command?: unknown; commandChunks?: unknown; argv?: unknown; fileTool?: unknown; mcp?: unknown };
        // 2.2's category corpus also holds file-tool and MCP calls, commands stored encoded because they carry a
        // fake secret (the encoding), and (2b.1) Codex argv arrays: none of them has shell text to parse.
        expect(typeof row.command === 'string' || Array.isArray(row.command) || Array.isArray(row.commandChunks) || Array.isArray(row.argv) || row.fileTool !== undefined || row.mcp !== undefined).toBe(true);
      }
    }
  });

  it('covers parse failures, which both parsers must refuse', () => {
    const failures = corpusCommands().filter((c) => !projectUnbash(c.command).ok);
    expect(failures.length).toBeGreaterThanOrEqual(10);
    for (const c of failures) expect(projectTreeSitter(parser, c.command).ok).toBe(false);
  });
});

describe('unbash against tree-sitter-bash', () => {
  it('every disagreement is listed with a reviewer and a reason', () => {
    const byCommand = new Map(listed.map((d) => [d.command, d]));
    const missing: Disagreement[] = [];
    for (const { command } of corpusCommands()) {
      const unbash = projectUnbash(command);
      const treeSitter = projectTreeSitter(parser, command);
      if (sameProjection(unbash, treeSitter)) continue;
      const entry = byCommand.get(command);
      if (!entry) missing.push({ command, unbash, treeSitter, reviewer: '', reason: '' });
    }
    // Paste these into corpus/parser-disagreements.json, then fill reviewer and reason after review.
    expect(JSON.stringify(missing, null, 2)).toBe('[]');
  });

  it('every listed entry has a reviewer and a reason, is in the corpus, and still disagrees exactly as recorded', () => {
    const corpus = new Set(corpusCommands().map((c) => c.command));
    const problems: string[] = [];
    const seen = new Set<string>();
    for (const d of listed) {
      if (seen.has(d.command)) problems.push(`${JSON.stringify(d.command)}: listed twice`);
      seen.add(d.command);
      if (typeof d.reviewer !== 'string' || !d.reviewer.trim()) problems.push(`${JSON.stringify(d.command)}: no reviewer`);
      if (typeof d.reason !== 'string' || !d.reason.trim()) problems.push(`${JSON.stringify(d.command)}: no reason`);
      if (!corpus.has(d.command)) problems.push(`${JSON.stringify(d.command)}: not in the corpus`);
      const unbash = projectUnbash(d.command);
      const treeSitter = projectTreeSitter(parser, d.command);
      if (sameProjection(unbash, treeSitter)) problems.push(`${JSON.stringify(d.command)}: the parsers now agree; remove the entry`);
      else if (JSON.stringify(unbash) !== JSON.stringify(d.unbash) || JSON.stringify(treeSitter) !== JSON.stringify(d.treeSitter)) {
        problems.push(`${JSON.stringify(d.command)}: disagrees differently from the reviewed entry: ${JSON.stringify({ unbash, treeSitter })}`);
      }
    }
    expect(problems).toEqual([]);
  });

  it('the comparison is not vacuous', () => {
    // Agreement on an ordinary command, with words, a pipe and redirects on both sides.
    const plain = 'FOO=1 grep -n "a b" \'c\' file.txt 2>&1 | sort > out.txt';
    const u = projectUnbash(plain);
    expect(u).toEqual({ ok: true, commands: [['FOO=1', 'grep', '-n', 'a b', 'c', 'file.txt', '2>&1'], ['sort', '>out.txt']] });
    expect(projectTreeSitter(parser, plain)).toEqual(u);
    // A known disagreement is detected.
    expect(sameProjection(projectUnbash('coproc cat'), projectTreeSitter(parser, 'coproc cat'))).toBe(false);
    // A failure on one side only is a disagreement; failures on both sides agree.
    expect(sameProjection({ ok: true, commands: [] }, { ok: false, commands: [] })).toBe(false);
    expect(sameProjection({ ok: false, commands: [] }, { ok: false, commands: [['x']] })).toBe(true);
  });

  it('runs the pinned parser versions', () => {
    const require = createRequire(join(import.meta.dir, '..', 'package.json'));
    const pkg = JSON.parse(readFileSync(join(import.meta.dir, '..', 'package.json'), 'utf8')) as { dependencies: Record<string, string>; devDependencies: Record<string, string> };
    for (const [name, pin] of [['unbash', pkg.dependencies.unbash], ['web-tree-sitter', pkg.devDependencies['web-tree-sitter']], ['tree-sitter-bash', pkg.devDependencies['tree-sitter-bash']]] as const) {
      expect(pin).toMatch(/^\d+\.\d+\.\d+$/); // exact pins only
      expect(installedVersion(require.resolve(name), name)).toBe(pin);
    }
  });
});
