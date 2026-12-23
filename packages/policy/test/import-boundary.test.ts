/**
 * The cedar-free subpaths:
 * `@swayantra/policy/commands` (`src/commands/index.ts`) and
 * `@swayantra/policy/classify` (`src/classify.ts`) never reach `./cedar` or
 * `@cedar-policy/*`, so the compiled hook can embed them.
 *
 * The walk follows every import form (static, type-only, re-exports,
 * `import()` and `require()` with a literal) through relative files and into
 * third-party packages (`unbash`), whose runtime files it walks too. A
 * computed import or one that does not resolve fails, because nothing can
 * prove what it loads. `scripts/lint-hook-imports.mjs` checks the same from
 * the hook's side, and CI greps the bundled and compiled hook.
 */
import { describe, expect, it } from 'bun:test';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { builtinModules, createRequire } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import ts from 'typescript';

const PKG = join(import.meta.dir, '..');
const SRC = join(PKG, 'src');
const BUILTINS = new Set(builtinModules.map((m) => m.replace(/^node:/, '')));

interface Walk {
  files: string[];
  problems: string[];
}

function importsOf(file: string): Array<string | null> {
  const text = readFileSync(file, 'utf8');
  const kind = /\.(m|c)?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const out: Array<string | null> = [];
  const visit = (node: ts.Node): void => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) out.push(node.moduleSpecifier.text);
    else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) out.push(node.argument.literal.text);
    else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === 'require'))) {
      const a = node.arguments[0];
      out.push(a && ts.isStringLiteralLike(a) ? a.text : null);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function resolveRelative(from: string, spec: string): string | null {
  const base = resolve(dirname(from), spec);
  const candidates = [base, `${base}.ts`, `${base}.js`, join(base, 'index.ts'), join(base, 'index.js')];
  if (/\.js$/.test(base)) candidates.push(base.replace(/\.js$/, '.ts'));
  return candidates.find((c) => existsSync(c) && statSync(c).isFile()) ?? null;
}

/** Walk the import graph from `entries`; report every path to Cedar and every import that cannot be checked. */
function walk(entries: string[]): Walk {
  const seen = new Set<string>();
  const problems: string[] = [];
  const queue = entries.map((e) => ({ file: e, chain: [relative(PKG, e)] }));
  while (queue.length) {
    const { file, chain } = queue.shift()!;
    if (seen.has(file)) continue;
    seen.add(file);
    if (/[\\/]src[\\/]cedar\.ts$/.test(file)) { problems.push(`${chain.join(' → ')}: reaches src/cedar.ts`); continue; }
    if (/\.(json|wasm)$/.test(file)) continue;
    for (const spec of importsOf(file)) {
      const at = `${chain.join(' → ')} imports ${JSON.stringify(spec)}`;
      if (spec === null) { problems.push(`${chain.join(' → ')}: a computed import() or require() cannot be checked`); continue; }
      if (spec.startsWith('node:') || BUILTINS.has(spec.split('/')[0]!) || spec === 'bun' || spec.startsWith('bun:')) continue;
      if (spec.startsWith('@cedar-policy/')) { problems.push(`${at}: Cedar`); continue; }
      let target: string | null;
      if (spec.startsWith('.')) target = resolveRelative(file, spec);
      else {
        try {
          target = createRequire(file).resolve(spec);
        } catch {
          target = null;
        }
      }
      if (!target) { problems.push(`${at}: does not resolve`); continue; }
      queue.push({ file: target, chain: [...chain, relative(PKG, target)] });
    }
  }
  return { files: [...seen].map((f) => relative(PKG, f)).sort(), problems };
}

describe('the cedar-free subpaths', () => {
  it('src/commands/index.ts (@swayantra/policy/commands) never reaches ./cedar or @cedar-policy/*', () => {
    const { files, problems } = walk([join(SRC, 'commands', 'index.ts')]);
    expect(problems).toEqual([]);
    for (const f of ['src/commands/index.ts', 'src/commands/parse.ts', 'src/commands/catalog.ts', 'src/contract.ts', 'src/model.ts']) expect(files).toContain(f);
    // unbash is walked, not trusted: its runtime files are in the graph.
    expect(files.some((f) => /unbash[\\/]dist[\\/]parser\.js$/.test(f))).toBe(true);
    expect(files.some((f) => /unbash[\\/]dist[\\/]lexer\.js$/.test(f))).toBe(true);
    // This adds the normaliser and its tables, which import only each other and parse.ts.
    // This adds the output contract, paths, patches and the production signal (this directory and ../contract only).
    // This adds the SQL and HTTP sub-classifiers, GraphQL and the vendor rules, and ../verbs (`classifyHttpRequest`,
    // shared with egress), which imports only those.
    // This adds the indirection resolver, the Makefile and justfile readers, a portable SHA-256 and the execution rules.
    // 2.2 adds the catalog's command-pattern rules and the session ids (this directory and ../contract only).
    // The program-text reader (awk, sed, vim, emacs, expect) imports only this directory's types.
    // This adds the tier map's hash (./catalog and ./sha256 only).
    // The adds the shell words for the secret scan (./normalise and ./parse only).
    // 2b.1 adds the PowerShell and cmd readers, their shared words and Windows programs, and the Windows path forms
    // (this directory only).
    // This adds the agent definition locations and the setting's constants (./windows-paths only).
    // 7.1.2 adds the credential intents and ../aws-actions (AWS CLI calls to IAM actions), which imports nothing.
    // This adds the exfil sources of one call (this directory and ../verbs only).
    // This adds the reach rules, the look-alike package lists and the harmless environment names; the adds the host normaliser (this directory only).
    expect(files.filter((f) => f.startsWith('src/')).sort()).toEqual([
      'src/aws-actions.ts',
      'src/commands/agent-definitions.ts',
      'src/commands/aliases.ts',
      'src/commands/catalog-harms.ts',
      'src/commands/catalog-kernel.ts',
      'src/commands/catalog-reach.ts',
      'src/commands/catalog-rules.ts',
      'src/commands/catalog.ts',
      'src/commands/classify-command.ts',
      'src/commands/cmd.ts',
      'src/commands/contract.ts',
      'src/commands/dry-run.ts',
      'src/commands/evidence.ts',
      'src/commands/exfil.ts',
      'src/commands/file-tools.ts',
      'src/commands/flags.ts',
      'src/commands/graphql.ts',
      'src/commands/hosts.ts',
      'src/commands/http-rules.ts',
      'src/commands/http.ts',
      'src/commands/index.ts',
      'src/commands/intents.ts',
      'src/commands/interpreters.ts',
      'src/commands/lookalike.ts',
      'src/commands/make.ts',
      'src/commands/normalise.ts',
      'src/commands/outcome-targets.ts',
      'src/commands/parse.ts',
      'src/commands/patches.ts',
      'src/commands/paths.ts',
      'src/commands/plist-tools.ts',
      'src/commands/powershell-text.ts',
      'src/commands/powershell.ts',
      'src/commands/production.ts',
      'src/commands/program-text.ts',
      'src/commands/resolve.ts',
      'src/commands/safe-env.ts',
      'src/commands/screen-actions.ts',
      'src/commands/segments.ts',
      'src/commands/session-risks.ts',
      'src/commands/sha256.ts',
      'src/commands/shell-words.ts',
      'src/commands/sql.ts',
      'src/commands/subclassify.ts',
      'src/commands/task-targets.ts',
      'src/commands/tier-map.ts',
      'src/commands/windows-native.ts',
      'src/commands/windows-paths.ts',
      'src/commands/windows.ts',
      'src/commands/wrappers.ts',
      'src/contract.ts',
      'src/model.ts',
      'src/verbs.ts',
    ]);
  });

  it('src/classify.ts (@swayantra/policy/classify) imports only the detector engine, which imports nothing', () => {
    const { files, problems } = walk([join(SRC, 'classify.ts')]);
    expect(problems).toEqual([]);
    // No package, no node: module.
    expect([...files].sort()).toEqual(['src/classify.ts', 'src/secrets/actions.ts', 'src/secrets/classes.ts', 'src/secrets/engine.ts', 'src/secrets/fingerprint.ts', 'src/secrets/keyword-scan.ts', 'src/secrets/keyword-scanners.generated.ts', 'src/secrets/path-globs.ts', 'src/secrets/placeholders.ts', 'src/secrets/regex-readings.generated.ts', 'src/secrets/required-chars.ts', 'src/secrets/rule.ts', 'src/secrets/rules.generated.ts', 'src/secrets/swayantra-tokens.ts', 'src/secrets/vendor-samples.ts']);
    for (const f of files) expect(importsOf(join(PKG, f)).every((spec) => spec !== null && spec.startsWith('./'))).toBe(true);
  });

  it('src/floors/index.ts (@swayantra/policy/floors) never reaches ./cedar: the catalog, the tier map and the parser only', () => {
    const { files, problems } = walk([join(SRC, 'floors', 'index.ts')]);
    expect(problems).toEqual([]);
    expect(files.filter((f) => f.startsWith('src/')).sort()).toEqual([
      'src/commands/catalog.ts',
      'src/commands/parse.ts',
      'src/commands/sha256.ts',
      'src/commands/tier-map.ts',
      'src/contract.ts',
      'src/floors/claude-code.ts',
      'src/floors/codex.ts',
      'src/floors/copilot.ts',
      'src/floors/cursor-cli.ts',
      'src/floors/index.ts',
      'src/floors/match.ts',
      'src/floors/specs.ts',
      'src/model.ts',
    ]);
    const pkg = JSON.parse(readFileSync(join(PKG, 'package.json'), 'utf8')) as { exports: Record<string, string> };
    expect(pkg.exports['./floors']).toBe('./src/floors/index.ts');
    expect(importsOf(join(SRC, 'index.ts'))).toContain('./floors');
  });

  it('the walk is not vacuous: the main entry reaches Cedar, and computed or unresolved imports fail', () => {
    const main = walk([join(SRC, 'index.ts')]);
    expect(main.problems.some((p) => p.includes('reaches src/cedar.ts'))).toBe(true);
    expect(main.problems.some((p) => p.includes('"@cedar-policy/cedar-wasm'))).toBe(true);
    expect(importsOf(join(SRC, 'cedar.ts')).some((s) => s?.startsWith('@cedar-policy/'))).toBe(true);
    const fixture = join(import.meta.dir, 'fixtures', 'import-boundary');
    const bad = walk([join(fixture, 'bad.ts')]);
    expect(bad.problems).toEqual([
      'test/fixtures/import-boundary/bad.ts imports "./missing": does not resolve',
      'test/fixtures/import-boundary/bad.ts: a computed import() or require() cannot be checked',
      'test/fixtures/import-boundary/bad.ts → src/cedar.ts: reaches src/cedar.ts',
    ]);
  });

  it('unbash has no dependencies of its own and is pinned exactly', () => {
    const pkg = JSON.parse(readFileSync(join(PKG, 'package.json'), 'utf8')) as { dependencies: Record<string, string>; exports: Record<string, string> };
    expect(pkg.dependencies.unbash).toBe('5.0.0');
    let dir = dirname(createRequire(join(PKG, 'package.json')).resolve('unbash'));
    while (!existsSync(join(dir, 'package.json'))) dir = dirname(dir);
    const unbash = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { name: string; license: string; dependencies?: Record<string, string> };
    expect(unbash).toMatchObject({ name: 'unbash', license: 'ISC' });
    expect(unbash.dependencies ?? {}).toEqual({});
  });

  it('is published as ./commands and ./classify, beside ./contract, and the main entry still re-exports everything', () => {
    const pkg = JSON.parse(readFileSync(join(PKG, 'package.json'), 'utf8')) as { exports: Record<string, string> };
    expect(pkg.exports['./commands']).toBe('./src/commands/index.ts');
    expect(pkg.exports['./classify']).toBe('./src/classify.ts');
    expect(pkg.exports['.']).toBe('./src/index.ts');
    const index = importsOf(join(SRC, 'index.ts'));
    expect(index).toContain('./commands');
    expect(index).toContain('./classify');
  });
});
