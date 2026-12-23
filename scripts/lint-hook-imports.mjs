#!/usr/bin/env node
/**
 * lint-hook-imports — no cedar-wasm is reachable from `governagents hook`
 * ("An import-graph lint guarantees no
 * cedar-wasm is reachable from `hook`").
 *
 *   node scripts/lint-hook-imports.mjs                  # the real tree (`pnpm lint` runs this)
 *   node scripts/lint-hook-imports.mjs --bundle         # also bundle and compile each hook entry alone and grep both (CI)
 *   node scripts/lint-hook-imports.mjs --bundle --no-compile   # the bundle only (faster, local)
 *   node scripts/lint-hook-imports.mjs --entry <file> [--entry …] [--dispatcher <file>]   # other roots (tests)
 *
 * It walks every import reachable from each hook entry across the workspace
 * packages: static imports and re-exports, `import type` (erased at run time,
 * counted anyway, which is stricter), dynamic `import()` with a literal and
 * `require()`. A dynamic import or require with a computed specifier fails,
 * because nothing can prove what it loads. It fails on:
 *
 *   - `@cedar-policy/cedar-wasm` (any build) and `packages/policy/src/cedar.ts`;
 *   - the `@governagents/policy` and `@governagents/connectors` main entries, by
 *     name or by path: only the subpaths in `ALLOWED_SUBPATHS` are allowed
 *     (`@governagents/policy/contract`, the `/commands` and `/classify`,
 *     and `@governagents/connectors/hooks`), and each is walked in turn, so a
 *     subpath that reaches `./cedar` still fails;
 *   - any proprietary package or file: a workspace path that is not in
 *     `oss/MANIFEST.json`'s `open` list (so `packages/cli` itself must be
 *     listed there);
 *   - a third-party package not in `ALLOWED_THIRD_PARTY`. An allowed one
 *     (`unbash`, the parser behind `@governagents/policy/commands`) is
 *     walked like workspace code, through its runtime files (the `default`
 *     export, not its `.d.ts`): it may import only Node and Bun built-ins,
 *     its own files and other allowed packages, so it is proved cedar-free
 *     rather than trusted;
 *   - an import that does not resolve.
 *
 * The dispatcher (`packages/cli/bin/governagents.ts`) may statically import only
 * hook entries; its other groups load `../src/index` with `import()` inside
 * their branch, so they are not part of the hook's start-up.
 *
 * `--bundle` is the run-time half (also the CI check): it
 * bundles each hook entry alone with `bun build --target=bun`, then compiles
 * it alone with `bun build --compile`, and fails when either output
 * names `@cedar-policy` or `cedar-wasm` / `cedar_wasm`. The release binary
 * (`packages/cli/scripts/build-bin.ts`) is not grepped: it embeds Cedar on
 * purpose for `governagents policy check`, which the dispatcher loads with
 * `import()` outside the hook path, and the dispatcher check below keeps it
 * out of `governagents hook`'s start-up.
 *
 * `--bundle` with no `--entry` also lints, bundles and compiles
 * `BUNDLE_ONLY_ENTRIES`: files that are not hook entries yet but must already
 * be cedar-free when compiled. It is empty: `hook/main.ts` now
 * imports `@governagents/policy/commands` (local context, offline classifier) and
 * `/classify` (the local scan), so the hook entry's own bundle covers the
 * classifier, `unbash` and the detectors.
 *
 * It is not a hook entry: the dispatcher still loads
 * it with `import()`, so `governagents hook` never evaluates it.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { builtinModules, createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

/** The repository root, through any symlink, so it compares equal to the real paths imports resolve to. */
export const REPO = realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
const real = (p) => { try { return realpathSync(p); } catch { return p; } };

/** The roots of the hook graph, relative to the repository. */
export const HOOK_ENTRIES = ['packages/cli/src/hook/main.ts'];
/**
 * The `governagents mcp` bridge's command module, walked (and,
 * under `--bundle`, bundled and compiled) with the hook's rules and no
 * dispatcher, whenever no `--entry` is given. No cedar-wasm is reachable from it.
 */
export const BRIDGE_ENTRIES = ['packages/cli/src/commands/mcp.ts'];
/**
 * Roots `--bundle` also checks when no `--entry` is given, walked with no
 * dispatcher. Empty since wired the classifier into `hook/main.ts` (it
 * held a classifier fixture before that); add a root here for code that must
 * be cedar-free before a hook entry imports it.
 */
export const BUNDLE_ONLY_ENTRIES = [];
/** The one entry point; it may statically import hook entries only. */
export const DISPATCHER = 'packages/cli/bin/governagents.ts';

export const ALLOWED_SUBPATHS = {
  '@governagents/policy': ['contract', 'commands', 'classify', 'hook-local', 'outcome-unknown'],
  '@governagents/connectors': ['hooks', 'agent-rules'],
};
/**
 * Third-party packages the hook graph may import. Each is walked (its runtime
 * files), so one that reaches cedar-wasm still fails. Add one only after a
 * licence check: `unbash` (ISC, no dependencies) is the shell parser.
 */
export const ALLOWED_THIRD_PARTY = ['unbash'];

const CEDAR_FILE = 'packages/policy/src/cedar.ts';
const MAIN_ENTRY_FILES = {
  'packages/policy/src/index.ts': '@governagents/policy',
  'packages/connectors/src/index.ts': '@governagents/connectors',
};
const BUNDLE_FORBIDDEN = /@cedar-policy|cedar[-_]wasm/;
const BUILTINS = new Set(builtinModules.map((m) => m.replace(/^node:/, '')));

const OPTIONS = {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  resolveJsonModule: true,
  allowJs: true,
  allowImportingTsExtensions: true,
  noEmit: true,
};

const toPosix = (p) => p.split(path.sep).join('/');
const rel = (repo, file) => toPosix(path.relative(repo, file));
const under = (relPath, dir) => relPath === dir || relPath.startsWith(`${dir}/`);

/** Workspace package name → directory (relative), from pnpm-workspace.yaml's `<dir>/*` globs. */
export function workspacePackages(repo = REPO) {
  const globs = [...readFileSync(path.join(repo, 'pnpm-workspace.yaml'), 'utf8').matchAll(/^\s*-\s*["']?([^"'*\s]+)\/\*["']?\s*$/gm)].map((m) => m[1]);
  const map = new Map();
  for (const dir of globs) {
    const abs = path.join(repo, dir);
    if (!existsSync(abs)) continue;
    for (const name of readdirSync(abs)) {
      const pkgJson = path.join(abs, name, 'package.json');
      if (!existsSync(pkgJson)) continue;
      const pkg = JSON.parse(readFileSync(pkgJson, 'utf8'));
      if (typeof pkg.name === 'string') map.set(pkg.name, `${dir}/${name}`);
    }
  }
  return map;
}

/** The open (Apache-2.0) paths from oss/MANIFEST.json. */
export function openPaths(repo = REPO) {
  return JSON.parse(readFileSync(path.join(repo, 'oss', 'MANIFEST.json'), 'utf8')).open.map((o) => o.path);
}

/** Every import of one file: `{ spec, kind, line }`, `spec` null for a computed `import()` or `require()`. */
export function collectImports(fileName, text) {
  const kind = /\.tsx$/.test(fileName) ? ts.ScriptKind.TSX : /\.(m|c)?js$/.test(fileName) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, kind);
  const out = [];
  const add = (node, spec, k) => out.push({ spec, kind: k, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1 });
  const visit = (node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) add(node, node.moduleSpecifier.text, node.importClause?.isTypeOnly ? 'type' : 'static');
    else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) add(node, node.moduleSpecifier.text, node.isTypeOnly ? 'type' : 'static');
    else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      const e = node.moduleReference.expression;
      add(node, ts.isStringLiteral(e) ? e.text : null, 'require');
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) add(node, node.argument.literal.text, 'type');
    else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const dynamic = callee.kind === ts.SyntaxKind.ImportKeyword;
      const req = ts.isIdentifier(callee) && callee.text === 'require';
      if (dynamic || req) {
        const a = node.arguments[0];
        add(node, a && ts.isStringLiteralLike(a) ? a.text : null, dynamic ? 'dynamic' : 'require');
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function packageOf(spec) {
  const parts = spec.split('/');
  const n = spec.startsWith('@') ? 2 : 1;
  return { name: parts.slice(0, n).join('/'), subpath: parts.slice(n).join('/') };
}

function resolveSpec(spec, fromFile) {
  const { resolvedModule } = ts.resolveModuleName(spec, fromFile, OPTIONS, ts.sys);
  return resolvedModule ? real(resolvedModule.resolvedFileName) : null;
}

/**
 * Lint the hook graph. Returns `{ problems, files }`: each problem names the
 * import chain from the entry, `files` every repository file reached.
 */
export function lintHookImports({ repo: repoIn = REPO, entries = HOOK_ENTRIES, dispatcher = DISPATCHER } = {}) {
  const repo = real(repoIn);
  const workspace = workspacePackages(repo);
  const open = openPaths(repo);
  const isOpen = (relPath) => open.some((dir) => under(relPath, dir));
  const problems = [];
  const parent = new Map();
  const chain = (file) => {
    const names = [];
    for (let f = file; f; f = parent.get(f)) names.unshift(rel(repo, f));
    return names.join(' → ');
  };
  const entryFiles = entries.map((e) => real(path.resolve(repo, e)));
  const seen = new Set();
  const queue = [];
  for (const e of entryFiles) {
    if (!existsSync(e)) { problems.push(`${rel(repo, e)}: the hook entry does not exist`); continue; }
    if (!isOpen(rel(repo, e))) problems.push(`${rel(repo, e)}: the hook entry is not open source (oss/MANIFEST.json)`);
    queue.push(e);
  }

  /** Files of allowed third-party packages, by file: the package name and its root directory. */
  const thirdParty = new Map();

  /** Queue a runtime file of an allowed third-party package. */
  const reachThirdParty = (target, from, spec, pkg) => {
    if (!/\.(js|mjs|cjs|json)$/.test(target)) { problems.push(`${chain(from)} imports ${JSON.stringify(spec)}: resolves to ${rel(repo, target)}, not a JavaScript file`); return; }
    if (target.endsWith('.json') || seen.has(target) || parent.has(target)) return;
    thirdParty.set(target, pkg);
    parent.set(target, from);
    queue.push(target);
  };

  /** Check a resolved file reached from `from`; queue it when it is source to walk. */
  const reach = (target, from, spec) => {
    const r = rel(repo, target);
    const at = `${chain(from)} imports ${JSON.stringify(spec)}`;
    if (r.startsWith('..') || r.split('/').includes('node_modules')) { problems.push(`${at}: resolves outside the workspace sources (${target})`); return; }
    if (r === CEDAR_FILE) { problems.push(`${at}: reaches ${CEDAR_FILE}, which loads cedar-wasm`); return; }
    if (MAIN_ENTRY_FILES[r]) { problems.push(`${at}: reaches the ${MAIN_ENTRY_FILES[r]} main entry (${r}), which reaches cedar-wasm; import an allowed subpath (${allowedList()})`); return; }
    if (!isOpen(r)) { problems.push(`${at}: reaches ${r}, which is not open source (oss/MANIFEST.json); the hook may import open packages only`); return; }
    if (/\.(ts|tsx|mts|cts|js|mjs|cjs)$/.test(r) && !r.endsWith('.d.ts') && !seen.has(target) && !parent.has(target)) {
      parent.set(target, from);
      queue.push(target);
    }
  };

  while (queue.length) {
    const file = queue.shift();
    if (seen.has(file)) continue;
    seen.add(file);
    const own = thirdParty.get(file);
    for (const imp of collectImports(file, readFileSync(file, 'utf8'))) {
      const at = `${chain(file)}:${imp.line}`;
      const spec = imp.spec;
      if (spec === null) { problems.push(`${at}: a computed ${imp.kind === 'dynamic' ? 'import()' : 'require()'} cannot be checked; use a string literal`); continue; }
      if (spec.startsWith('node:') || BUILTINS.has(spec.split('/')[0]) || spec === 'bun' || spec.startsWith('bun:')) continue;
      if (spec.startsWith('@cedar-policy/')) { problems.push(`${at} imports ${JSON.stringify(spec)}: cedar-wasm may not be reachable from the hook`); continue; }
      const relative = spec.startsWith('.') || spec.startsWith('/');
      if (own && relative) {
        // Inside an allowed third-party package: its own files only.
        const target = resolveRuntime(spec, file);
        if (!target) { problems.push(`${at} imports ${JSON.stringify(spec)}: does not resolve`); continue; }
        if (!under(toPosix(target), toPosix(own.root))) { problems.push(`${at} imports ${JSON.stringify(spec)}: leaves the ${own.name} package (${rel(repo, target)})`); continue; }
        reachThirdParty(target, file, spec, own);
        continue;
      }
      if (!relative) {
        const { name, subpath } = packageOf(spec);
        const dir = workspace.get(name);
        if (dir === undefined || own) {
          if (!ALLOWED_THIRD_PARTY.includes(name)) {
            problems.push(own
              ? `${at} imports ${JSON.stringify(spec)}: ${own.name} may import only built-ins, its own files and ALLOWED_THIRD_PARTY packages`
              : `${at} imports ${JSON.stringify(spec)}: a third-party package; the hook graph imports Node and Bun built-ins, open workspace packages and ALLOWED_THIRD_PARTY only`);
            continue;
          }
          const target = resolveRuntime(spec, file);
          const root = target && packageRoot(target, name);
          if (!target || !root) { problems.push(`${at} imports ${JSON.stringify(spec)}: does not resolve (is it a dependency of that package?)`); continue; }
          reachThirdParty(target, file, spec, { name, root });
          continue;
        }
        if (!isOpen(dir)) { problems.push(`${at} imports ${JSON.stringify(spec)}: ${name} (${dir}) is proprietary; the hook may import open packages only`); continue; }
        const allowed = ALLOWED_SUBPATHS[name];
        if (allowed && !allowed.includes(subpath)) {
          problems.push(subpath === ''
            ? `${at} imports ${JSON.stringify(spec)}: the ${name} main entry reaches cedar-wasm; import an allowed subpath (${allowedList()})`
            : `${at} imports ${JSON.stringify(spec)}: only ${allowed.map((s) => `${name}/${s}`).join(', ')} may be imported from ${name}`);
          continue;
        }
      }
      const target = resolveSpec(spec, file);
      if (!target) { problems.push(`${at} imports ${JSON.stringify(spec)}: does not resolve${relative ? '' : ' (is it a dependency of that package?)'}`); continue; }
      reach(target, file, spec);
    }
  }

  if (dispatcher) {
    const d = real(path.resolve(repo, dispatcher));
    if (!existsSync(d)) problems.push(`${rel(repo, d)}: the dispatcher does not exist`);
    else {
      const staticImports = collectImports(d, readFileSync(d, 'utf8')).filter((i) => i.kind === 'static' || i.kind === 'type');
      for (const imp of staticImports) {
        const target = resolveSpec(imp.spec, d);
        if (!target || !entryFiles.includes(target)) problems.push(`${rel(repo, d)}:${imp.line} statically imports ${JSON.stringify(imp.spec)}: the dispatcher may statically import only the hook entries (${entries.join(', ')}); load anything else with import() inside its branch`);
      }
      if (!staticImports.some((i) => entryFiles.includes(resolveSpec(i.spec, d)))) problems.push(`${rel(repo, d)}: does not import the hook entry, so \`governagents hook\` is not the graph this lint walked`);
    }
  }
  return { problems, files: [...seen].map((f) => rel(repo, f)).sort() };
}

/** Resolve as the runtime does (Node's `require` conditions, which take an ESM package's `default` export), not to a `.d.ts`. */
function resolveRuntime(spec, fromFile) {
  try {
    return real(createRequire(fromFile).resolve(spec));
  } catch {
    return null;
  }
}

/** The directory of the nearest `package.json` above `file` that names `name`. */
function packageRoot(file, name) {
  for (let dir = path.dirname(file); dir !== path.dirname(dir); dir = path.dirname(dir)) {
    const pkg = path.join(dir, 'package.json');
    if (!existsSync(pkg)) continue;
    try {
      if (JSON.parse(readFileSync(pkg, 'utf8')).name === name) return dir;
    } catch {
      return null;
    }
  }
  return null;
}

function allowedList() {
  return Object.entries(ALLOWED_SUBPATHS).flatMap(([n, subs]) => subs.map((s) => `${n}/${s}`)).join(', ');
}

/**
 * Bundle each entry alone with `bun build`, then compile it alone with
 * `bun build --compile` (unless `compile: false`), and grep both for
 * cedar-wasm. Returns `{ problems, bundles: [{ entry, bytes, compiledBytes? }] }`.
 */
export function lintBundles({ repo = REPO, entries = HOOK_ENTRIES, bun = process.env.BUN_BIN || 'bun', compile = true } = {}) {
  const problems = [];
  const bundles = [];
  const dir = mkdtempSync(path.join(tmpdir(), 'lint-hook-bundle-'));
  try {
    entries.forEach((entry, i) => {
      const out = path.join(dir, `hook-${i}.js`);
      const res = spawnSync(bun, ['build', path.resolve(repo, entry), '--target=bun', '--outfile', out], { cwd: repo, encoding: 'utf8' });
      if (res.error || res.status !== 0) { problems.push(`${entry}: bun build failed: ${(res.error?.message ?? `${res.stderr}${res.stdout}`).trim()}`); return; }
      const text = readFileSync(out, 'utf8');
      const m = BUNDLE_FORBIDDEN.exec(text);
      if (m) {
        const line = text.slice(text.lastIndexOf('\n', m.index) + 1, text.indexOf('\n', m.index) >>> 0).slice(0, 200);
        problems.push(`${entry}: the bundle contains ${JSON.stringify(m[0])} (${line.trim()})`);
      }
      const bundle = { entry, bytes: Buffer.byteLength(text) };
      bundles.push(bundle);
      if (!compile) return;
      const exe = path.join(dir, `hook-${i}-compiled${process.platform === 'win32' ? '.exe' : ''}`);
      const built = spawnSync(bun, ['build', path.resolve(repo, entry), '--compile', '--no-compile-autoload-dotenv', '--no-compile-autoload-bunfig', '--outfile', exe], { cwd: repo, encoding: 'utf8' });
      if (built.error || built.status !== 0) { problems.push(`${entry}: bun build --compile failed: ${(built.error?.message ?? `${built.stderr}${built.stdout}`).trim()}`); return; }
      // The executable is binary: latin1 maps each byte to one char, so the regex sees the embedded source as written.
      const binary = readFileSync(exe);
      const hit = BUNDLE_FORBIDDEN.exec(binary.toString('latin1'));
      if (hit) problems.push(`${entry}: the compiled binary contains ${JSON.stringify(hit[0])}`);
      bundle.compiledBytes = binary.length;
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  return { problems, bundles };
}

function parseArgs(argv) {
  const entries = [];
  let dispatcher = DISPATCHER;
  let bundle = false;
  let compile = true;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--entry' && argv[i + 1]) entries.push(argv[++i]);
    else if (a === '--dispatcher' && argv[i + 1]) dispatcher = argv[++i];
    else if (a === '--no-dispatcher') dispatcher = null;
    else if (a === '--bundle') bundle = true;
    else if (a === '--no-compile') compile = false;
    else throw new Error(`lint-hook-imports: unknown argument ${JSON.stringify(a)}`);
  }
  return { entries: entries.length ? entries : HOOK_ENTRIES, dispatcher, bundle, compile };
}

// Compared through realpath: run through a symlink, argv[1] is the link and import.meta.url the target, and a lint that silently skipped would pass.
const invokedDirectly = Boolean(process.argv[1]) && real(path.resolve(process.argv[1])) === real(fileURLToPath(import.meta.url));
if (invokedDirectly) {
  let args;
  try { args = parseArgs(process.argv.slice(2)); } catch (err) { console.error(err.message); process.exit(2); }
  const entries = args.entries.map((e) => rel(REPO, path.resolve(process.cwd(), e)));
  const dispatcher = args.dispatcher === null ? null : rel(REPO, path.resolve(process.cwd(), args.dispatcher));
  const { problems, files } = lintHookImports({ entries, dispatcher });
  // CI's compiled check also covers the bundle-only roots (none since wired the classifier into the hook entry).
  const extra = args.bundle && args.entries === HOOK_ENTRIES ? [...BUNDLE_ONLY_ENTRIES] : [];
  for (const e of extra) problems.push(...lintHookImports({ entries: [e], dispatcher: null }).problems);
  // The bridge's graph, always on the real tree (and in the bundles under --bundle).
  const bridge = args.entries === HOOK_ENTRIES ? BRIDGE_ENTRIES : [];
  for (const e of bridge) {
    const b = lintHookImports({ entries: [e], dispatcher: null });
    problems.push(...b.problems);
    console.log(`lint-hook-imports: clean: ${b.files.length} file(s) reachable from ${e} (the governagents mcp bridge)`);
  }
  extra.push(...bridge);
  let bundles = [];
  if (args.bundle && problems.length === 0) {
    const b = lintBundles({ entries: [...entries, ...extra], compile: args.compile });
    problems.push(...b.problems);
    bundles = b.bundles;
  }
  if (problems.length) {
    console.error('lint-hook-imports: the hook graph reaches code it may not:');
    for (const p of problems) console.error(`  ${p}`);
    process.exit(1);
  }
  console.log(`lint-hook-imports: clean: ${files.length} file(s) reachable from ${entries.join(', ')}${dispatcher ? `; ${dispatcher} statically imports only the hook entry` : ''}`);
  for (const b of bundles) {
    console.log(`lint-hook-imports: ${b.entry} bundled alone is ${(b.bytes / 1024).toFixed(1)} KiB with no cedar-wasm`);
    if (b.compiledBytes !== undefined) console.log(`lint-hook-imports: ${b.entry} compiled alone is ${(b.compiledBytes / 1048576).toFixed(1)} MiB with no cedar-wasm`);
  }
}
