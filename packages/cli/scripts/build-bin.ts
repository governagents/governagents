#!/usr/bin/env bun
/**
 * build-bin — compiles `bin/governagents.ts` into standalone executables
 * ("compiled in CI for every target").
 *
 *   bun scripts/build-bin.ts                      # the five targets → dist/governagents-<target>
 *   bun scripts/build-bin.ts --host               # only this machine's target (tests, the startup benchmark)
 *   bun scripts/build-bin.ts --target bun-linux-x64 [--target …] [--outdir <dir>]
 *   bun scripts/build-bin.ts --host --pin-origin https://app.example.com --pin-tenant acme   # a pinned build
 *   bun scripts/build-bin.ts --target bun-linux-x64 --test-overrides-home <dir>             # a -test build (the CI benchmark)
 *   bun scripts/build-bin.ts --target bun-linux-x64 --test-overrides-sandbox <dir>          # a -test build for the spawn tests (CI, 1.8)
 *   bun scripts/build-bin.ts --target bun-darwin-arm64 --release-version 0.2.0              # bake the release version (scripts/release/build.mjs)
 *
 * `pnpm --filter governagents run build:bin` and `build:bin:host` run it. It is
 * `bun build --compile --bytecode --format esm --target=<t> bin/governagents.ts
 * --outfile dist/governagents-<t>` (`BUNDLE_OPTIONS`: bytecode is the hook's
 * start-up) through `Bun.build`, because two things the CLI flags alone do
 * not give are needed:
 *
 *   - **No autoload from the working directory.** A compiled Bun executable
 *     loads `.env` and `bunfig.toml` from its working directory by default,
 *     and a `bunfig.toml` `preload` runs code before ours. The hook runs in
 *     the repository the agent works in, so a cloned repository could set
 *     the hook's environment or run code inside it. All four autoloads are
 *     switched off (`--no-compile-autoload-dotenv`,
 *     `--no-compile-autoload-bunfig`; tsconfig and package.json are off by
 *     default and pinned off here). `test/build-bin.test.ts` plants both in
 *     the working directory and checks nothing happens.
 *   - **Cedar's wasm inside the binary.** `@cedar-policy/cedar-wasm/nodejs`
 *     reads `${__dirname}/cedar_wasm_bg.wasm` at load time, and `bun build
 *     --compile` bakes `__dirname` as the build machine's absolute path, so
 *     `governagents policy check` would work only on the machine that built it.
 *     A bundler plugin points that read at the wasm file embedded in the
 *     executable (`embedCedarWasm`). The `hook` group never loads it (the
 *     dispatcher imports `../src/index` lazily). After each build the binary
 *     is checked for any string literal holding the repository's absolute
 *     path (`bakedPath`), so another file read from the build machine fails
 *     the build too.
 *
 * A test build (`buildTarget(…, { testOverrides })`, used by the hook tests,
 * or `--test-overrides-home <dir>` for the CI start-up benchmark) also bakes
 * `__SWAYANTRA_HOOK_TEST__` into the binary: the hook then reads its two
 * configuration files from the test's directory, sends no desktop
 * notification and accepts a plain-http loopback url (`src/hook/config.ts`).
 * It is written next to the release name with a `-test` suffix; the release
 * command (no flag) never produces one.
 *
 * A pinned build (`--pin-origin <origin> --pin-tenant <slug>`, or
 * `buildTarget(…, { pin })`) bakes `__SWAYANTRA_PINNED_ORIGIN__` and
 * `__SWAYANTRA_PINNED_TENANT__`, as the `swayantra-hook` does (Claude Code auto-approve never applies "through a hook build
 * that is not pinned to the tenant's control plane and tenant"). The hook
 * then prints Claude Code's allow (auto-approve, or the allow after a
 * person's approval) from a user install only when its configuration names
 * that origin and tenant; a managed install's root-owned file counts as the
 * pin (`src/hook/main.ts`, `allowTrusted`). Both flags or neither.
 *
 * Every target compiles from any host: Bun downloads the target's runtime
 * for a cross-compile. The pinned Bun is 1.4.x; another
 * version refuses to build, so the five artefacts carry the runtime CI tests.
 * Every build bakes its target for `governagents --version` (`__SWAYANTRA_TARGET__`), and `--release-version <semver>` bakes the version
 * (`__SWAYANTRA_VERSION__`; package.json's otherwise). Signing, notarization
 * and the release layout (the `governagents-hook` and `swayantra-hook` hard links) are
 * `scripts/release/`.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import type { HookTestOverrides } from '../src/hook/config';

/** The five compile targets (Bun's target names carry the `bun-` prefix). */
export const BIN_TARGETS = ['bun-darwin-arm64', 'bun-darwin-x64', 'bun-linux-x64', 'bun-linux-arm64', 'bun-windows-x64'] as const;
export type BinTarget = (typeof BIN_TARGETS)[number];

/** The Bun minor version every artefact is built with. */
export const PINNED_BUN_MINOR = '1.4';

const PKG = path.resolve(import.meta.dir, '..');
const REPO = path.resolve(PKG, '..', '..');
export const ENTRY = path.join(PKG, 'bin', 'governagents.ts');
export const DEFAULT_OUTDIR = path.join(PKG, 'dist');

export function isBinTarget(value: unknown): value is BinTarget {
  return typeof value === 'string' && (BIN_TARGETS as readonly string[]).includes(value);
}

/** This machine's target, or null when it is not one of the five. */
export function hostTarget(platform: string = process.platform, arch: string = process.arch): BinTarget | null {
  const os = platform === 'win32' ? 'windows' : platform;
  const target = `bun-${os}-${arch}`;
  return isBinTarget(target) ? target : null;
}

/** `dist/governagents-<target>`, with `.exe` on Windows. */
export function outfileFor(target: BinTarget, outdir: string = DEFAULT_OUTDIR): string {
  return path.join(outdir, `governagents-${target}${target.startsWith('bun-windows-') ? '.exe' : ''}`);
}

/** The module whose wasm read is rewritten, and the line it reads the wasm with (cedar-wasm 4.12.0, `nodejs/cedar_wasm.js`). */
export const CEDAR_WASM_LOADER = /[\\/]@cedar-policy[\\/]cedar-wasm[\\/]nodejs[\\/]cedar_wasm\.js$/;
export const CEDAR_WASM_PATH_LINE = 'const wasmPath = `${__dirname}/cedar_wasm_bg.wasm`;';
/** `require` of the sibling `.wasm` makes the bundler embed it and yields its path inside the executable (`/$bunfs/…`). */
export const CEDAR_WASM_EMBEDDED_LINE = "const wasmPath = require('./cedar_wasm_bg.wasm');";

/** Rewrite cedar-wasm's loader to read the embedded wasm. Throws when the line is not there exactly once, so a cedar-wasm upgrade that moves it fails the build instead of shipping a binary that needs the build machine. */
export function embedCedarWasm(source: string): string {
  const at = source.indexOf(CEDAR_WASM_PATH_LINE);
  if (at < 0 || source.indexOf(CEDAR_WASM_PATH_LINE, at + 1) >= 0) {
    throw new Error(`build-bin: @cedar-policy/cedar-wasm/nodejs no longer reads its wasm with exactly one "${CEDAR_WASM_PATH_LINE}"; update embedCedarWasm for the new layout`);
  }
  return source.replace(CEDAR_WASM_PATH_LINE, CEDAR_WASM_EMBEDDED_LINE);
}

/**
 * What every build passes to `Bun.build` besides the entry, the defines, the plugin and the compile target.
 *
 *   - `bytecode`: JavaScriptCore bytecode compiled at build time and embedded beside the source, so a hook
 *     process does not parse the whole bundle before its first line runs. Every hook event starts a new
 *     process, and the parse was most of its start-up. On an M-series Mac (interleaved runs, 22 Oct 2026)
 *     `governagents --version` went from about 46 ms to 14 ms p50, and the allowed hook path
 *     (scripts/bench-hook-startup.mjs) from about 79 ms to 35 ms p50 with bytecode alone.
 *   - `format: 'esm'`: Bun's `--bytecode` defaults to CommonJS, where `import.meta.path`, `import.meta.dir`
 *     and `__dirname` are baked at build time as the build machine's absolute paths. `compiledSelf()`
 *     (`src/hook/main.ts`) would then never see `/$bunfs/`, so the exec rewrite would be refused, and
 *     `bakedPath` below would fail the build. ESM keeps them runtime values, as without bytecode.
 *   - `minify`: whitespace and identifiers, to keep the embedded source small. Syntax minification folds
 *     `import.meta` paths before compile on Bun 1.4.2; it stays off so the baked-path guard and the
 *     compiled/source checks stay valid.
 *
 * `test/build-bin.test.ts` pins these. Back on CommonJS, its compiled-binary case (no path of the build machine)
 * and `test/exec-lease.test.ts` (the compiled binary names itself in the rewrite) fail.
 */
export const BUNDLE_OPTIONS = {
  format: 'esm',
  bytecode: true,
  minify: { whitespace: true, identifiers: true, syntax: false },
} as const satisfies Pick<Bun.BuildConfig, 'format' | 'bytecode' | 'minify'>;

/** The first string literal in `binary` that starts with the absolute path `root` (a baked `__dirname`, `import.meta.dir` or file path), or null. Bundler comments name sources by relative path, so they never match. */
export function bakedPath(binary: Uint8Array, root: string = REPO): string | null {
  const buf = Buffer.from(binary.buffer, binary.byteOffset, binary.byteLength);
  for (const quote of ['"', "'", '`']) {
    const at = buf.indexOf(`${quote}${root}`);
    if (at >= 0) return buf.subarray(at, Math.min(buf.length, at + 160)).toString('utf8').split('\n')[0]!;
  }
  return null;
}

export interface BuiltBinary {
  target: BinTarget;
  file: string;
  bytes: number;
  sha256: string;
}

/** The control plane and tenant a pinned build is fixed to. */
export interface BuildPin {
  origin: string;
  tenant: string;
}

export interface BuildTargetOptions {
  /** Tests and the CI benchmark only: bake the hook's test overrides into a `-test` binary. */
  testOverrides?: HookTestOverrides;
  /** Bake the pin (`__SWAYANTRA_PINNED_ORIGIN__`, `__SWAYANTRA_PINNED_TENANT__`). */
  pin?: BuildPin;
  /** The release's version (`__SWAYANTRA_VERSION__`, printed by `--version`); package.json's when absent. */
  releaseVersion?: string;
}

/** A release version: semver, with an optional pre-release part (`0.2.0`, `0.2.0-beta.1`). */
export const RELEASE_VERSION_RE = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

/**
 * What `governagents --version` prints (`src/version.ts`). Every build bakes its target
 * (`__SWAYANTRA_TARGET__`, without Bun's `bun-` prefix: `darwin-arm64`); a release build also bakes
 * its version (`__SWAYANTRA_VERSION__`).
 */
export function versionDefines(target: BinTarget, releaseVersion?: string): Record<string, string> {
  if (releaseVersion !== undefined && !RELEASE_VERSION_RE.test(releaseVersion)) throw new Error(`build-bin: --release-version must be a semver version, not ${JSON.stringify(releaseVersion)}`);
  return { __SWAYANTRA_TARGET__: JSON.stringify(target.replace(/^bun-/, '')), ...(releaseVersion !== undefined ? { __SWAYANTRA_VERSION__: JSON.stringify(releaseVersion) } : {}) };
}

/** The tenant slug rule the server applies (`packages/tenant/src/middleware.ts`). */
const PIN_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

/** The pin normalised (`URL.origin`), or a throw: an https origin (http only on a loopback host, for tests) and a tenant slug. */
export function normalizePin(pin: BuildPin): BuildPin {
  let url: URL;
  try { url = new URL(pin.origin); } catch { throw new Error(`build-bin: --pin-origin is not a URL: ${JSON.stringify(pin.origin)}`); }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) throw new Error('build-bin: --pin-origin must be an https origin');
  if (url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) throw new Error('build-bin: --pin-origin must be an origin only (no path, query or credentials)');
  if (!PIN_SLUG_RE.test(pin.tenant)) throw new Error(`build-bin: --pin-tenant must be a tenant slug, not ${JSON.stringify(pin.tenant)}`);
  return { origin: url.origin, tenant: pin.tenant };
}

/** The `--define` values a build bakes in. */
export function buildDefines(opts: BuildTargetOptions): Record<string, string> {
  const define: Record<string, string> = {};
  if (opts.testOverrides) define.__SWAYANTRA_HOOK_TEST__ = JSON.stringify(JSON.stringify(opts.testOverrides));
  if (opts.pin) {
    const pin = normalizePin(opts.pin);
    define.__SWAYANTRA_PINNED_ORIGIN__ = JSON.stringify(pin.origin);
    define.__SWAYANTRA_PINNED_TENANT__ = JSON.stringify(pin.tenant);
  }
  return define;
}

/** The test overrides `--test-overrides-home <dir>` bakes in: the user file under `<dir>`, no managed file, no desktop notification. */
export function testOverridesForHome(home: string): HookTestOverrides {
  return { managedConfigPath: path.join(home, 'etc', 'governagents', 'config.json'), userConfigPath: path.join(home, '.governagents', 'config.json'), desktopNotifications: false };
}

/**
 * The test overrides `--test-overrides-sandbox <dir>` bakes in: the layout of the hook
 * tests' sandbox (`hookSandbox(dir)` in `test/helpers/control-plane.ts`), `<dir>/etc/config.json` as the
 * managed file, owned by the building user, `<dir>/home/.governagents/config.json` as the user file, and no
 * desktop notification. CI's `hook-binary` job builds the `bun-linux-x64` spawn-test artefact with it and
 * runs `test/hook-spawn.test.ts` against that artefact (`SWAYANTRA_SPAWN_TEST_BINARY`), not a binary the
 * test compiles itself.
 */
export function testOverridesForSandbox(dir: string, uid: number = process.getuid?.() ?? 0): HookTestOverrides {
  return { managedConfigPath: path.join(dir, 'etc', 'config.json'), userConfigPath: path.join(dir, 'home', '.governagents', 'config.json'), managedOwnerUid: uid, desktopNotifications: false };
}

/** Compile one target. Throws on a build error, an un-embedded cedar-wasm, or a baked absolute path. */
export async function buildTarget(target: BinTarget, outdir: string = DEFAULT_OUTDIR, opts: BuildTargetOptions = {}): Promise<BuiltBinary> {
  mkdirSync(outdir, { recursive: true });
  const release = outfileFor(target, outdir);
  const file = opts.testOverrides ? release.replace(/(\.exe)?$/, '-test$1') : release;
  let embedded = 0;
  const define = { __SWAYANTRA_COMPILED__: 'true', ...versionDefines(target, opts.releaseVersion), ...buildDefines(opts) };
  const result = await Bun.build({
    entrypoints: [ENTRY],
    ...BUNDLE_OPTIONS,
    define,
    compile: {
      target,
      outfile: file,
      autoloadDotenv: false,
      autoloadBunfig: false,
      autoloadTsconfig: false,
      autoloadPackageJson: false,
    },
    plugins: [{
      name: 'swayantra-embed-cedar-wasm',
      setup(build) {
        build.onLoad({ filter: CEDAR_WASM_LOADER }, async (args) => {
          embedded += 1;
          return { contents: embedCedarWasm(await Bun.file(args.path).text()), loader: 'js' };
        });
      },
    }],
  });
  if (!result.success) throw new Error(`build-bin: ${target} failed:\n${result.logs.map(String).join('\n')}`);
  if (embedded === 0) throw new Error(`build-bin: ${target}: @cedar-policy/cedar-wasm/nodejs was not bundled through the embed plugin; the policy group would read its wasm from the build machine`);
  const bytes = readFileSync(file);
  const baked = bakedPath(bytes);
  if (baked) throw new Error(`build-bin: ${target}: the binary holds the build machine's path ${JSON.stringify(baked)}; it would read a file that exists only here`);
  return { target, file, bytes: bytes.byteLength, sha256: createHash('sha256').update(bytes).digest('hex') };
}

export interface BuildArgs {
  targets: BinTarget[];
  outdir: string;
  /** `--pin-origin` and `--pin-tenant`, together. */
  pin?: BuildPin;
  /** `--test-overrides-home <dir>`: a `-test` build reading `<dir>/.governagents/config.json`. */
  testOverridesHome?: string;
  /** `--test-overrides-sandbox <dir>` (1.8): a `-test` build laid out like the spawn tests' sandbox (`testOverridesForSandbox`). */
  testOverridesSandbox?: string;
  /** `--release-version <semver>`: baked for `governagents --version`. */
  releaseVersion?: string;
}

/**
 * `--host`, `--target <t>` (repeatable), `--outdir <dir>`, `--pin-origin
 * <origin>` with `--pin-tenant <slug>`, and `--test-overrides-home <dir>` or
 * `--test-overrides-sandbox <dir>` (not both); no target flag means all five.
 * Throws on anything else.
 */
export function parseBuildArgs(argv: readonly string[]): BuildArgs {
  const targets: BinTarget[] = [];
  let outdir = DEFAULT_OUTDIR;
  let pinOrigin: string | null = null;
  let pinTenant: string | null = null;
  let testOverridesHome: string | undefined;
  let testOverridesSandbox: string | undefined;
  let releaseVersion: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--host') {
      const host = hostTarget();
      if (!host) throw new Error(`build-bin: this machine (${process.platform}-${process.arch}) is not one of ${BIN_TARGETS.join(', ')}`);
      targets.push(host);
    } else if (arg === '--target') {
      const t = argv[++i];
      if (!isBinTarget(t)) throw new Error(`build-bin: --target must be one of ${BIN_TARGETS.join(', ')}, not ${JSON.stringify(t ?? '')}`);
      targets.push(t);
    } else if (arg === '--outdir') {
      const d = argv[++i];
      if (!d) throw new Error('build-bin: --outdir needs a directory');
      outdir = path.resolve(d);
    } else if (arg === '--pin-origin' || arg === '--pin-tenant') {
      const v = argv[++i];
      if (!v) throw new Error(`build-bin: ${arg} needs a value`);
      if (arg === '--pin-origin') pinOrigin = v;
      else pinTenant = v;
    } else if (arg === '--test-overrides-home') {
      const d = argv[++i];
      if (!d) throw new Error('build-bin: --test-overrides-home needs a directory');
      testOverridesHome = path.resolve(d);
    } else if (arg === '--test-overrides-sandbox') {
      const d = argv[++i];
      if (!d) throw new Error('build-bin: --test-overrides-sandbox needs a directory');
      testOverridesSandbox = path.resolve(d);
    } else if (arg === '--release-version') {
      const v = argv[++i];
      if (!v || !RELEASE_VERSION_RE.test(v)) throw new Error(`build-bin: --release-version must be a semver version, not ${JSON.stringify(v ?? '')}`);
      releaseVersion = v;
    } else {
      throw new Error(`build-bin: unknown argument ${JSON.stringify(arg)}`);
    }
  }
  if ((pinOrigin === null) !== (pinTenant === null)) throw new Error('build-bin: --pin-origin and --pin-tenant go together');
  if (testOverridesHome && testOverridesSandbox) throw new Error('build-bin: --test-overrides-home and --test-overrides-sandbox are two layouts; pass one');
  const out: BuildArgs = { targets: targets.length ? [...new Set(targets)] : [...BIN_TARGETS], outdir };
  if (pinOrigin !== null && pinTenant !== null) out.pin = normalizePin({ origin: pinOrigin, tenant: pinTenant });
  if (testOverridesHome) out.testOverridesHome = testOverridesHome;
  if (testOverridesSandbox) out.testOverridesSandbox = testOverridesSandbox;
  if (releaseVersion !== undefined) out.releaseVersion = releaseVersion;
  return out;
}

/** The command: build, print one line per target, write `SHA256SUMS`. Returns the exit code. */
export async function runBuild(argv: readonly string[], opts: { bunVersion?: string; log?: (line: string) => void; error?: (line: string) => void } = {}): Promise<number> {
  const log = opts.log ?? ((line: string) => console.log(line));
  const error = opts.error ?? ((line: string) => console.error(line));
  const version = opts.bunVersion ?? Bun.version;
  try {
    if (!version.startsWith(`${PINNED_BUN_MINOR}.`)) throw new Error(`build-bin: Bun ${PINNED_BUN_MINOR}.x is pinned; this is Bun ${version}`);
    const { targets, outdir, pin, testOverridesHome, testOverridesSandbox, releaseVersion } = parseBuildArgs(argv);
    const testOverrides = testOverridesHome ? testOverridesForHome(testOverridesHome) : testOverridesSandbox ? testOverridesForSandbox(testOverridesSandbox) : undefined;
    const built: BuiltBinary[] = [];
    for (const target of targets) {
      const b = await buildTarget(target, outdir, { ...(pin ? { pin } : {}), ...(testOverrides ? { testOverrides } : {}), ...(releaseVersion !== undefined ? { releaseVersion } : {}) });
      built.push(b);
      const shown = path.relative(process.cwd(), b.file);
      log(`built ${b.target} → ${shown.startsWith('..') ? b.file : shown} (${(b.bytes / 1e6).toFixed(1)} MB, sha256 ${b.sha256})`);
    }
    writeFileSync(path.join(outdir, 'SHA256SUMS'), built.map((b) => `${b.sha256}  ${path.basename(b.file)}\n`).join(''));
    log(`build-bin: ${built.length} target(s), Bun ${version}${releaseVersion !== undefined ? `, release ${releaseVersion}` : ''}${pin ? `, pinned to ${pin.origin} tenant ${pin.tenant}` : ''}${testOverridesHome ? `, test build reading ${testOverridesHome}` : ''}${testOverridesSandbox ? `, spawn-test build for the sandbox ${testOverridesSandbox}` : ''}`);
    return 0;
  } catch (err) {
    error(err instanceof Error ? err.message : String(err));
    return 1;
  }
}

if (import.meta.main) process.exit(await runBuild(process.argv.slice(2)));
