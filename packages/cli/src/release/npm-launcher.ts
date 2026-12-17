/**
 * The npm wrapper's launcher.
 *
 * `scripts/release/build-npm.mjs` bundles this file for Node (CommonJS, no dependencies) into the
 * generated wrapper package as `bin/governagents.js` (its bins `governagents` and `swayantra`, the earlier name), next to the release's `manifest.json` and
 * `manifest.json.sig`. The wrapper has no `preinstall`, `install` or `postinstall` script: npm
 * installs the platform package through `optionalDependencies` (its `os` and `cpu` pick one), and
 * this launcher, on every run:
 *
 *   1. verifies the bundled manifest's Ed25519 signature with the release keys compiled in at build
 *      time (`./keys.ts`), and that it is the wrapper's own version;
 *   2. finds the platform package for this machine and checks it is the same version;
 *   3. hashes its binary and compares the sha256 and size with the manifest's entry for this target;
 *   4. only then runs it, with the same arguments, and exits as it exits.
 *
 * Anything that does not match is refused with a reason on stderr and exit 1, and the binary is not
 * run. It does not check the manifest's expiry: the bundled manifest is fixed when the version is
 * published (npm versions are immutable), and expiry protects `update` and `install.sh` from a
 * frozen channel, not an installed package. Node has no `exec`, so the binary runs as a child; the
 * hash is of the file as it is just before it is started (a same-user process could still swap it
 * in between, as it could replace the wrapper itself).
 */
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, readFileSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import { RELEASE_MANIFEST_KEYS } from './keys';
import { PUBLISHED_TARGETS, checkArtifact, verifyManifest, type ReleaseKeys, type ReleaseTarget } from './manifest';
import { hashFileSync } from './self-hash';
import { MANIFEST_FILE, SIGNATURE_FILE } from './site';

/** Baked by build-npm.mjs: `{ "<target>": "@<scope>/cli-<target>" }`. */
declare const __SWAYANTRA_NPM_PLATFORM_PACKAGES__: string | undefined;
/** Baked only into a test build (whose generated packages are `private`, so npm refuses to publish them). */
declare const __SWAYANTRA_NPM_TEST_KEYS__: string | undefined;

export type LaunchPlan = { ok: true; binary: string; target: ReleaseTarget; version: string } | { ok: false; detail: string };

export interface LaunchOptions {
  /** The wrapper package's directory (the one holding its package.json and the manifest). */
  root: string;
  platform: string;
  arch: string;
  keys: ReleaseKeys;
  platformPackages: Readonly<Record<string, string>>;
  /** A Windows hook must start through the authenticated native companion, never directly in Bun. */
  hook?: boolean;
}

/** The binary's file name inside a platform package's `bin/` (`governagents.exe` for windows-x64). */
export function launcherBinaryName(target: ReleaseTarget): string {
  return target.startsWith('windows-') ? 'governagents.exe' : 'governagents';
}

/** The native Windows hook launcher beside it in the windows-x64 package's `bin/`. */
export const NPM_WINDOWS_HOOK_LAUNCHER = 'governagents-hook.exe';

/** This machine's release target, or null (`win32` is `windows`; since windows-x64 is published). */
export function launcherTarget(platform: string, arch: string): ReleaseTarget | null {
  const t = `${platform === 'win32' ? 'windows' : platform}-${arch}`;
  return (PUBLISHED_TARGETS as readonly string[]).includes(t) ? (t as ReleaseTarget) : null;
}

const readJson = (file: string): Record<string, unknown> => JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;

/** Everything up to running the binary: which file, or why not. Never runs anything. */
export function planLaunch(o: LaunchOptions): LaunchPlan {
  const target = launcherTarget(o.platform, o.arch);
  if (!target) return { ok: false, detail: `no governagents binary is published for ${o.platform}-${o.arch}` };
  let wrapperVersion: string;
  let manifest: string;
  let signature: string;
  try {
    wrapperVersion = String(readJson(path.join(o.root, 'package.json')).version);
    manifest = readFileSync(path.join(o.root, MANIFEST_FILE), 'utf8');
    signature = readFileSync(path.join(o.root, SIGNATURE_FILE), 'utf8');
  } catch (e) {
    return { ok: false, detail: `the wrapper package is incomplete: ${e instanceof Error ? e.message : String(e)}` };
  }
  const v = verifyManifest(manifest, signature, o.keys);
  if (!v.ok) return { ok: false, detail: `the bundled release manifest is refused (${v.reason}): ${v.detail}` };
  if (v.manifest.version !== wrapperVersion) return { ok: false, detail: `the bundled manifest is for ${v.manifest.version}, this package is ${wrapperVersion}` };
  const name = o.platformPackages[target];
  if (!name) return { ok: false, detail: `this wrapper names no package for ${target}` };
  let pkgJson: string;
  try {
    pkgJson = createRequire(path.join(o.root, 'package.json')).resolve(`${name}/package.json`);
  } catch {
    return { ok: false, detail: `${name} is not installed (npm installs it through optionalDependencies; reinstall without --omit=optional or --no-optional)` };
  }
  const pkgDir = path.dirname(pkgJson);
  let pkgVersion: string;
  try { pkgVersion = String(readJson(pkgJson).version); } catch { return { ok: false, detail: `${name}'s package.json is unreadable` }; }
  if (pkgVersion !== wrapperVersion) return { ok: false, detail: `${name} is ${pkgVersion}, this package is ${wrapperVersion}` };
  // The Windows package carries `bin/governagents.exe` (build-npm.mjs), the signed file vouched for.
  const binName = launcherBinaryName(target);
  const binary = path.join(pkgDir, 'bin', binName);
  if (!existsSync(binary)) return { ok: false, detail: `${name} has no bin/${binName}` };
  let observed;
  try { observed = hashFileSync(binary); } catch (e) { return { ok: false, detail: `cannot hash ${binary}: ${e instanceof Error ? e.message : String(e)}` }; }
  const a = checkArtifact(v.manifest, target, observed);
  if (!a.ok) return { ok: false, detail: `${name}'s binary does not match the signed manifest (${a.reason}): ${a.detail}` };
  if (target === 'windows-x64' && o.hook) {
    const native = path.join(pkgDir, 'bin', NPM_WINDOWS_HOOK_LAUNCHER);
    const expected = v.manifest.artifacts[target]?.hookLauncher;
    if (!expected) return { ok: false, detail: 'the signed manifest has no native Windows hook launcher; reinstall the current release' };
    try {
      const actual = hashFileSync(native);
      if (actual.sha256 !== expected.sha256 || actual.size !== expected.size) return { ok: false, detail: 'the native Windows hook launcher does not match the signed manifest' };
      return { ok: true, binary: actual.path, target, version: wrapperVersion };
    } catch { return { ok: false, detail: `${name} has no readable authenticated native Windows hook launcher` }; }
  }
  return { ok: true, binary: observed.path, target, version: wrapperVersion };
}

/** The keys and package names baked into this build. */
export function bakedOptions(root: string): LaunchOptions {
  const testKeys = typeof __SWAYANTRA_NPM_TEST_KEYS__ === 'string' ? (JSON.parse(__SWAYANTRA_NPM_TEST_KEYS__) as ReleaseKeys) : null;
  const packages = typeof __SWAYANTRA_NPM_PLATFORM_PACKAGES__ === 'string' ? (JSON.parse(__SWAYANTRA_NPM_PLATFORM_PACKAGES__) as Record<string, string>) : {};
  return { root, platform: process.platform, arch: process.arch, keys: testKeys ?? RELEASE_MANIFEST_KEYS, platformPackages: packages };
}

/**
 * What a Windows user reads when the binary cannot run here (no Windows package, or Windows refused the file, for
 * example because the company allows only signed programs): Govern Agents also runs inside WSL. Empty elsewhere.
 */
export function wslHint(platform: string): string {
  if (platform !== 'win32') return '';
  return 'governagents (npm): Govern Agents also runs inside WSL. Open your WSL terminal and run `npm install -g governagents`, then `governagents init`. It governs the coding agents you run inside WSL.\n';
}

/** Plan, then run the binary with `argv` and exit as it exits; refuse with exit 1. */
export function launch(root: string, argv: readonly string[]): never {
  const plan = planLaunch({ ...bakedOptions(root), hook: argv[0] === 'hook' });
  if (!plan.ok) {
    process.stderr.write(`governagents (npm): refused: ${plan.detail}\n${wslHint(process.platform)}`);
    process.exit(1);
  }
  // npm keeps the executable bit from the tarball; set it if a packer dropped it (the hash is already checked).
  // Windows has no executable bit: Node reports none there, and chmod would only touch the read-only flag.
  if (process.platform !== 'win32' && (statSync(plan.binary).mode & 0o100) === 0) chmodSync(plan.binary, 0o755);
  const r = spawnSync(plan.binary, [...argv], { stdio: 'inherit' });
  if (r.error) {
    process.stderr.write(`governagents (npm): could not run ${plan.binary}: ${r.error.message}\n${wslHint(process.platform)}`);
    process.exit(1);
  }
  if (r.signal) process.kill(process.pid, r.signal);
  process.exit(r.status ?? 1);
}
