/**
 * `governagents --version`: the build version and the target.
 *
 * `scripts/build-bin.ts` bakes `__SWAYANTRA_TARGET__` into every compiled binary (the target
 * without Bun's `bun-` prefix, for example `darwin-arm64`) and, with `--release-version <semver>`
 * (`scripts/release/build.mjs` passes it), `__SWAYANTRA_VERSION__`. Without a release version the
 * version is `packages/cli/package.json`'s. Run from source (`bun bin/governagents.ts`) nothing is
 * baked, so the line says `source` and this machine's platform and architecture.
 *
 * Loaded by the dispatcher with `import()`, outside the hook's start-up.
 */
import pkg from '../package.json';

declare const __SWAYANTRA_VERSION__: string | undefined;
declare const __SWAYANTRA_TARGET__: string | undefined;

export interface BuildInfo {
  version: string;
  /** `darwin-arm64`, `linux-x64`, … for a compiled binary; this machine's `<platform>-<arch>` from source. */
  target: string;
  /** False when run from source. */
  compiled: boolean;
}

export function buildInfo(): BuildInfo {
  const baked = typeof __SWAYANTRA_TARGET__ === 'string' ? __SWAYANTRA_TARGET__ : null;
  const version = typeof __SWAYANTRA_VERSION__ === 'string' ? __SWAYANTRA_VERSION__ : (pkg as { version: string }).version;
  const os = process.platform === 'win32' ? 'windows' : process.platform;
  return { version, target: baked ?? `${os}-${process.arch}`, compiled: baked !== null };
}

/** `governagents 0.1.0 (darwin-arm64)`, or `governagents 0.1.0 (source, darwin-arm64)` from source. */
export function versionLine(info: BuildInfo = buildInfo()): string {
  return `governagents ${info.version} (${info.compiled ? '' : 'source, '}${info.target})`;
}
