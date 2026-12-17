/**
 * `governagents release verify --manifest <file> --signature <file> [--binary <path>] [--json]`. Loaded with `import()` from the
 * dispatcher's command table.
 *
 * It checks a binary against the signed release manifest with the keys compiled into this build
 * (`src/release/keys.ts`): the Ed25519 signature, the manifest's time window, that the manifest is
 * for the version this build prints, and the binary's sha256 and size for this build's target. With
 * no `--binary` it checks itself (`realpath(process.execPath)`). `install.sh` runs it on the
 * downloaded binary, after its own sha256 checks and before it installs anything, because a portable
 * `sh` has no reliable Ed25519 tool. `doctor` uses the same `checkInstalled`.
 *
 * Exit 0 when the release verifies, 1 when it is refused (the reason on stderr), `'usage'` otherwise.
 */
import { readFileSync } from 'node:fs';
import { checkInstalled, type ReleaseKeys } from '../release/manifest';
import { RELEASE_MANIFEST_KEYS } from '../release/keys';
import { hashFile } from '../release/self-hash';
import { buildInfo, type BuildInfo } from '../version';

export interface ReleaseDeps {
  keys: ReleaseKeys;
  now: () => number;
  build: () => BuildInfo;
  execPath: string;
  out: (line: string) => void;
  err: (line: string) => void;
}

const defaults = (): ReleaseDeps => ({
  keys: RELEASE_MANIFEST_KEYS,
  now: () => Date.now(),
  build: buildInfo,
  execPath: process.execPath,
  out: (l) => process.stdout.write(`${l}\n`),
  err: (l) => process.stderr.write(`${l}\n`),
});

/** `--name value` pairs and bare `--json`; anything else is a usage error. */
function parse(args: readonly string[]): { manifest: string; signature: string; binary: string | null; json: boolean } | null {
  const values: Record<string, string> = {};
  let json = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--json') { json = true; continue; }
    if (a === '--manifest' || a === '--signature' || a === '--binary') {
      const v = args[++i];
      if (!v || v.startsWith('--') || Object.prototype.hasOwnProperty.call(values, a)) return null;
      values[a] = v;
      continue;
    }
    return null;
  }
  if (!values['--manifest'] || !values['--signature']) return null;
  return { manifest: values['--manifest'], signature: values['--signature'], binary: values['--binary'] ?? null, json };
}

export async function releaseMain(args: readonly string[], deps: Partial<ReleaseDeps> = {}): Promise<number | 'usage'> {
  const d = { ...defaults(), ...deps };
  if (args.length === 1 && args[0] === 'migrate-windows-hooks') {
    if (process.platform !== 'win32') return 'usage';
    try {
      const { windowsHostUpdateDeps } = await import('../release/update-windows-host');
      const { migrateWindowsHookFiles } = await import('../release/windows-hook-migration');
      const host = windowsHostUpdateDeps();
      migrateWindowsHookFiles(host.fs, host.home, host.execPath);
      return 0;
    } catch (e) { d.err(`governagents release: native hook migration refused: ${e instanceof Error ? e.message : String(e)}`); return 1; }
  }
  if (args[0] !== 'verify') return 'usage';
  const opts = parse(args.slice(1));
  if (!opts) return 'usage';
  const refuse = (reason: string, detail: string) => {
    if (opts.json) d.out(JSON.stringify({ ok: false, reason, detail }));
    d.err(`governagents release verify: refused: ${reason}: ${detail}`);
    return 1;
  };
  const info = d.build();
  if (!opts.binary && !info.compiled) return refuse('not-compiled', 'run from source this is Bun, which no manifest lists; pass --binary <path>');
  let manifest: string;
  let signature: string;
  try {
    manifest = readFileSync(opts.manifest, 'utf8');
    signature = readFileSync(opts.signature, 'utf8');
  } catch (e) {
    return refuse('unreadable', e instanceof Error ? e.message : String(e));
  }
  let binary;
  try {
    binary = await hashFile(opts.binary ?? d.execPath);
  } catch (e) {
    return refuse('unreadable', e instanceof Error ? e.message : String(e));
  }
  const r = checkInstalled({ manifest, signature }, { version: info.version, target: info.target, sha256: binary.sha256, size: binary.size }, d.now(), { publicKeys: d.keys });
  if (!r.ok) return refuse(r.reason, r.detail);
  if (opts.json) d.out(JSON.stringify({ ok: true, version: r.manifest.version, target: info.target, sha256: binary.sha256, kid: r.manifest.kid, channel: r.manifest.channel, expiresAt: r.manifest.expiresAt }));
  else d.out(`release verified: governagents ${r.manifest.version} (${info.target}) sha256 ${binary.sha256}, manifest signed by ${r.manifest.kid}, ${r.manifest.channel} channel, valid until ${r.manifest.expiresAt}`);
  return 0;
}
