/**
 * Where a release lives on the install domain, and where an install keeps its manifest. One layout for `scripts/release/stage.mjs` (which lays the site out),
 * `scripts/release/install.sh` (which downloads from it; `test/install-script.test.ts` checks the
 * two agree), `update` and `doctor`.
 *
 *   https://<install domain>/install.sh                     the current release's installer
 *   https://<install domain>/install.sh.sha256              its sha256, `sha256sum` format
 *   https://<install domain>/<channel>/manifest.json(.sig)  the channel's current manifest (update)
 *   https://<install domain>/v<version>/install.sh(.sha256) that release's installer, kept
 *   https://<install domain>/v<version>/manifest.json(.sig) that release's manifest (re-signed on renewal)
 *   https://<install domain>/v<version>/governagents-<target>  the binaries (and on Linux `.sig`, `.deb`, `.rpm`;
 *                                                            windows-x64 is `governagents-windows-x64.exe`
 *
 * `install.sh` saves the verified manifest and signature to `~/.swayantra/release/`.
 */
import * as path from 'node:path';
import { isWindowsPath } from '../platform/windows-paths';
import { resolveStateDir, userInstallBinaryIn, type StateDirExists } from '../platform/state-dir';
import type { ReleaseTarget } from './manifest';

export const INSTALL_SCRIPT = 'install.sh';
export const MANIFEST_FILE = 'manifest.json';
export const SIGNATURE_FILE = 'manifest.json.sig';

/** The PowerShell installer, served beside `install.sh` with its `.sha256` (Windows only). */
export const WINDOWS_INSTALL_SCRIPT = 'install.ps1';

/** `governagents-<target>` (with `.exe` on Windows). */
export function binaryFileName(target: ReleaseTarget): string {
  return `governagents-${target}${target.startsWith('windows-') ? '.exe' : ''}`;
}

/** The name builds made before the product was renamed used, `swayantra-<target>`: a manifest saved by one still names it. */
export function legacyBinaryFileName(target: ReleaseTarget): string {
  return `swayantra-${target}${target.startsWith('windows-') ? '.exe' : ''}`;
}

/** Paths on the site, relative to its root. */
export const sitePaths = {
  installScript: INSTALL_SCRIPT,
  installScriptSha256: `${INSTALL_SCRIPT}.sha256`,
  /** `install.ps1` and `install.ps1.sha256` at the root (the current release) and in `v<version>/` (kept). */
  windowsInstallScript: WINDOWS_INSTALL_SCRIPT,
  windowsInstallScriptSha256: `${WINDOWS_INSTALL_SCRIPT}.sha256`,
  versionWindowsInstallScript: (version: string) => `v${version}/${WINDOWS_INSTALL_SCRIPT}`,
  versionWindowsInstallScriptSha256: (version: string) => `v${version}/${WINDOWS_INSTALL_SCRIPT}.sha256`,
  channelManifest: (channel: string) => `${channel}/${MANIFEST_FILE}`,
  channelSignature: (channel: string) => `${channel}/${SIGNATURE_FILE}`,
  versionDir: (version: string) => `v${version}`,
  manifest: (version: string) => `v${version}/${MANIFEST_FILE}`,
  signature: (version: string) => `v${version}/${SIGNATURE_FILE}`,
  binary: (version: string, target: ReleaseTarget) => `v${version}/${binaryFileName(target)}`,
  /** The layout of builds before the rename (`update` still accepts a saved manifest that names it). */
  legacyBinary: (version: string, target: ReleaseTarget) => `v${version}/${legacyBinaryFileName(target)}`,
  versionInstallScript: (version: string) => `v${version}/${INSTALL_SCRIPT}`,
  versionInstallScriptSha256: (version: string) => `v${version}/${INSTALL_SCRIPT}.sha256`,
};

/** The absolute URL of a site path, for a base like `https://get.example.com`. */
export function siteUrl(baseUrl: string, sitePath: string): string {
  return `${baseUrl.replace(/\/+$/, '')}/${sitePath}`;
}

/**
 * Where `install.sh` keeps the manifest it verified: `release/manifest.json` and `.sig` in the state folder,
 * `~/.governagents` or an existing `~/.swayantra` (under `<profile>` for a Windows home).
 */
export function installedManifestFiles(home: string, exists?: StateDirExists): { manifest: string; signature: string } {
  const p = isWindowsPath(home) ? path.win32 : path;
  const dir = p.join(resolveStateDir(home, exists), 'release');
  return { manifest: p.join(dir, MANIFEST_FILE), signature: p.join(dir, SIGNATURE_FILE) };
}

/**
 * Where `install.sh` installs the binary: `~/.governagents/bin/governagents` (an install from before the rename:
 * `~/.swayantra/bin/swayantra`). A managed install uses a root-owned path instead (5.7.2).
 */
export function userInstallBinary(home: string): string {
  return userInstallBinaryIn(resolveStateDir(home));
}
