/**
 * `binary`:
 * the running binary (`selfHash`, `realpath(process.execPath)`) is the release the signed manifest
 * `install.sh` saved in `~/.swayantra/release/` says it is: the manifest's Ed25519 signature
 * verifies with a key compiled into this build (`verifyManifest`), it is for the version this build
 * prints, and the binary's sha256 and size are the manifest's for this target (`checkArtifact`).
 *
 *   - a bad signature, an unknown key, a malformed manifest, another version or another hash: `fail`
 *     (the binary is not the release it claims to be);
 *   - an expired (or not yet valid) manifest whose signature and hash still match: `warn` (run
 *     `governagents update`), since the binary is still the one that was released;
 *   - no saved manifest (a Homebrew or npm install, whose channel checks the hash itself), or a run
 *     from source: `warn`.
 *
 * Review fix: when doctor runs as another binary than the user install the manifest describes
 * (`~/.swayantra/bin/swayantra`: doctor from Homebrew, npm or source), the user install is hashed
 * against the manifest instead, and a replaced or wrapped user-install binary is a `fail`, not a
 * warning that it was not checked. `hooks-present` hashes the binaries the hook entries name the same
 * way (`../release-check.ts`).
 */
import { checkFreshness, verifyManifest } from '../../release/manifest';
import { userInstallPath } from '../../platform/index';
import { installedManifestFiles } from '../../release/site';
import type { DoctorContext } from '../context';
import { checkAgainstRelease, hashOnce } from '../release-check';
import type { DoctorCheck, DoctorFinding } from '../types';

const REINSTALL = 'reinstall with the install line (docs/oss/quickstart.md), or run governagents update';

/** The user install against the saved manifest, when doctor itself is another binary (`runningAs`). */
async function userInstallFindings(ctx: DoctorContext, userBin: string, runningAs: string): Promise<DoctorFinding[]> {
  const v = await checkAgainstRelease(ctx, userBin);
  switch (v.state) {
    case 'unreadable':
      return [{ status: 'fail', path: userBin, message: `cannot read the user install ${userBin} (${v.detail}), which the hooks run`, fix: REINSTALL }];
    case 'no-manifest':
      return [{ status: 'warn', path: v.manifestPath, message: `no signed release manifest in ${ctx.path.dirname(v.manifestPath)} (install.sh saves it; a Homebrew or npm install checks the hash itself), so the hash of the user install ${userBin} (${v.file?.sha256 ?? 'unknown'}) was not checked`, fix: 'install with the install line (it saves the manifest), or run governagents update' }];
    case 'manifest-refused':
      return [{ status: 'fail', path: v.manifestPath, message: `the saved release manifest is refused (${v.reason}: ${v.detail}), so the user install ${userBin} cannot be shown to be a Govern Agents release`, fix: 'reinstall with the install line, which downloads and verifies a fresh manifest' }];
    case 'not-released':
      return [{ status: 'fail', path: userBin, message: `the user install ${userBin} is not the released ${v.manifest.version} binary (${v.reason}: ${v.detail}): it was replaced or wrapped outside install.sh and governagents update, and the hooks that name it run whatever it is now`, fix: 'reinstall with the install line; if it happens again, report it: the binary on this machine is not the one Govern Agents signed' }];
    case 'released': {
      const fresh = checkFreshness(v.manifest, ctx.now());
      if (!fresh.ok) return [{ status: 'warn', path: userBin, message: `the user install ${userBin} is the released ${v.manifest.version} (${ctx.build.target}) binary, but its manifest is ${fresh.reason} (${fresh.detail})`, fix: fresh.reason === 'expired' ? 'run governagents update' : 'check this machine\'s clock (see clock-skew)' }];
      return [{ status: 'ok', path: userBin, message: `the user install ${userBin} is the released governagents ${v.manifest.version} (${ctx.build.target}), sha256 ${v.file.sha256.slice(0, 16)}…, manifest signed by ${v.manifest.kid}; doctor ran as ${runningAs}, which no saved manifest describes` }];
    }
  }
}

export const binary: DoctorCheck = {
  id: 'binary',
  title: 'the binary\'s hash and version match the signed release manifest',
  network: 'none',
  step: '5.6a',
  async run(ctx) {
    // The table's user install (Windows: <LOCALAPPDATA>\\Programs\\SwaYantra\\swayantra.exe).
    const userBin = userInstallPath(ctx.platform, ctx.paths);
    let userReal: string | null = null;
    try { userReal = ctx.fs.realpath(userBin); } catch { userReal = null; }
    if (!ctx.build.compiled) {
      const out: DoctorFinding[] = [{ status: 'warn', message: `running from source (${ctx.execPath}), which no release manifest lists; the release check of doctor itself needs the installed binary`, fix: `run ${userBin} doctor` }];
      if (userReal !== null) out.push(...(await userInstallFindings(ctx, userBin, `${ctx.execPath} (source)`)));
      return out;
    }
    let self;
    try { self = await hashOnce(ctx, ctx.execPath); } catch (e) {
      return [{ status: 'fail', message: `cannot read the running binary ${ctx.execPath} (${(e as NodeJS.ErrnoException).code ?? (e as Error).message})`, fix: 'reinstall with the install line (docs/oss/quickstart.md)' }];
    }
    if (userReal !== null && userReal !== self.path) return userInstallFindings(ctx, userBin, self.path);
    const files = installedManifestFiles(ctx.paths.home);
    let manifest: string;
    let signature: string;
    try {
      manifest = ctx.fs.readFile(files.manifest);
      signature = ctx.fs.readFile(files.signature);
    } catch {
      return [{ status: 'warn', message: `no signed release manifest in ${ctx.path.dirname(files.manifest)} (install.sh saves it; a Homebrew or npm install checks the hash itself), so the hash of ${self.path} (${self.sha256}) was not checked`, fix: 'install with the install line (it saves the manifest), or run governagents update', path: files.manifest }];
    }
    const v = verifyManifest(manifest, signature, ctx.releaseKeys);
    if (!v.ok) {
      return [{ status: 'fail', message: `the saved release manifest is refused (${v.reason}: ${v.detail}), so this binary cannot be shown to be a Govern Agents release`, fix: 'reinstall with the install line, which downloads and verifies a fresh manifest', path: files.manifest }];
    }
    const m = v.manifest;
    if (m.version !== ctx.build.version) {
      return [{ status: 'fail', message: `this binary prints version ${ctx.build.version}, but the saved manifest is for ${m.version}: the binary was replaced outside install.sh and governagents update`, fix: 'reinstall with the install line, or run governagents update', path: self.path }];
    }
    const a = await checkAgainstRelease(ctx, ctx.execPath);
    if (a.state !== 'released') {
      const why = a.state === 'not-released' ? `${a.reason}: ${a.detail}` : a.state === 'unreadable' ? a.detail : a.state;
      return [{ status: 'fail', message: `${self.path} is not the released ${m.version} binary (${why})`, fix: 'reinstall with the install line; if it happens again, report it: the binary on this machine is not the one Govern Agents signed', path: self.path }];
    }
    const fresh = checkFreshness(m, ctx.now());
    if (!fresh.ok) {
      return [{ status: 'warn', message: `${self.path} is the released ${m.version} (${ctx.build.target}) binary, but its manifest is ${fresh.reason} (${fresh.detail})`, fix: fresh.reason === 'expired' ? 'run governagents update' : 'check this machine\'s clock (see clock-skew)', path: self.path }];
    }
    return [{ status: 'ok', message: `${self.path} is the released governagents ${m.version} (${ctx.build.target}), sha256 ${self.sha256.slice(0, 16)}…, manifest signed by ${m.kid}, valid until ${m.expiresAt}`, path: self.path }];
  },
};
