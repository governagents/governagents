#!/usr/bin/env node
/**
 * The release's account-specific values, read from the one place
 * they live, `scripts/release/release-config.json`. Until a later change lands every value there
 * is a placeholder containing `PLACEHOLDER`, and nothing here hands one to a signing script.
 *
 *   node scripts/release/config.mjs status darwin|linux|windows   # "configured", or "placeholder: <keys>" (exit 0 either way)
 *   node scripts/release/config.mjs env darwin|linux|windows      # KEY=value lines for $GITHUB_ENV; exit 1 on any placeholder
 *   node scripts/release/config.mjs env publish             # The publish job's values (install domain, npm scope, tap, site, signing key id)
 *   node scripts/release/config.mjs get <dotted.key>        # one value
 *   node scripts/release/config.mjs channels                # RELEASE_CHANNELS=… and NPM_ONLY=true|false lines for $GITHUB_ENV
 *   … [--config <file>]                                     # another file (tests)
 *
 * `env darwin` gives APPLE_DEVELOPER_ID, APPLE_TEAM_ID and APPLE_NOTARY_KEYCHAIN_PROFILE (the names
 * the copied `sign-darwin.sh` reads); `env linux` gives GPG_SIGNING_KEY_ID (the name `sign-linux.sh`
 * reads), GPG_SIGNING_KEY_FINGERPRINT (which `smoke.sh` pins) and PACKAGE_MAINTAINER; `env windows` gives AUTHENTICODE_PUBLISHER_SUBJECT (the publisher `smoke-windows.ps1` pins),
 * AUTHENTICODE_METHOD and AUTHENTICODE_TIMESTAMP_URL (what `sign-windows.ps1` signs with). Secrets are
 * never in the file: the certificate, the notary API key, the GPG private key and the Authenticode key
 * store's credentials come from the protected `release` environment's secrets (docs/dev/release.md).
 *
 * Release channels (`publish.channels`, 13 December 2026): which ways a release reaches people. `npm` (the
 * `governagents` wrapper and its platform packages, and `governagents-verify`), `installSite` (install.sh and
 * install.ps1 on the install domain, and `governagents update`'s manifests) and `homebrew` (the tap pull request).
 * Without the key a release has all three, as before. `["npm"]` is an npm-only
 * release: it needs no install domain, no Apple Developer ID or notarization (macOS binaries carry an ad-hoc
 * signature) and no Linux GPG key, so `env publish` asks only for the npm scope, the repository url and the
 * manifest key id. The Ed25519 manifest signature, the sha256 checks, the protected `release` environment and
 * trusted publishing stay. An unknown channel name is logged and left out, never a failure.
 *
 * `publish.provenance` (`"auto"`, true or false; default `"auto"`): npm attaches provenance only from a public
 * repository. `auto` publishes with `--provenance` when the workflow's repository is public and without it, with
 * a warning, when it is not.
 */
import { readFileSync, realpathSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

export const CONFIG_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'release-config.json');

/** The values each signing platform needs: environment name → dotted key in the file. */
export const SIGNING_VALUES = {
  darwin: { APPLE_DEVELOPER_ID: 'apple.developerIdIdentity', APPLE_TEAM_ID: 'apple.teamId', APPLE_NOTARY_KEYCHAIN_PROFILE: 'apple.notaryKeychainProfile' },
  linux: { GPG_SIGNING_KEY_ID: 'linux.gpgKeyId', GPG_SIGNING_KEY_FINGERPRINT: 'linux.gpgKeyFingerprint', PACKAGE_MAINTAINER: 'linux.packageMaintainer' },
  // What sign-windows.ps1 and smoke-windows.ps1 read (`env windows`). The method-specific values
  // (certificate, provider, key container, thumbprint, signing-service files) are protected-environment secrets.
  windows: { AUTHENTICODE_PUBLISHER_SUBJECT: 'windows.publisherSubject', AUTHENTICODE_METHOD: 'windows.signingMethod', AUTHENTICODE_TIMESTAMP_URL: 'windows.timestampUrl' },
  // What the publish job needs (`env publish`); a real publish refuses while any is a placeholder.
  publish: {
    INSTALL_DOMAIN: 'publish.installDomain', NPM_SCOPE: 'publish.npmScope', HOMEBREW_TAP: 'publish.homebrewTap', REPOSITORY_URL: 'publish.repositoryUrl',
    SITE_BUCKET: 'publish.siteBucket', SITE_REGION: 'publish.siteRegion', SITE_ROLE_ARN: 'publish.siteRoleArn', MANIFEST_SIGNING_KID: 'manifest.signingKid',
  },
};

/** Every release channel, in the order a full release uses them. */
export const RELEASE_CHANNEL_NAMES = ['npm', 'installSite', 'homebrew'];

/**
 * The channels a release publishes to (`publish.channels`). Missing: all of them (the full release, as before).
 * An unknown name is logged and left out; Homebrew without the install site is logged and left out (the formula
 * downloads from the install domain); a list that ends up empty means the full release, logged.
 */
export function releaseChannels(config, warn = (l) => process.stderr.write(`${l}\n`)) {
  const given = getValue(config, 'publish.channels');
  if (given === undefined) return [...RELEASE_CHANNEL_NAMES];
  if (!Array.isArray(given)) { warn(`config: publish.channels is not a list (${JSON.stringify(given)}); using every channel`); return [...RELEASE_CHANNEL_NAMES]; }
  const known = [];
  for (const c of given) {
    if (!RELEASE_CHANNEL_NAMES.includes(c)) { warn(`config: publish.channels: ${JSON.stringify(c)} is not a channel (${RELEASE_CHANNEL_NAMES.join(', ')}); left out`); continue; }
    if (!known.includes(c)) known.push(c);
  }
  if (known.includes('homebrew') && !known.includes('installSite')) {
    warn('config: publish.channels: homebrew needs installSite (the formula downloads from the install domain); homebrew is left out');
    known.splice(known.indexOf('homebrew'), 1);
  }
  if (known.length === 0) { warn('config: publish.channels names no channel; using every channel'); return [...RELEASE_CHANNEL_NAMES]; }
  return RELEASE_CHANNEL_NAMES.filter((c) => known.includes(c));
}

/** A release with no install site: npm only (and so no Homebrew). */
export const isNpmOnly = (channels) => !channels.includes('installSite');

/** `publish.provenance`: true, false or 'auto' (the default, and what any other value means, logged). */
export function provenanceSetting(config, warn = (l) => process.stderr.write(`${l}\n`)) {
  const v = getValue(config, 'publish.provenance');
  if (v === undefined || v === 'auto') return 'auto';
  if (v === true || v === false) return v;
  warn(`config: publish.provenance must be "auto", true or false, not ${JSON.stringify(v)}; using "auto"`);
  return 'auto';
}

/** How long a publish waits for npm to serve the platform packages' files before the launcher package. */
export const DEFAULT_NPM_FILE_WAIT_SECONDS = 900;
export function npmFileWaitSeconds(config, warn = (l) => process.stderr.write(`${l}\n`)) {
  const v = getValue(config, 'publish.npmFileWaitSeconds');
  if (v === undefined) return DEFAULT_NPM_FILE_WAIT_SECONDS;
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return v;
  warn(`config: publish.npmFileWaitSeconds must be a number of seconds, 0 or more, not ${JSON.stringify(v)}; using ${DEFAULT_NPM_FILE_WAIT_SECONDS}`);
  return DEFAULT_NPM_FILE_WAIT_SECONDS;
}

/** The publish values a release with these channels needs (`env publish`). */
export function publishValues(channels) {
  const all = SIGNING_VALUES.publish;
  const wanted = { NPM_SCOPE: all.NPM_SCOPE, REPOSITORY_URL: all.REPOSITORY_URL, MANIFEST_SIGNING_KID: all.MANIFEST_SIGNING_KID };
  if (channels.includes('installSite')) Object.assign(wanted, { INSTALL_DOMAIN: all.INSTALL_DOMAIN, SITE_BUCKET: all.SITE_BUCKET, SITE_REGION: all.SITE_REGION, SITE_ROLE_ARN: all.SITE_ROLE_ARN });
  if (channels.includes('homebrew')) wanted.HOMEBREW_TAP = all.HOMEBREW_TAP;
  return wanted;
}

export function loadReleaseConfig(file = CONFIG_FILE) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

/** A value nobody configured: missing, empty, not a string, or still the placeholder. */
export function isPlaceholder(value) {
  return typeof value !== 'string' || value.trim() === '' || /PLACEHOLDER/i.test(value);
}

export function getValue(config, dotted) {
  return dotted.split('.').reduce((v, k) => (v !== null && typeof v === 'object' && Object.prototype.hasOwnProperty.call(v, k) ? v[k] : undefined), config);
}

/** `{ ok, env, placeholders }` for one platform. A value with a control character is refused (it would break $GITHUB_ENV). */
export function signingEnv(config, platform) {
  const wanted = platform === 'publish' ? publishValues(releaseChannels(config)) : SIGNING_VALUES[platform];
  if (!wanted) throw new Error(`config: platform must be ${Object.keys(SIGNING_VALUES).join(' or ')}, not ${JSON.stringify(platform)}`);
  const env = {};
  const placeholders = [];
  for (const [name, key] of Object.entries(wanted)) {
    const value = getValue(config, key);
    if (isPlaceholder(value)) { placeholders.push(key); continue; }
    if (/[\u0000-\u001f\u007f]/.test(value)) throw new Error(`config: ${key} holds a control character`);
    env[name] = value;
  }
  return { ok: placeholders.length === 0, env, placeholders };
}

export function main(argv, out = (l) => process.stdout.write(`${l}\n`), err = (l) => process.stderr.write(`${l}\n`)) {
  const args = [...argv];
  let file = CONFIG_FILE;
  const at = args.indexOf('--config');
  if (at >= 0) { file = args[at + 1]; args.splice(at, 2); if (!file) { err('config: --config needs a file'); return 2; } }
  const [command, arg] = args;
  try {
    const config = loadReleaseConfig(file);
    if (command === 'get' && arg) {
      const v = getValue(config, arg);
      if (typeof v !== 'string') { err(`config: no string value at ${arg}`); return 1; }
      out(v);
      return 0;
    }
    if (command === 'channels') {
      const channels = releaseChannels(config, err);
      out(`RELEASE_CHANNELS=${channels.join(',')}`);
      out(`NPM_ONLY=${isNpmOnly(channels)}`);
      return 0;
    }
    if (command === 'status' && arg) {
      const r = signingEnv(config, arg);
      out(r.ok ? 'configured' : `placeholder: ${r.placeholders.join(', ')}`);
      return 0;
    }
    if (command === 'env' && arg) {
      const r = signingEnv(config, arg);
      if (!r.ok) { err(`config: ${path.relative(process.cwd(), file)} still holds placeholders for ${arg} signing (${r.placeholders.join(', ')}); the release accounts provide them. Nothing is signed.`); return 1; }
      for (const [k, v] of Object.entries(r.env)) out(`${k}=${v}`);
      return 0;
    }
  } catch (e) {
    err(e instanceof Error ? e.message : String(e));
    return 2;
  }
  err('usage: config.mjs status|env darwin|linux|windows|publish | channels | get <dotted.key> [--config <file>]');
  return 2;
}

const invoked = Boolean(process.argv[1]) && (() => { try { return realpathSync(path.resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; } })();
if (invoked) process.exit(main(process.argv.slice(2)));
