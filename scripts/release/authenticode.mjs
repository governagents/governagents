#!/usr/bin/env node
/**
 * Authenticode in the release chain. Plain Node (no Bun, no TypeScript), because the Windows
 * signing job runs it with the runner's Node only. The PowerShell scripts do what only Windows can do
 * (`signtool`, `Get-AuthenticodeSignature`, the certificate store); every rule they apply lives here, where
 * it is tested on any host (`packages/cli/test/release-windows-signing.test.ts`).
 *
 *   node scripts/release/authenticode.mjs find-signtool
 *       The signtool.exe to use: SIGNTOOL_PATH, else signtool.exe on PATH, else the newest
 *       `<ProgramFiles(x86)>\Windows Kits\10\bin\<version>\x64\signtool.exe` (the Windows SDK location
 *       Microsoft documents for SignTool).
 *   node scripts/release/authenticode.mjs signtool-args --binary <exe> --mode production|test
 *       The `signtool sign` arguments, one JSON array, from the AUTHENTICODE_* environment (below). Refuses
 *       a .pfx, a password, a placeholder, a missing timestamp authority and an unknown method.
 *   node scripts/release/authenticode.mjs tamper-copy <signed exe> <copy>
 *       A copy with one byte of the signed image flipped (before the certificate table), for the check that
 *       `signtool verify /pa` and `Get-AuthenticodeSignature` refuse it.
 *   node scripts/release/authenticode.mjs record --binary <exe> --version <v> --mode production|test --out <json> --sums <SHA256SUMS> [--run-id <id>]
 *       After every check passed on the Windows runner: the signing record (`authenticode.json`) and the
 *       binary's SHA256SUMS, both from the signed file. The observed signature comes from the environment
 *       (AUTHENTICODE_OBSERVED_STATUS, _SUBJECT, _THUMBPRINT, _TIMESTAMPER, set by smoke-windows.ps1 from
 *       Get-AuthenticodeSignature), the pin from AUTHENTICODE_PUBLISHER_SUBJECT; a mismatch writes nothing.
 *   Exit 1
 *       otherwise, with every reason. stage.mjs and check-windows-unpublished.mjs apply the same rule.
 *   node scripts/release/authenticode.mjs test-subject
 *       The subject of the dry run's test certificate (never a publisher a release accepts).
 *   node scripts/release/authenticode.mjs record-unsigned --binary <exe> --version <v> --out <json> --sums <SHA256SUMS> [--file <name>] [--run-id <id>]
 *       npm only: the record of an UNSIGNED windows-x64 build that the
 *       Windows job smoke-tested (`smoke-windows.ps1 -Mode npm-unsigned`). Its mode is `npm-unsigned`; it is accepted
 *       only when release-config.json `publish.channels` is npm only, and never by a release with an install site or
 *       Homebrew, which still needs the production Authenticode signature.
 *
 * npm-only unsigned Windows: until the code-signing certificate exists, an npm-only
 * release (`publish.channels: ["npm"]`) ships windows-x64 unsigned in its `@<scope>/cli-windows-x64` package. The trust
 * root is the same as on macOS and Linux through npm: the maintainer-signed Ed25519 manifest names the exe's sha256, and
 * the npm launcher and `init` check it. `recordProblems` and `publishProblems` take `npmOnly`; without it an
 * `npm-unsigned` record is refused exactly as an unsigned file always was.
 *
 * The signing methods (`AUTHENTICODE_METHOD`, release-config.json `windows.signingMethod`). A code-signing
 * certificate issued since June 2023 keeps its private key in hardware or a cloud HSM, so there is no .pfx
 * method: the key stays in the key store the certificate comes with, and signtool
 * reaches it one of three ways its documentation describes:
 *   csp    `/f <public certificate file> /csp <provider> /kc <key container>`: the vendor's CSP or KSP
 *          (AUTHENTICODE_CERT_FILE, AUTHENTICODE_CSP, AUTHENTICODE_KEY_CONTAINER);
 *   store  `/sha1 <thumbprint> [/s <store>] [/sm]`: a certificate the vendor's middleware (or, in the dry run,
 *          test-certificate-windows.ps1) put in a certificate store (AUTHENTICODE_CERT_SHA1,
 *          AUTHENTICODE_CERT_STORE, AUTHENTICODE_CERT_MACHINE_STORE=1);
 *   dlib   `/dlib <dll> /dmdf <metadata file>`: a signing service's digest-signing library
 *          (AUTHENTICODE_DLIB, AUTHENTICODE_DLIB_METADATA).
 * Every method signs with `/fd sha256` and an RFC 3161 timestamp, `/tr <AUTHENTICODE_TIMESTAMP_URL> /td sha256`
 * (release-config.json `windows.timestampUrl`); sign-windows.ps1 then runs `signtool verify /pa /tw`.
 */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { closeSync, copyFileSync, existsSync, openSync, readdirSync, readFileSync, realpathSync, writeFileSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONFIG_FILE, getValue, isNpmOnly, isPlaceholder, loadReleaseConfig, releaseChannels } from './config.mjs';

/** The only Windows release target (5.1). */
export const WINDOWS_TARGET = 'windows-x64';
export const WINDOWS_BINARY = 'governagents.exe';
/** The native hook launcher beside it, and its name on the install site. */
export const WINDOWS_HOOK_LAUNCHER = 'governagents-hook.exe';
export const WINDOWS_HOOK_LAUNCHER_SITE_FILE = `governagents-hook-${WINDOWS_TARGET}.exe`;
/** The signing record the Windows job writes next to the signed exe, and stage.mjs keeps in the staging. */
export const RECORD_FILE = 'authenticode.json';
/** Where a staging keeps the record (outside `site/`, so it is never uploaded). */
export const STAGED_RECORD_FILE = `${WINDOWS_TARGET}.authenticode.json`;
/** The dry run's self-signed test certificate. A release refuses it as a publisher, whatever else it says. */
export const TEST_SUBJECT = 'CN="Govern Agents Authenticode TEST (dry run, never a release)"';
export const SIGNING_METHODS = ['csp', 'store', 'dlib'];
export const MODES = ['production', 'test'];
/** What the Windows job checked before it wrote the record (smoke-windows.ps1). */
export const RECORD_CHECKS = ['signtool-verify-pa-tw', 'get-authenticodesignature-valid', 'pinned-subject', 'tamper-refused', 'smoke'];
/** npm only: the record of an unsigned, smoke-tested Windows build, and what it says was checked. */
export const NPM_UNSIGNED_MODE = 'npm-unsigned';
export const NPM_UNSIGNED_CHECKS = ['unsigned-npm-only', 'smoke'];

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const SHA1_RE = /^[0-9A-Fa-f]{40}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

// --- signtool ------------------------------------------------------------------------------------------

/**
 * The signtool.exe to run. `fs` is injected for tests: `{ exists(p), list(dir) }`. Windows paths are
 * joined with `path.win32` so the rule is the same on any host.
 */
export function findSigntool(env = process.env, fs = { exists: existsSync, list: (d) => readdirSync(d) }) {
  const get = (name) => Object.entries(env).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];
  const explicit = get('SIGNTOOL_PATH');
  if (explicit) {
    if (!fs.exists(explicit)) throw new Error(`authenticode: SIGNTOOL_PATH ${explicit} does not exist`);
    return explicit;
  }
  for (const dir of (get('PATH') ?? '').split(';').filter(Boolean)) {
    const p = path.win32.join(dir, 'signtool.exe');
    if (fs.exists(p)) return p;
  }
  const pf86 = get('ProgramFiles(x86)');
  if (pf86) {
    const bin = path.win32.join(pf86, 'Windows Kits', '10', 'bin');
    let versions = [];
    try { versions = fs.list(bin).filter((n) => /^\d+(\.\d+){3}$/.test(n)); } catch { versions = []; }
    const num = (v) => v.split('.').map(Number);
    versions.sort((a, b) => { const x = num(a); const y = num(b); for (let i = 0; i < 4; i++) if (x[i] !== y[i]) return y[i] - x[i]; return 0; });
    for (const v of versions) {
      const p = path.win32.join(bin, v, 'x64', 'signtool.exe');
      if (fs.exists(p)) return p;
    }
  }
  throw new Error('authenticode: no signtool.exe (set SIGNTOOL_PATH, put it on PATH, or install the Windows SDK)');
}

/** A value from the environment, refused when missing or a placeholder. */
function required(env, name, why) {
  const v = env[name];
  if (typeof v !== 'string' || v.trim() === '') throw new Error(`authenticode: ${name} is not set (${why})`);
  if (isPlaceholder(v)) throw new Error(`authenticode: ${name} is still a placeholder; the release account provides it`);
  if (/[\u0000-\u001f\u007f]/.test(v)) throw new Error(`authenticode: ${name} holds a control character`);
  return v;
}

/**
 * The `signtool sign` arguments for one binary. Production takes the method from AUTHENTICODE_METHOD; the
 * dry run (`test`) signs with the test certificate in a store only. No method takes a .pfx or a password.
 */
export function signtoolSignArgs({ binary, mode, env = process.env, fileExists = existsSync }) {
  if (!MODES.includes(mode)) throw new Error(`authenticode: --mode must be production or test, not ${JSON.stringify(mode)}`);
  if (!binary || !/\.exe$/i.test(binary)) throw new Error(`authenticode: --binary must be the .exe to sign, not ${JSON.stringify(binary)}`);
  for (const old of ['AUTHENTICODE_PFX_PATH', 'AUTHENTICODE_PFX_PASSWORD']) {
    if (env[old]) throw new Error(`authenticode: ${old} is set, and a .pfx is never used: the release key stays in the key store its certificate comes with`);
  }
  const method = required(env, 'AUTHENTICODE_METHOD', `one of ${SIGNING_METHODS.join(', ')}`);
  if (!SIGNING_METHODS.includes(method)) throw new Error(`authenticode: AUTHENTICODE_METHOD must be one of ${SIGNING_METHODS.join(', ')}, not ${JSON.stringify(method)}`);
  if (mode === 'test' && method !== 'store') throw new Error('authenticode: the dry run signs with the test certificate in the store only (AUTHENTICODE_METHOD=store)');
  const tsa = required(env, 'AUTHENTICODE_TIMESTAMP_URL', 'the RFC 3161 timestamp authority, release-config.json windows.timestampUrl');
  let url;
  try { url = new URL(tsa); } catch { throw new Error(`authenticode: AUTHENTICODE_TIMESTAMP_URL is not a URL: ${JSON.stringify(tsa)}`); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error(`authenticode: AUTHENTICODE_TIMESTAMP_URL must be a plain http(s) URL, not ${JSON.stringify(tsa)}`);
  const key = [];
  if (method === 'csp') {
    const cert = required(env, 'AUTHENTICODE_CERT_FILE', 'the public certificate file the key store signs for');
    if (/\.(pfx|p12)$/i.test(cert)) throw new Error('authenticode: AUTHENTICODE_CERT_FILE is a .pfx; the csp method takes the public certificate only (.cer), with the key in the provider');
    if (!fileExists(cert)) throw new Error(`authenticode: AUTHENTICODE_CERT_FILE ${cert} does not exist`);
    key.push('/f', cert, '/csp', required(env, 'AUTHENTICODE_CSP', 'the vendor provider name'), '/kc', required(env, 'AUTHENTICODE_KEY_CONTAINER', 'the private key container name'));
  } else if (method === 'store') {
    const thumb = required(env, 'AUTHENTICODE_CERT_SHA1', 'the signing certificate thumbprint');
    if (!SHA1_RE.test(thumb)) throw new Error('authenticode: AUTHENTICODE_CERT_SHA1 must be the 40-hex-digit SHA-1 thumbprint of the signing certificate');
    key.push('/sha1', thumb.toUpperCase());
    const store = env.AUTHENTICODE_CERT_STORE;
    if (store) {
      if (!/^[A-Za-z]+$/.test(store)) throw new Error(`authenticode: AUTHENTICODE_CERT_STORE must be a store name such as My, not ${JSON.stringify(store)}`);
      key.push('/s', store);
    }
    if (env.AUTHENTICODE_CERT_MACHINE_STORE === '1') key.push('/sm');
  } else {
    const dlib = required(env, 'AUTHENTICODE_DLIB', "the signing service's digest-signing DLL");
    if (!/\.dll$/i.test(dlib)) throw new Error(`authenticode: AUTHENTICODE_DLIB must be a .dll, not ${JSON.stringify(dlib)}`);
    const metadata = required(env, 'AUTHENTICODE_DLIB_METADATA', "the signing service's metadata file");
    for (const f of [dlib, metadata]) if (!fileExists(f)) throw new Error(`authenticode: ${f} does not exist`);
    key.push('/dlib', dlib, '/dmdf', metadata);
  }
  return ['sign', '/v', '/fd', 'sha256', '/tr', tsa, '/td', 'sha256', ...key, binary];
}

// --- the PE image --------------------------------------------------------------------------------------

/**
 * The Authenticode signature slot of a PE image (Microsoft "PE Format": data directory 4, the attribute
 * certificate table, whose address is a file offset; each entry is a WIN_CERTIFICATE). Structure only: it
 * says whether a signature is there and well formed, not whether it verifies (signtool does that on Windows).
 */
export function peAuthenticode(buf) {
  const no = (detail) => ({ ok: false, signed: false, detail });
  if (buf.length < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) return no('not a PE image (no MZ header)');
  const pe = buf.readUInt32LE(0x3c);
  if (pe + 24 > buf.length || buf.readUInt32LE(pe) !== 0x00004550) return no('not a PE image (no PE signature)');
  const machine = buf.readUInt16LE(pe + 4);
  const optSize = buf.readUInt16LE(pe + 20);
  const opt = pe + 24;
  if (opt + optSize > buf.length || optSize < 2) return no('the optional header is truncated');
  const magic = buf.readUInt16LE(opt);
  if (magic !== 0x20b) return no(`not a PE32+ image (optional header magic 0x${magic.toString(16)})`);
  if (machine !== 0x8664) return no(`not an x64 image (machine 0x${machine.toString(16)})`);
  if (optSize < 112 + 5 * 8) return no('the optional header has no certificate table entry');
  const count = buf.readUInt32LE(opt + 108);
  if (count < 5) return no('the image has no certificate table entry');
  const entry = opt + 112 + 4 * 8;
  const offset = buf.readUInt32LE(entry);
  const size = buf.readUInt32LE(entry + 4);
  const base = { ok: true, machine: 'x64', checksumOffset: opt + 64, certificateEntryOffset: entry, certificateTableOffset: offset, certificateTableSize: size };
  if (offset === 0 && size === 0) return { ...base, signed: false, detail: 'the image has no Authenticode signature (empty certificate table)' };
  const bad = (detail) => ({ ...base, ok: false, signed: false, detail });
  if (offset < opt + optSize || offset + size > buf.length || size < 8) return bad('the certificate table is outside the file');
  if (offset + size !== buf.length) return bad('the certificate table is not at the end of the file');
  if (offset % 8 !== 0) return bad('the certificate table is not 8-byte aligned');
  const length = buf.readUInt32LE(offset);
  const revision = buf.readUInt16LE(offset + 4);
  const type = buf.readUInt16LE(offset + 6);
  if (length < 8 + 13 || length > size) return bad('the first WIN_CERTIFICATE has a bad length');
  if (revision !== 0x0200) return bad(`the WIN_CERTIFICATE revision is 0x${revision.toString(16)}, not WIN_CERT_REVISION_2_0`);
  if (type !== 0x0002) return bad(`the WIN_CERTIFICATE type is ${type}, not WIN_CERT_TYPE_PKCS_SIGNED_DATA`);
  // ContentInfo ::= SEQUENCE { contentType OBJECT IDENTIFIER (1.2.840.113549.1.7.2, signedData), … }
  const der = buf.subarray(offset + 8, offset + length);
  const SIGNED_DATA = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
  if (der[0] !== 0x30) return bad('the signature is not a DER SEQUENCE');
  const lenBytes = der[1] & 0x80 ? der[1] & 0x7f : 0;
  const oidAt = 2 + lenBytes;
  if (!der.subarray(oidAt, oidAt + SIGNED_DATA.length).equals(SIGNED_DATA)) return bad('the signature is not PKCS #7 SignedData');
  return { ...base, signed: true, detail: 'an Authenticode (PKCS #7 SignedData) signature is present' };
}

/** A copy of a signed image with one byte of the signed content flipped; returns the offset it changed. */
export function tamperCopy(src, dst) {
  const buf = readFileSync(src);
  const info = peAuthenticode(buf);
  if (!info.signed) throw new Error(`authenticode: ${src} carries no signature to tamper with (${info.detail})`);
  const at = Math.floor(info.certificateTableOffset / 2);
  copyFileSync(src, dst);
  const fd = openSync(dst, 'r+');
  try { writeSync(fd, Buffer.from([buf[at] ^ 0xff]), 0, 1, at); } finally { closeSync(fd); }
  return at;
}

// --- the signing record --------------------------------------------------------------------------------

/** Why `pinned` cannot be the publisher of `mode`'s signature, or null. */
export function pinProblem(pinned, mode) {
  if (typeof pinned !== 'string' || pinned.trim() === '') return 'no pinned publisher subject';
  if (mode === 'test') return pinned === TEST_SUBJECT ? null : `the dry run pins the test subject ${JSON.stringify(TEST_SUBJECT)}, not ${JSON.stringify(pinned)}`;
  if (isPlaceholder(pinned)) return 'the pinned publisher subject (release-config.json windows.publisherSubject) is still a placeholder; the release account provides it';
  if (pinned === TEST_SUBJECT) return 'the pinned publisher subject is the dry run\'s test subject';
  return null;
}

/**
 * The record for a signature the Windows job observed. Throws, writing nothing, when the observation is not
 * a Valid signature by the pinned publisher or the file carries no signature.
 */
export function buildRecord({ buf, version, mode, observed, pinned, runId = null, file = WINDOWS_BINARY }) {
  if (![WINDOWS_BINARY, WINDOWS_HOOK_LAUNCHER].includes(file)) throw new Error('authenticode: unknown Windows release file');
  if (!MODES.includes(mode)) throw new Error(`authenticode: mode must be production or test, not ${JSON.stringify(mode)}`);
  if (!SEMVER_RE.test(version ?? '')) throw new Error(`authenticode: --version must be semver, not ${JSON.stringify(version)}`);
  const pin = pinProblem(pinned, mode);
  if (pin) throw new Error(`authenticode: ${pin}`);
  if (observed.status !== 'Valid') throw new Error(`authenticode: Get-AuthenticodeSignature reports ${JSON.stringify(observed.status ?? '')}, not Valid`);
  if (observed.subject !== pinned) throw new Error(`authenticode: the signer is ${JSON.stringify(observed.subject ?? '')}, not the pinned publisher ${JSON.stringify(pinned)}`);
  if (!SHA1_RE.test(observed.thumbprint ?? '')) throw new Error('authenticode: the signer certificate thumbprint is not 40 hex digits');
  const pe = peAuthenticode(buf);
  if (!pe.signed) throw new Error(`authenticode: the file carries no Authenticode signature (${pe.detail})`);
  return {
    v: 1,
    target: WINDOWS_TARGET,
    file,
    version,
    sha256: sha256(buf),
    size: buf.length,
    mode,
    status: 'Valid',
    subject: observed.subject,
    thumbprint: observed.thumbprint.toUpperCase(),
    timestamped: true,
    timestamper: observed.timestamper || null,
    checks: [...RECORD_CHECKS],
    runId: runId || null,
  };
}

/**
 * npm only: the record of an unsigned windows-x64 file the Windows job smoke-tested. Throws when
 * the file is not an x64 PE image. No signature is claimed: `mode` is `npm-unsigned` and `status` `NotSigned`.
 */
export function buildUnsignedRecord({ buf, version, runId = null, file = WINDOWS_BINARY }) {
  if (![WINDOWS_BINARY, WINDOWS_HOOK_LAUNCHER].includes(file)) throw new Error('authenticode: unknown Windows release file');
  if (!SEMVER_RE.test(version ?? '')) throw new Error(`authenticode: --version must be semver, not ${JSON.stringify(version)}`);
  const pe = peAuthenticode(buf);
  if (!pe.ok && !pe.machine) throw new Error(`authenticode: ${file} is not an x64 Windows image (${pe.detail})`);
  return {
    v: 1,
    target: WINDOWS_TARGET,
    file,
    version,
    sha256: sha256(buf),
    size: buf.length,
    mode: NPM_UNSIGNED_MODE,
    status: 'NotSigned',
    subject: null,
    thumbprint: null,
    timestamped: false,
    timestamper: null,
    checks: [...NPM_UNSIGNED_CHECKS],
    runId: runId || null,
  };
}

/** Why an `npm-unsigned` record does not vouch for an npm-only release (empty when it does). */
function npmUnsignedProblems(record, { npmOnly, version, file }) {
  const problems = [];
  if (!npmOnly) problems.push('the Windows build is unsigned (npm-unsigned); only an npm-only release (publish.channels ["npm"]) publishes it, and a release with an install site or Homebrew needs the production Authenticode signature');
  if (record.v !== 1) problems.push('the signing record is not version 1');
  if (record.target !== WINDOWS_TARGET || record.file !== file) problems.push(`the signing record is not for ${WINDOWS_TARGET}/${file}`);
  for (const c of NPM_UNSIGNED_CHECKS) if (!Array.isArray(record.checks) || !record.checks.includes(c)) problems.push(`the Windows job did not record the ${c} check`);
  if (version !== null && record.version !== version) problems.push(`the signing record is for ${JSON.stringify(record.version)}, not ${version}`);
  if (typeof record.sha256 !== 'string' || !SHA256_RE.test(record.sha256)) problems.push('the signing record has no sha256');
  if (!Number.isSafeInteger(record.size) || record.size <= 0) problems.push('the signing record has no size');
  return problems;
}

/** Read a record file (a UTF-8 byte-order mark, which Windows PowerShell 5.1 writes, is allowed). */
export function readRecord(file) {
  return JSON.parse(readFileSync(file, 'utf8').replace(/^﻿/, ''));
}

/**
 * Why a signing record does not vouch for publishing (empty when it does): a production signature by the
 * pinned publisher, Valid, timestamped, every check of the Windows job passed. Says nothing about the file
 * (`publishProblems` adds that); a renewal, which republishes only the manifests, checks the record alone.
 */
export function recordProblems(record, { pinned, version = null, file = WINDOWS_BINARY, npmOnly = false } = {}) {
  const problems = [];
  if (!record || typeof record !== 'object' || Array.isArray(record)) return ['the signing record is not an object'];
  if (record.mode === NPM_UNSIGNED_MODE) return npmUnsignedProblems(record, { npmOnly, version, file });
  if (record.v !== 1) problems.push('the signing record is not version 1');
  if (record.target !== WINDOWS_TARGET || record.file !== file) problems.push(`the signing record is not for ${WINDOWS_TARGET}/${file}`);
  if (record.mode !== 'production') problems.push(`the signature is a ${JSON.stringify(record.mode)} one, not a production one (the dry run's test signature is never published)`);
  const pin = pinProblem(pinned, 'production');
  if (pin) problems.push(pin);
  else if (record.subject !== pinned) problems.push(`the signer ${JSON.stringify(record.subject)} is not the pinned publisher ${JSON.stringify(pinned)}`);
  if (record.subject === TEST_SUBJECT) problems.push('the signer is the dry run\'s test certificate');
  if (record.status !== 'Valid') problems.push(`Get-AuthenticodeSignature reported ${JSON.stringify(record.status)}, not Valid`);
  if (record.timestamped !== true) problems.push('the signature is not timestamped');
  for (const c of RECORD_CHECKS) if (!Array.isArray(record.checks) || !record.checks.includes(c)) problems.push(`the Windows job did not record the ${c} check`);
  if (!SHA1_RE.test(record.thumbprint ?? '')) problems.push('the signing record has no certificate thumbprint');
  if (version !== null && record.version !== version) problems.push(`the signing record is for ${JSON.stringify(record.version)}, not ${version}`);
  if (typeof record.sha256 !== 'string' || !SHA256_RE.test(record.sha256)) problems.push('the signing record has no sha256');
  if (!Number.isSafeInteger(record.size) || record.size <= 0) problems.push('the signing record has no size');
  return problems;
}

/**
 * Why this binary may not be published with this record (empty when it may): `recordProblems`, and the record
 * describes exactly this file, which carries an Authenticode signature.
 */
export function publishProblems(buf, record, { pinned, version = null, file = WINDOWS_BINARY, npmOnly = false } = {}) {
  const problems = recordProblems(record, { pinned, version, file, npmOnly });
  if (problems.length === 1 && problems[0] === 'the signing record is not an object') return problems;
  if (typeof record.sha256 === 'string' && (record.sha256 !== sha256(buf) || record.size !== buf.length)) problems.push('the binary is not the file the Windows job signed and checked (sha256 or size differ)');
  const pe = peAuthenticode(buf);
  if (record.mode === NPM_UNSIGNED_MODE) {
    // npm only: no signature is claimed, but the file is still an x64 Windows image.
    if (!pe.ok && !pe.machine) problems.push(`the binary is not an x64 Windows image (${pe.detail})`);
  } else if (!pe.signed) problems.push(`the binary carries no Authenticode signature (${pe.detail})`);
  return problems;
}

/** Whether release-config.json's `publish.channels` is npm only (the unsigned npm Windows build is allowed only then). */
export function configNpmOnly(configFile = CONFIG_FILE) {
  return isNpmOnly(releaseChannels(loadReleaseConfig(configFile), () => {}));
}

/** Publish never treats a record or a PKCS#7-shaped PE as cryptographic verification. */
export function verifyActualAuthenticode(binary, pinned, { systemDir, platform = process.platform, run = spawnSync } = {}) {
  const pin = pinProblem(pinned, 'production');
  if (pin) throw new Error(`authenticode: ${pin}`);
  if (platform !== 'win32') throw new Error('authenticode: actual verification requires Windows');
  if (typeof systemDir !== 'string' || !path.win32.isAbsolute(systemDir)) throw new Error('authenticode: a Windows known-folder system directory is required');
  const file = path.win32.resolve(binary);
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$ProgressPreference = 'SilentlyContinue'",
    '$s = Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath $env:SWAYANTRA_AUTHENTICODE_FILE',
    '[pscustomobject]@{ status = [string]$s.Status; subject = [string]$s.SignerCertificate.Subject; thumbprint = [string]$s.SignerCertificate.Thumbprint; timestamper = [string]$s.TimeStamperCertificate.Subject } | Microsoft.PowerShell.Utility\\ConvertTo-Json -Compress',
  ].join('; ');
  const result = run(path.win32.join(systemDir, 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], {
    env: { SystemRoot: path.win32.dirname(systemDir), WINDIR: path.win32.dirname(systemDir), PSModulePath: path.win32.join(systemDir, 'WindowsPowerShell', 'v1.0', 'Modules'), SWAYANTRA_AUTHENTICODE_FILE: file },
    encoding: 'utf8', timeout: 60_000, windowsHide: true,
  });
  if (result.error || result.status !== 0) throw new Error(`authenticode: actual verification failed (${result.error?.message ?? result.status})`);
  let observed;
  try { observed = JSON.parse(String(result.stdout).replace(/^\uFEFF/, '').trim()); } catch { throw new Error('authenticode: actual verification returned no signature observation'); }
  if (observed?.status !== 'Valid' || observed?.subject !== pinned || !SHA1_RE.test(observed?.thumbprint ?? '') || !observed?.timestamper) throw new Error('authenticode: actual file has no Valid, timestamped signature by the pinned publisher');
  return observed;
}

/** The pinned production publisher from release-config.json. */
export function pinnedSubject(configFile = CONFIG_FILE) {
  return getValue(loadReleaseConfig(configFile), 'windows.publisherSubject');
}

// --- CLI -----------------------------------------------------------------------------------------------

function parse(argv) {
  const o = { _: [] };
  const valued = new Set(['--binary', '--mode', '--version', '--out', '--sums', '--run-id', '--record', '--config', '--file', '--system-dir', '--publisher']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (valued.has(a)) { const v = argv[++i]; if (v === undefined) throw new Error(`authenticode: ${a} needs a value`); o[a.slice(2)] = v; }
    else if (a.startsWith('--')) throw new Error(`authenticode: unknown argument ${JSON.stringify(a)}`);
    else o._.push(a);
  }
  return o;
}

export function main(argv, { env = process.env, log = (l) => process.stdout.write(`${l}\n`), error = (l) => process.stderr.write(`${l}\n`) } = {}) {
  try {
    const [command, ...rest] = argv;
    const o = parse(rest);
    if (command === 'find-signtool') { log(findSigntool(env)); return 0; }
    if (command === 'test-subject') { log(TEST_SUBJECT); return 0; }
    if (command === 'verify-actual') {
      if (!o.binary || !o.publisher || !o['system-dir']) throw new Error('authenticode: verify-actual requires --binary, --publisher and --system-dir');
      verifyActualAuthenticode(o.binary, o.publisher, { systemDir: o['system-dir'] });
      log(`authenticode: actual signature and pinned publisher verified: ${o.binary}`);
      return 0;
    }
    if (command === 'signtool-args') { log(JSON.stringify(signtoolSignArgs({ binary: o.binary, mode: o.mode, env }))); return 0; }
    if (command === 'tamper-copy') {
      if (o._.length !== 2) throw new Error('authenticode: usage: tamper-copy <signed exe> <copy>');
      log(`authenticode: flipped the byte at offset ${tamperCopy(o._[0], o._[1])} in ${o._[1]}`);
      return 0;
    }
    if (command === 'record') {
      if (!o.binary || !o.out || !o.sums) throw new Error('authenticode: usage: record --binary <exe> --version <v> --mode production|test --out <json> --sums <SHA256SUMS>');
      const buf = readFileSync(o.binary);
      const observed = { status: env.AUTHENTICODE_OBSERVED_STATUS, subject: env.AUTHENTICODE_OBSERVED_SUBJECT, thumbprint: env.AUTHENTICODE_OBSERVED_THUMBPRINT, timestamper: env.AUTHENTICODE_OBSERVED_TIMESTAMPER };
      const record = buildRecord({ buf, version: o.version, mode: o.mode, observed, pinned: env.AUTHENTICODE_PUBLISHER_SUBJECT, runId: o['run-id'] ?? null, file: o.file ?? WINDOWS_BINARY });
      writeFileSync(o.out, `${JSON.stringify(record, null, 2)}\n`);
      writeFileSync(o.sums, `${record.sha256}  ${record.file}\n`);
      log(`authenticode: ${o.binary} signed by ${record.subject} (${record.mode}), sha256 ${record.sha256} (the signed file)`);
      return 0;
    }
    if (command === 'record-unsigned') {
      if (!o.binary || !o.out || !o.sums) throw new Error('authenticode: usage: record-unsigned --binary <exe> --version <v> --out <json> --sums <SHA256SUMS> [--file <name>]');
      const record = buildUnsignedRecord({ buf: readFileSync(o.binary), version: o.version, runId: o['run-id'] ?? null, file: o.file ?? WINDOWS_BINARY });
      writeFileSync(o.out, `${JSON.stringify(record, null, 2)}\n`);
      writeFileSync(o.sums, `${record.sha256}  ${record.file}\n`);
      log(`authenticode: ${o.binary} recorded UNSIGNED for an npm-only release (npm-unsigned), sha256 ${record.sha256}`);
      return 0;
    }
    if (command === 'check') {
      if (!o.binary || !o.record) throw new Error('authenticode: usage: check --binary <exe> --record <json> [--version <v>] [--config <file>]');
      const cfgFile = o.config ? path.resolve(o.config) : CONFIG_FILE;
      const problems = publishProblems(readFileSync(o.binary), readRecord(o.record), { pinned: pinnedSubject(cfgFile), version: o.version ?? null, file: o.file ?? WINDOWS_BINARY, npmOnly: configNpmOnly(cfgFile) });
      for (const p of problems) error(`authenticode: check: ${p}`);
      if (problems.length) { error(`authenticode: check: ${o.binary} may not be published (no unsigned Windows artefact is ever published)`); return 1; }
      log(`authenticode: check: ${o.binary} carries a production signature by the pinned publisher`);
      return 0;
    }
    error('usage: authenticode.mjs find-signtool | test-subject | signtool-args | tamper-copy | record | record-unsigned | check (see the header)');
    return 2;
  } catch (e) {
    error(e instanceof Error ? e.message : String(e));
    return 1;
  }
}

const invoked = Boolean(process.argv[1]) && (() => { try { return realpathSync(path.resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; } })();
if (invoked) process.exit(main(process.argv.slice(2)));
