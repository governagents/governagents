#!/usr/bin/env bun
import * as fs from 'node:fs';
import { certificateExitCode, formatCertificateReport, formatReport, isCertificateFile, parseCertificatePin, parseExpectedSubject, verifyCertificateFile, verifyFile } from '../src/index';

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('--help')) {
  console.log('Usage: governagents-verify <bundle.json | certificate.json> [--tsa-ca <ca.pem>] [--trust-self-key <keyId>=<base64url-public-key>] [--expected-range <from>:<to>[:<head-hash>]] [--trust-cert-key <keyId>=<base64url-public-key>[@<retired-at>]] [--require-anchor] [--expect-subject <owner/repo@sha | owner/repo@refs/tags/tag>] [--expect-tenant <tenant id>] [--json]');
  console.log('  Verifies an exported Govern Agents evidence bundle offline: chain hashes, Merkle roots, receipts.');
  console.log('  Or a proof certificate (kind ai-change-certificate): its Ed25519 signature, its statement and its audit-chain anchor.');
  console.log('  --tsa-ca   also run `openssl ts -verify` on RFC 3161 tokens against this CA bundle.');
  console.log('  --trust-self-key   pin an Ed25519 anchor signer key obtained independently of the file.');
  console.log('  --expected-range   compare with an independently known inclusive range and optional head hash.');
  console.log('  --trust-cert-key   pin the tenant\'s certificate signing key, obtained independently of the certificate. For a');
  console.log('                     retired key add @<ISO time it was retired>: a statement issued or recorded later fails.');
  console.log('  A certificate gets four results: INTEGRITY, SIGNER TRUST, SUBJECT and ANCHOR. It exits 0 (verified) only when it is');
  console.log('  intact, signed by a pinned key and for the --expect-subject given; 2 (not trusted) when nothing failed but no key was');
  console.log('  pinned, no subject expected, or (with --trust-self-key) no anchor yet (a key attached to the file is never trusted);');
  console.log('  1 when anything failed.');
  console.log('  --require-anchor   fail a certificate whose issuance is not anchored yet, or whose anchor has no independently trusted');
  console.log('                     evidence: a self-attestation by a --trust-self-key pin, or an RFC 3161 token verified with');
  console.log('                     --tsa-ca. Rekor receipts and attached keys never count. Any --trust-self-key also fails such an');
  console.log('                     anchor, and a certificate not anchored yet is not trusted (exit 2) until it is anchored.');
  console.log('  --expect-subject   fail a certificate that is not for this commit (full commit id) or release tag.');
  console.log('  --expect-tenant    fail a certificate issued for another tenant id.');
  process.exit(args.length === 0 ? 1 : 0);
}
const valueFlags = new Set(['--tsa-ca', '--trust-self-key', '--expected-range', '--trust-cert-key', '--expect-subject', '--expect-tenant']);
const switches = new Set(['--json', '--require-anchor']);
const values = new Map<string, string[]>();
const positional: string[] = [];
for (let i = 0; i < args.length; i += 1) {
  const arg = args[i]!;
  if (valueFlags.has(arg)) {
    const value = args[++i];
    if (!value || value.startsWith('--')) throw new Error(`${arg} requires a value`);
    values.set(arg, [...(values.get(arg) ?? []), value]);
  } else if (arg.startsWith('--') && !switches.has(arg)) throw new Error(`unknown option ${arg}`);
  else if (!switches.has(arg)) positional.push(arg);
}
if (positional.length !== 1) throw new Error('provide exactly one bundle or certificate file');
const keyPins = (flag: string) => (values.get(flag) ?? []).map((value) => {
  const separator = value.indexOf('=');
  if (separator <= 0) throw new Error(`${flag} must be keyId=base64url-public-key`);
  const keyId = value.slice(0, separator);
  const publicKey = value.slice(separator + 1);
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(keyId) || !/^[A-Za-z0-9_-]{43}$/.test(publicKey)) throw new Error(`${flag} has an invalid key id or Ed25519 public key`);
  return { keyId, publicKey };
});
const trustedSelfAttestationKeys = keyPins('--trust-self-key');
const file = positional[0]!;

let raw: unknown = null;
try { raw = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { raw = null; }
const single = (flag: string): string | null => {
  const v = values.get(flag) ?? [];
  if (v.length > 1) throw new Error(`${flag} may be supplied once`);
  return v[0] ?? null;
};
const expectSubjectValue = single('--expect-subject');
const expectTenantId = single('--expect-tenant');
if (isCertificateFile(raw)) {
  const report = verifyCertificateFile(file, {
    trustedCertificateKeys: (values.get('--trust-cert-key') ?? []).map(parseCertificatePin),
    trustedSelfAttestationKeys,
    requireAnchor: args.includes('--require-anchor'),
    tsaCaFile: values.get('--tsa-ca')?.[0] ?? null,
    expectSubject: expectSubjectValue === null ? null : parseExpectedSubject(expectSubjectValue),
    expectTenantId,
  });
  if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
  else console.log(formatCertificateReport(report));
  // 0 verified (pinned signer and expected subject); 2 not trusted (no pin, no expected subject, or no anchor yet under anchor pins); 1 failed.
  process.exit(certificateExitCode(report));
}

if (expectSubjectValue !== null || expectTenantId !== null) throw new Error('--expect-subject and --expect-tenant apply to proof certificates; use --expected-range for an evidence bundle');
const expectedRangeValues = values.get('--expected-range') ?? [];
if (expectedRangeValues.length > 1) throw new Error('--expected-range may be supplied once');
const expectedParts = expectedRangeValues[0]?.split(':');
let expectedRange: { fromSeq: number; toSeq: number; headHash?: string } | undefined;
if (expectedParts) {
  const fromSeq = Number(expectedParts[0]);
  const toSeq = Number(expectedParts[1]);
  if (expectedParts.length < 2 || expectedParts.length > 3 || !Number.isSafeInteger(fromSeq) || !Number.isSafeInteger(toSeq) || fromSeq < 0 || toSeq < fromSeq || (expectedParts[2] !== undefined && !/^[a-f0-9]{64}$/.test(expectedParts[2]))) {
    throw new Error('--expected-range must be <from>:<to>[:<64-char-lowercase-head-hash>]');
  }
  expectedRange = { fromSeq, toSeq, ...(expectedParts[2] ? { headHash: expectedParts[2] } : {}) };
}
const report = verifyFile(file, {
  tsaCaFile: values.get('--tsa-ca')?.[0] ?? null,
  trustedSelfAttestationKeys,
  ...(expectedRange ? { expectedRange } : {}),
});
if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
else console.log(formatReport(report));
process.exit(report.ok ? 0 : 1);
