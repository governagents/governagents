/**
 * governagents-verify for proof certificates: checks an exported
 * `ai-change-certificate` file offline and reports four results, kept apart:
 *
 *   1. Integrity: the DSSE envelope's Ed25519 signature verifies over the exact signed bytes (with a pinned key, else
 *      the key the file names), the statement is an in-toto Statement v1 with Govern Agents' ai-change predicate, and it
 *      agrees with the file (certificate id, tenant, the signer the file names).
 *   2. Signer trust: who signed is proven only by a key pinned independently of the file (`trustedCertificateKeys`,
 *      `--trust-cert-key`). Without pins it is `not-pinned`; a signature by any other key is `untrusted`; a pin
 *      under the signer's key id with another key is a `mismatch`.
 *   3. Subject: the signed repository and commit or release tag (and, with `expectTenantId`, the tenant) against
 *      what the caller expects (`--expect-subject`). Without it, `not-checked`.
 *   4. Anchor: when the file carries an anchor proof, the audit-chain entry re-hashes, records this certificate's id
 *      and payload digest, and is inside an anchored Merkle root whose receipt verifies. Without one it is pending;
 *      `requireAnchor` makes that a failure, and anchor pins alone make the verdict `not-trusted` (R2-10: the outer
 *      anchor is not signed, so removing it must not turn a failing anchor into a verified certificate). Reviewer 2, R2-07: whether the anchor is trusted does not depend on the
 *      method the file names. Only independently trusted evidence counts, on the receipt or a witness: a
 *      self-attestation by a pinned key (`--trust-self-key`), or an RFC 3161 token that `openssl ts -verify` accepts
 *      against `--tsa-ca`. A Rekor receipt carries no inclusion proof and is checked only against its own attached
 *      key, so it never counts. Without trusted evidence the anchor is `unverified`; with `requireAnchor` or anchor
 *      pins that is a failure.
 *
 * Trust needs a pinned signer plus the expected subject: `verified` (exit 0) only then, with nothing failed. An
 * attached key alone never produces a trusted result: with nothing failed but no pin, no expected subject, or (with
 * anchor pins) no anchor yet, the verdict is `not-trusted` (exit 2). Anything failed is `failed` (exit 1).
 */
import * as fs from 'node:fs';
import {
  AI_CHANGE_CERTIFICATE_KIND,
  certificateEntryProblem,
  verifyAnchoredEntry,
  type AiChangeCertificateFile,
  type AnchoredEntryVerification,
} from '@governagents/anchoring';
import { envelopePayloadDigest, verifyAiChangeEnvelope, type AiChangeStatement, type CertificatePublicKey } from '@governagents/agent-identity';
import { opensslVerifyTimestamp } from './tsa';

/**
 * A pinned certificate key. `retiredAt`: when the tenant retired it, as the console's key
 * list shows; a statement issued after it, or recorded in the audit chain after it, fails signer trust (`retired`).
 */
export type CertificatePin = CertificatePublicKey & { retiredAt?: string | null };

const PIN_RE = /^([A-Za-z0-9._-]{1,128})=([A-Za-z0-9_-]{43})(?:@(.+))?$/;

/** Parses `--trust-cert-key <keyId>=<base64url public key>[@<ISO time it was retired>]`. */
export function parseCertificatePin(value: string): CertificatePin {
  const m = PIN_RE.exec(value);
  if (!m) throw new Error('--trust-cert-key must be keyId=base64url-public-key, optionally followed by @<ISO time the key was retired>');
  if (m[3] === undefined) return { keyId: m[1]!, publicKey: m[2]! };
  if (!/^\d{4}-\d{2}-\d{2}T/.test(m[3]) || Number.isNaN(Date.parse(m[3]))) throw new Error('--trust-cert-key: the retirement time after @ must be an ISO date and time');
  return { keyId: m[1]!, publicKey: m[2]!, retiredAt: m[3] };
}

export interface CertificateVerifyOptions {
  /** Certificate signing keys obtained independently of the file (the console's key list), with retirement times. */
  trustedCertificateKeys?: readonly CertificatePin[];
  /** Anchor signer pins (self-attested receipts), as for evidence bundles. */
  trustedSelfAttestationKeys?: readonly { keyId: string; publicKey: string }[];
  /** Fail when the file has no anchor proof yet. */
  requireAnchor?: boolean;
  /** Check an RFC 3161 anchor's TSA signature with `openssl ts -verify` against this CA bundle (`--tsa-ca`). */
  tsaCaFile?: string | null;
  opensslBin?: string;
  /** What the caller expects the certificate to be for (`--expect-subject`); a different signed subject fails. */
  expectSubject?: ExpectedSubject | null;
  /** The tenant the caller expects (`--expect-tenant`); a certificate issued for another tenant fails. */
  expectTenantId?: string | null;
}

/** A commit (`owner/repo@<sha>`) or a release tag (`owner/repo@refs/tags/<tag>`) the caller expects. */
export interface ExpectedSubject { repository: string; commitSha: string | null; releaseTag: string | null }

const REPO_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
const SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const TAG_RE = /^[^\s\u0000-\u001f\u007f~^:?*[\\]{1,255}$/;
const EXPECT_SUBJECT_USAGE = '--expect-subject must be owner/repo@<40- or 64-character commit id> or owner/repo@refs/tags/<tag>';

/** Parses `--expect-subject`. A full commit id only: a short prefix would be a weaker check. */
export function parseExpectedSubject(value: string): ExpectedSubject {
  const at = value.indexOf('@');
  if (at <= 0) throw new Error(EXPECT_SUBJECT_USAGE);
  const repository = value.slice(0, at);
  const ref = value.slice(at + 1);
  if (!REPO_RE.test(repository)) throw new Error(EXPECT_SUBJECT_USAGE);
  if (ref.startsWith('refs/tags/')) {
    const tag = ref.slice('refs/tags/'.length);
    if (!TAG_RE.test(tag)) throw new Error(EXPECT_SUBJECT_USAGE);
    return { repository, commitSha: null, releaseTag: tag };
  }
  const sha = ref.toLowerCase();
  if (!SHA_RE.test(sha)) throw new Error(EXPECT_SUBJECT_USAGE);
  return { repository, commitSha: sha, releaseTag: null };
}

/** Null when the signed statement is for `expected`; otherwise why not. Both the predicate and the in-toto subject must name it. */
function subjectProblem(statement: AiChangeStatement, expected: ExpectedSubject): string | null {
  const p = statement.predicate.subject;
  const want = expected.releaseTag ? `${expected.repository}@refs/tags/${expected.releaseTag}` : `${expected.repository}@${expected.commitSha}`;
  const signed = p.kind === 'release' ? `${p.repository}@refs/tags/${p.releaseTag ?? '?'}${p.commitSha ? ` (${p.commitSha})` : ''}` : `${p.repository}@${p.commitSha ?? '?'}`;
  const repoOk = typeof p.repository === 'string' && p.repository.toLowerCase() === expected.repository.toLowerCase();
  const refOk = expected.releaseTag
    ? p.kind === 'release' && p.releaseTag === expected.releaseTag
    : typeof p.commitSha === 'string' && p.commitSha.toLowerCase() === expected.commitSha;
  if (!repoOk || !refOk) return `the certificate is for ${signed}, expected ${want}`;
  const name = `git+https://github.com/${p.repository}${p.kind === 'release' ? `@refs/tags/${p.releaseTag}` : ''}`.toLowerCase();
  const inToto = statement.subject.some((s) => s.name.toLowerCase() === name && (expected.commitSha === null || s.digest.gitCommit === expected.commitSha));
  return inToto ? null : `the signed in-toto subject does not name ${want}, expected it to`;
}

/**
 * `verified` (exit 0): intact, signed by a pinned key, for the expected subject, and the anchor did not fail.
 * `not-trusted` (exit 2): nothing failed, but no certificate key was pinned, no subject was expected, or anchor keys
 * were pinned and the issuance is not anchored yet (R2-10); a key attached to the file never makes a certificate
 * trusted. `failed` (exit 1): any result failed.
 */
export type CertificateVerdict = 'verified' | 'not-trusted' | 'failed';
export type AnchorTrust = 'pinned' | 'tsa-verified' | 'attached-key-untrusted' | 'tsa-signature-unverified' | 'rekor-inclusion-unverified' | 'mismatch' | 'not-applicable';

/** Four results, kept apart: whether the file is what someone signed, who signed it, what it is for, and its anchor. */
export interface CertificateReport {
  file: string;
  certificateId: string;
  tenantId: string;
  /** The signature verifies over the exact signed bytes, the statement is well formed, and it agrees with the file. */
  integrity: { status: 'pass' | 'fail'; keyId: string | null; reason: string | null };
  /**
   * `pinned`: signed by a key pinned independently of the file. `not-pinned`: no key was pinned (the attached key
   * proves nothing about who signed). `untrusted`: signed by a key that is not among the pins. `mismatch`: a pin for
   * the signer's key id holds another key. `retired`: the pinned key was retired before this statement was issued or
   * recorded (finding 11). `unknown`: the signature did not verify with any key.
   */
  signerTrust: { status: 'pinned' | 'not-pinned' | 'untrusted' | 'mismatch' | 'retired' | 'unknown'; keyId: string | null; reason: string | null };
  /** The signed subject (and tenant) against what the caller expects; `not-checked` without an expected subject. */
  subject: { status: 'match' | 'mismatch' | 'not-checked'; signed: string | null; expected: string | null; reason: string | null };
  /** `unverified` (R2-07): the proof is consistent, but no evidence for it is independently trusted. */
  anchor: { status: 'verified' | 'unverified' | 'pending' | 'failed'; reason: string | null; detail: AnchoredEntryVerification | null; trust: AnchorTrust };
  /** What the statement covers (empty when integrity failed). */
  statement: { subjects: string[]; decisions: number; approvals: number; scans: number };
  verdict: CertificateVerdict;
  /** Why a certificate with nothing failed is not trusted (no pin, no expected subject, not anchored yet under anchor pins). */
  notTrusted: string[];
  /** `verdict === 'verified'`. */
  ok: boolean;
}

export function isCertificateFile(raw: unknown): raw is AiChangeCertificateFile {
  return !!raw && typeof raw === 'object' && !Array.isArray(raw) && (raw as { kind?: unknown }).kind === AI_CHANGE_CERTIFICATE_KIND;
}

export function loadCertificate(file: string): AiChangeCertificateFile {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
  if (!isCertificateFile(raw) || raw.version !== 1) throw new Error(`${file}: not a Govern Agents ai-change-certificate v1`);
  return raw;
}

const KEY_RE = /^[A-Za-z0-9_-]{43}$/;

const signedLabel = (p: AiChangeStatement['predicate']['subject']): string => (p.kind === 'release' ? `${p.repository}@refs/tags/${p.releaseTag ?? '?'}${p.commitSha ? ` (${p.commitSha})` : ''}` : `${p.repository}@${p.commitSha ?? '?'}`);
const expectedLabel = (e: ExpectedSubject): string => (e.releaseTag ? `${e.repository}@refs/tags/${e.releaseTag}` : `${e.repository}@${e.commitSha}`);

function payloadDigestOf(envelope: unknown): string | null {
  try {
    const e = envelope as { payload?: unknown };
    return typeof e?.payload === 'string' && e.payload ? envelopePayloadDigest({ payload: e.payload }) : null;
  } catch {
    return null;
  }
}

type AnchorRecord = NonNullable<AiChangeCertificateFile['anchor']>['anchor'];

/**
 * R2-07: what evidence for the anchor is independently trusted, whatever method the file names: each receipt (the
 * anchor's and every witness's) is judged by what it can prove. Returns the trust of the first trusted receipt, else
 * the anchor receipt's own label and why nothing is trusted; `problem` is a check that ran and failed.
 */
function anchorEvidence(a: AnchorRecord, pins: readonly { keyId: string; publicKey: string }[], opts: CertificateVerifyOptions): { trusted: boolean; trust: AnchorTrust; why: string; problem: string | null } {
  const receipts = [a.receipt, ...(Array.isArray(a.witnesses) ? a.witnesses : [])] as Array<{ method?: unknown; keyId?: unknown; publicKey?: unknown; tokenBase64?: unknown }>;
  const reasons: string[] = [];
  let first: AnchorTrust | null = null;
  for (const r of receipts) {
    let label: AnchorTrust;
    if (r.method === 'self') {
      const pin = pins.find((k) => k.keyId === r.keyId);
      if (pin && pin.publicKey !== r.publicKey) return { trusted: false, trust: 'mismatch', why: '', problem: 'an anchor receipt key does not match the independently pinned key' };
      if (pin) return { trusted: true, trust: 'pinned', why: '', problem: null };
      label = 'attached-key-untrusted';
      reasons.push(`a self-attestation by ${typeof r.keyId === 'string' ? r.keyId : 'a key'} that is not pinned (--trust-self-key)`);
    } else if (r.method === 'rfc3161') {
      if (opts.tsaCaFile) {
        const tsa = opensslVerifyTimestamp({ tokenBase64: r.tokenBase64, digestHex: a.merkleRoot, caFile: opts.tsaCaFile, opensslBin: opts.opensslBin });
        if (tsa.ok) return { trusted: true, trust: 'tsa-verified', why: '', problem: null };
        return { trusted: false, trust: 'tsa-signature-unverified', why: '', problem: `the timestamp authority's signature did not verify against --tsa-ca: ${tsa.output.slice(0, 200)}` };
      }
      label = 'tsa-signature-unverified';
      reasons.push('an RFC 3161 token whose TSA signature was not checked (--tsa-ca)');
    } else if (r.method === 'rekor') {
      label = 'rekor-inclusion-unverified';
      reasons.push('a Rekor receipt, which this verifier can check only against its own attached key (no inclusion proof)');
    } else {
      label = 'not-applicable';
      reasons.push(`a receipt of unknown method ${String(r.method)}`);
    }
    first ??= label;
  }
  return { trusted: false, trust: first ?? 'not-applicable', why: reasons.join('; ') || 'no receipt', problem: null };
}

export function verifyCertificate(cert: AiChangeCertificateFile, opts: CertificateVerifyOptions = {}, file = '<memory>'): CertificateReport {
  const certificateId = typeof cert?.certificateId === 'string' ? cert.certificateId : 'unknown';
  const tenantId = typeof cert?.tenantId === 'string' ? cert.tenantId : 'unknown';
  const expected = opts.expectSubject ? expectedLabel(opts.expectSubject) : null;
  if (!isCertificateFile(cert) || cert.version !== 1) {
    const reason = 'not a Govern Agents ai-change-certificate v1';
    return {
      file, certificateId, tenantId,
      integrity: { status: 'fail', keyId: null, reason },
      signerTrust: { status: 'unknown', keyId: null, reason },
      subject: { status: 'not-checked', signed: null, expected, reason },
      anchor: { status: 'failed', reason, detail: null, trust: 'not-applicable' },
      statement: { subjects: [], decisions: 0, approvals: 0, scans: 0 },
      verdict: 'failed', notTrusted: [], ok: false,
    };
  }
  const attached = cert.signer && typeof cert.signer.keyId === 'string' && typeof cert.signer.publicKey === 'string' && KEY_RE.test(cert.signer.publicKey) ? { keyId: cert.signer.keyId, publicKey: cert.signer.publicKey } : null;
  const pins = opts.trustedCertificateKeys ?? [];
  // 1. Integrity, checked apart from trust: with the pinned keys, else with the key the file names, so a pin
  //    conflict does not hide whether the file itself is intact.
  const byPin = pins.length ? verifyAiChangeEnvelope(cert.envelope, pins) : null;
  const byAttached = attached ? verifyAiChangeEnvelope(cert.envelope, [attached]) : null;
  const sig = byPin?.ok ? byPin : byAttached?.ok ? byAttached : (byPin ?? byAttached ?? { ok: false as const, reason: 'the file names no usable signer key and no key is pinned' });
  let integrityReason: string | null = sig.ok ? null : sig.reason;
  if (sig.ok) {
    const p = sig.statement.predicate;
    integrityReason = p.certificateId !== cert.certificateId ? 'signed certificate id differs from the file'
      : p.issuer.tenantId !== cert.tenantId ? 'signed tenant differs from the file'
        // The file must name the key that actually signed: a signer entry swapped after signing is tampering too.
        : attached && attached.keyId !== sig.keyId ? `the file names signer ${attached.keyId}, but the signature is by ${sig.keyId}` : null;
  }
  const intact = sig.ok && integrityReason === null;
  const signerKeyId = sig.ok ? sig.keyId : attached?.keyId ?? null;

  // 2. Signer trust: only a pin, never the attached key.
  const conflictingPin = attached ? pins.find((k) => k.keyId === attached.keyId && k.publicKey !== attached.publicKey) : undefined;
  let signerTrust: CertificateReport['signerTrust'] = conflictingPin
    ? { status: 'mismatch', keyId: attached!.keyId, reason: 'the key attached to the file differs from the independently pinned key for that key id' }
    : !sig.ok ? { status: 'unknown', keyId: signerKeyId, reason: 'the signature did not verify, so who signed is unknown' }
      : byPin?.ok ? { status: 'pinned', keyId: sig.keyId, reason: null }
        : pins.length ? { status: 'untrusted', keyId: sig.keyId, reason: `signed by ${sig.keyId}, a key that is not pinned (--trust-cert-key)` }
          : { status: 'not-pinned', keyId: sig.keyId, reason: 'no key pinned: the key attached to the file proves only that the file was not changed, not who signed it (--trust-cert-key)' };

  // A pinned key the tenant retired signs nothing after its retirement (finding 11). The statement's own issuedAt is
  // the signer's word; the anchored issuance entry's time is the audit chain's, so a backdated statement still fails.
  const retiredAt = sig.ok && signerTrust.status === 'pinned' ? pins.find((k) => k.keyId === sig.keyId)?.retiredAt ?? null : null;
  if (retiredAt && sig.ok) {
    const retired = Date.parse(retiredAt);
    const issuedAt = sig.statement.predicate.issuedAt;
    const entryTs = cert.anchor && typeof (cert.anchor.entry as { ts?: unknown })?.ts === 'string' ? (cert.anchor.entry as { ts: string }).ts : null;
    if (!(Date.parse(issuedAt) <= retired)) signerTrust = { status: 'retired', keyId: sig.keyId, reason: `signed by ${sig.keyId}, a key retired at ${retiredAt}, for a statement issued at ${issuedAt}` };
    else if (entryTs && !(Date.parse(entryTs) <= retired)) signerTrust = { status: 'retired', keyId: sig.keyId, reason: `signed by ${sig.keyId}, a key retired at ${retiredAt}; the issuance is recorded in the audit chain at ${entryTs}, after that` };
  }

  // 3. Subject: what the signed statement is for, against what the caller expects.
  let subject: CertificateReport['subject'];
  if (!intact) subject = { status: 'not-checked', signed: null, expected, reason: 'integrity failed, so the signed subject cannot be relied on' };
  else {
    const statement = (sig as { statement: AiChangeStatement }).statement;
    const signed = signedLabel(statement.predicate.subject);
    const tenantProblem = opts.expectTenantId && statement.predicate.issuer.tenantId.toLowerCase() !== opts.expectTenantId.toLowerCase() ? `the certificate was issued for tenant ${statement.predicate.issuer.tenantId}, expected ${opts.expectTenantId}` : null;
    const problem = tenantProblem ?? (opts.expectSubject ? subjectProblem(statement, opts.expectSubject) : null);
    subject = problem ? { status: 'mismatch', signed, expected, reason: problem }
      : opts.expectSubject ? { status: 'match', signed, expected, reason: null }
        : { status: 'not-checked', signed, expected: null, reason: 'no expected subject: give --expect-subject owner/repo@<commit id> or owner/repo@refs/tags/<tag>' };
  }

  // 4. Anchor: the audit chain recorded the issuance of exactly these signed bytes.
  const digest = sig.ok ? sig.payloadDigest : payloadDigestOf(cert.envelope);
  // R2-07, R2-10: strictness comes from the caller's options only, never from the file (its anchorStatus, the method
  // it names or a key it attaches), and applies whether or not the file carries an anchor: the outer anchor is not
  // signed, so removing it must not escape what an anchor pin asks for.
  const anchorPins = opts.trustedSelfAttestationKeys ?? [];
  const strict = !!opts.requireAnchor || anchorPins.length > 0;
  let anchor: CertificateReport['anchor'];
  let anchorNotTrusted: string | null = null;
  if (!cert.anchor) {
    anchor = { status: opts.requireAnchor ? 'failed' : 'pending', reason: 'the issuance entry is not anchored yet (export again after the next anchor)', detail: null, trust: 'not-applicable' };
    // Anchor pins without requireAnchor (the console's check pins the deployment's anchor key): a genuine certificate
    // is unanchored until the next anchor run, so this is not a failure, but nothing proves the issuance either.
    if (strict && !opts.requireAnchor) anchorNotTrusted = 'the issuance is not anchored yet, and anchor keys are pinned (--trust-self-key): check it again after the next anchor run';
  } else {
    // R2-07: with an anchor required, or anchor keys pinned, evidence that is not independently trusted fails.
    const detail = verifyAnchoredEntry(cert.tenantId, cert.anchor, { trustedSelfAttestationKeys: anchorPins });
    const entryProblem = detail.ok ? (digest ? certificateEntryProblem(cert.anchor.entry, cert.certificateId, digest) : 'the envelope has no payload to match the anchored digest') : null;
    if (!detail.ok || entryProblem) {
      anchor = { status: 'failed', reason: entryProblem ?? detail.reason ?? 'anchor proof does not verify', detail, trust: (detail.signerTrust ?? 'not-applicable') as AnchorTrust };
    } else {
      const evidence = anchorEvidence(cert.anchor.anchor, anchorPins, opts);
      anchor = evidence.problem
        ? { status: 'failed', reason: evidence.problem, detail, trust: evidence.trust }
        : evidence.trusted
          ? { status: 'verified', reason: null, detail, trust: evidence.trust }
          : { status: strict ? 'failed' : 'unverified', reason: `the anchor has no independently trusted evidence: ${evidence.why}`, detail, trust: evidence.trust };
    }
  }

  const failed = !intact || signerTrust.status === 'mismatch' || signerTrust.status === 'untrusted' || signerTrust.status === 'retired' || signerTrust.status === 'unknown' || subject.status === 'mismatch' || anchor.status === 'failed';
  const notTrusted = failed ? [] : [
    ...(signerTrust.status === 'not-pinned' ? ['no certificate key was pinned (--trust-cert-key)'] : []),
    ...(subject.status === 'not-checked' ? ['no expected subject was given (--expect-subject)'] : []),
    ...(anchorNotTrusted ? [anchorNotTrusted] : []),
  ];
  const verdict: CertificateVerdict = failed ? 'failed' : notTrusted.length ? 'not-trusted' : 'verified';
  const statement = intact ? (sig as { statement: AiChangeStatement }).statement : null;
  return {
    file,
    certificateId,
    tenantId,
    integrity: { status: intact ? 'pass' : 'fail', keyId: sig.ok ? sig.keyId : null, reason: integrityReason },
    signerTrust,
    subject,
    anchor,
    statement: statement
      ? { subjects: statement.subject.map((x) => `${x.name} ${Object.entries(x.digest).map(([k, v]) => `${k}:${v.slice(0, 12)}`).join(',')}`), decisions: statement.predicate.decisions.count, approvals: statement.predicate.approvals.length, scans: statement.predicate.scans.length }
      : { subjects: [], decisions: 0, approvals: 0, scans: 0 },
    verdict,
    notTrusted,
    ok: verdict === 'verified',
  };
}

export function verifyCertificateFile(file: string, opts: CertificateVerifyOptions = {}): CertificateReport {
  return verifyCertificate(loadCertificate(file), opts, file);
}

/** The CLI's text: one line per result (integrity, signer trust, subject, anchor), then the verdict. */
export function formatCertificateReport(r: CertificateReport): string {
  const lines = [`${r.file}: certificate ${r.certificateId}, tenant ${r.tenantId}`];
  lines.push(r.integrity.status === 'pass' ? `INTEGRITY: PASS — signed by ${r.integrity.keyId}; the statement is well formed and matches the file` : `INTEGRITY: FAIL — ${r.integrity.reason}`);
  const st = r.signerTrust;
  lines.push(st.status === 'pinned' ? `SIGNER TRUST: PASS — signed by ${st.keyId}, a pinned key` : st.status === 'not-pinned' ? `SIGNER TRUST: NOT VERIFIED — ${st.reason}` : `SIGNER TRUST: FAIL ${st.status} — ${st.reason}`);
  const sj = r.subject;
  lines.push(sj.status === 'match' ? `SUBJECT: PASS — ${sj.signed}` : sj.status === 'not-checked' ? `SUBJECT: NOT CHECKED — ${sj.reason}${sj.signed ? ` (signed for ${sj.signed})` : ''}` : `SUBJECT: FAIL — ${sj.reason}`);
  const a = r.anchor;
  const via = a.detail?.method ? ` via ${a.detail.method}` : '';
  const signer = a.trust === 'attached-key-untrusted' ? '; anchor signer not pinned (--trust-self-key)' : a.trust === 'tsa-signature-unverified' ? '; TSA signature not checked (--tsa-ca)' : a.trust === 'pinned' ? '; anchor signer pinned' : a.trust === 'tsa-verified' ? '; TSA signature verified' : '';
  lines.push(a.status === 'verified' ? `ANCHOR: PASS — verified${via}${signer}` : a.status === 'pending' ? `ANCHOR: PENDING — ${a.reason}` : a.status === 'unverified' ? `ANCHOR: NOT VERIFIED — ${a.reason}${via ? ` (${via.trim()})` : ''}` : `ANCHOR: FAIL — ${a.reason}`);
  for (const s of r.statement.subjects) lines.push(`  subject ${s}`);
  if (r.integrity.status === 'pass') lines.push(`  statement: ${r.statement.decisions} decisions, ${r.statement.approvals} approvals, ${r.statement.scans} scans`);
  lines.push(r.verdict === 'verified' ? 'RESULT: certificate verified' : r.verdict === 'not-trusted' ? `RESULT: NOT TRUSTED — ${r.notTrusted.join('; ')}` : 'RESULT: FAILED');
  return lines.join('\n');
}

/** The CLI's exit code for a certificate: 0 verified, 2 not trusted (nothing failed; no pin, no expected subject, or no anchor yet under anchor pins), 1 failed. */
export const certificateExitCode = (r: Pick<CertificateReport, 'verdict'>): number => (r.verdict === 'verified' ? 0 : r.verdict === 'not-trusted' ? 2 : 1);
