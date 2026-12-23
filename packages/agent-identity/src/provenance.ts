/**
 * Proof certificates for AI-written code: the signed statement.
 * Open source, no dependencies beyond `node:crypto`.
 *
 * A certificate is an in-toto Statement v1 (https://in-toto.io/Statement/v1) whose subject is one commit or
 * release, with Govern Agents' own predicate type, wrapped in a DSSE envelope (Dead Simple Signing Envelope, the
 * format in-toto and SLSA attestations use) and signed with the tenant's Ed25519 key:
 *
 *   envelope = { payloadType: "application/vnd.in-toto+json", payload: base64(statement JSON),
 *                signatures: [{ keyid, sig: base64(Ed25519(PAE(payloadType, payload bytes))) }] }
 *   PAE      = "DSSEv1" SP len(type) SP type SP len(body) SP body   (lengths in ASCII decimal)
 *
 * The predicate records what governed the change: the agents and runtimes that worked on it, the policy
 * versions that decided each action, who approved, which scans ran and their result, and the decision ids.
 * It never carries a command, an argument preview or a response.
 *
 * Approvers (predicate v2, 21 November 2026). A v2 certificate names each approver by a stable pseudonymous id
 * (`apr-` and 20 hex characters: an HMAC of the user id under a per-tenant key, so the same person has the same id
 * within a tenant and a different one in another), with their role and second factor; an email only when the tenant
 * turned that on. No name is ever recorded. v1 certificates (issued before) named approvers by user id and, by
 * default, email; they are immutable and verify as they are: `verifyAiChangeEnvelope` accepts both versions.
 *
 * The signature binds the exact payload bytes. `verifyDsseEnvelope` checks the signature over those bytes and
 * only then parses them, so a verified statement is the one that was signed. A verifier pins the signer key out
 * of band (`trustedKeys`); a key that only travels with the certificate proves integrity, not who signed.
 */
import * as crypto from 'node:crypto';

export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
/** Govern Agents' predicate: how an AI-written change was governed. Version 2 (pseudonymous approvers); new certificates use it. */
export const AI_CHANGE_PREDICATE_TYPE = 'https://swayantra.dev/attestations/ai-change/v2';
/** Version 1: certificates issued before 21 November 2026, approvers by user id and email. Still verified. */
export const AI_CHANGE_PREDICATE_TYPE_V1 = 'https://swayantra.dev/attestations/ai-change/v1';
/** Every predicate type the verifier accepts. */
export const AI_CHANGE_PREDICATE_TYPES: readonly string[] = Object.freeze([AI_CHANGE_PREDICATE_TYPE_V1, AI_CHANGE_PREDICATE_TYPE]);

/** One in-toto subject: a name and at least one digest (`gitCommit` for a commit, `sha256` for an artifact). */
export interface InTotoSubject {
  name: string;
  digest: Record<string, string>;
}

export interface AiChangeAgent {
  agentId: string;
  agentSlug: string | null;
  /** The runtimes this agent's decisions were recorded from (claude-code, cursor, codex, …), sorted. */
  runtimes: string[];
  /** Fingerprints (`ed25519:<16 hex>`) of the agent keys that signed the decisions, sorted. Empty for unsigned calls. */
  keyFingerprints: string[];
  decisions: number;
}

export interface AiChangePolicy {
  policyId: string;
  slug: string;
  version: number;
  /** The enforcement mode of the binding that decided (observe, warn, approve, enforce). */
  modes: string[];
  decisions: number;
}

export interface AiChangeApprover {
  /** v2: the stable pseudonymous id (`apr-<20 hex>`); a person with access to the tenant resolves it in the console. */
  approverId?: string;
  /** v2: the approver's role in the tenant (`admin`, `operator`, …), or null when not known. */
  role?: string | null;
  /** v1 only: the user id. */
  userId?: string;
  /** The approver's email: v2 only when the tenant turned approver emails on; v1 by default. Absent or null otherwise. */
  email?: string | null;
  vote: string;
  /** The second factor the vote carried (`totp`, `webauthn`, …), or null. */
  factor: string | null;
  at: string;
}

export interface AiChangeApproval {
  approvalId: string;
  status: string;
  decidedAt: string | null;
  requiredApprovals: number;
  emergencyAccess: boolean;
  approvers: AiChangeApprover[];
}

export interface AiChangeScan {
  scanner: string;
  kind: string;
  /** `passed` | `failed` | `warned` | `skipped`. */
  status: string;
  findings: number;
  ref: string | null;
  at: string | null;
}

export interface AiChangePredicate {
  certificateId: string;
  issuer: { service: 'SwaYantra'; tenantId: string; tenantSlug: string; keyId: string };
  issuedAt: string;
  subject: { kind: 'commit' | 'release'; repository: string; commitSha: string | null; releaseTag: string | null };
  /** What the certificate was asked to cover (the decisions follow from it). */
  selection: { decisionIds: string[]; sessionIds: string[]; agentId: string | null; since: string | null; until: string | null };
  agents: AiChangeAgent[];
  policies: AiChangePolicy[];
  /** Hashes of the policy snapshots stored with the decisions' action bundles, sorted. */
  policySnapshotHashes: string[];
  approvals: AiChangeApproval[];
  scans: AiChangeScan[];
  /** `recorded`: a scan source answered; `not-recorded`: none is connected, so no scan is claimed. */
  scanSource: 'recorded' | 'not-recorded';
  decisions: {
    ids: string[];
    count: number;
    outcomes: Record<string, number>;
    firstAt: string | null;
    lastAt: string | null;
    /** True when the selection matched more decisions than one certificate lists. */
    truncated: boolean;
  };
  /** What the agents said they did, beside the record: the newest of each session. Present only when the workspace checks claims and some were made. */
  claims?: { results: AiChangeClaim[]; proven: number; notProven: number; cannotTell: number };
}

/** One kind of claim (`tests-pass`, `deployed`, …), what the record says, and why. Never the agent's own words. */
export interface AiChangeClaim { type: string; state: 'proven' | 'not-proven' | 'cannot-tell'; why: string }

export interface AiChangeStatement {
  _type: typeof IN_TOTO_STATEMENT_TYPE;
  subject: InTotoSubject[];
  /** `AI_CHANGE_PREDICATE_TYPE` (v2) for new certificates; `AI_CHANGE_PREDICATE_TYPE_V1` on older ones. */
  predicateType: typeof AI_CHANGE_PREDICATE_TYPE | typeof AI_CHANGE_PREDICATE_TYPE_V1;
  predicate: AiChangePredicate;
}

export interface DsseSignature {
  keyid: string;
  /** Standard base64 (as DSSE writes it). */
  sig: string;
}

export interface DsseEnvelope {
  payloadType: string;
  /** Standard base64 of the statement's JSON bytes. */
  payload: string;
  signatures: DsseSignature[];
}

export interface CertificateSigningKey {
  keyId: string;
  /** PKCS#8 PEM. */
  privateKeyPem: string;
}

export interface CertificatePublicKey {
  keyId: string;
  /** Raw 32-byte Ed25519 public key, base64url (the JWK `x` value). */
  publicKey: string;
}

/** DSSE's pre-authentication encoding. */
export function dssePae(payloadType: string, payload: Uint8Array): Buffer {
  const type = Buffer.from(payloadType, 'utf8');
  return Buffer.concat([Buffer.from(`DSSEv1 ${type.length} `, 'utf8'), type, Buffer.from(` ${payload.length} `, 'utf8'), Buffer.from(payload)]);
}

/** The subject entry for a commit (`gitCommit` digest) of `owner/repo` on GitHub. */
export function commitSubject(repository: string, commitSha: string): InTotoSubject {
  return { name: `git+https://github.com/${repository}`, digest: { gitCommit: commitSha.toLowerCase() } };
}

/** The subject entry for a release tag; the commit digest is added when the tag's commit is known. */
export function releaseSubject(repository: string, releaseTag: string, commitSha: string | null): InTotoSubject {
  return { name: `git+https://github.com/${repository}@refs/tags/${releaseTag}`, digest: commitSha ? { gitCommit: commitSha.toLowerCase() } : { sha256: crypto.createHash('sha256').update(`${repository}@${releaseTag}`, 'utf8').digest('hex') } };
}

/** The statement's bytes: JSON with the key order the statement object has (the signature covers these exact bytes). */
export function statementBytes(statement: AiChangeStatement): Buffer {
  return Buffer.from(JSON.stringify(statement), 'utf8');
}

/** Sign a statement into a DSSE envelope with one Ed25519 key. */
export function signAiChangeStatement(statement: AiChangeStatement, key: CertificateSigningKey): DsseEnvelope {
  const payload = statementBytes(statement);
  const sig = crypto.sign(null, dssePae(DSSE_PAYLOAD_TYPE, payload), crypto.createPrivateKey({ key: key.privateKeyPem, format: 'pem' }));
  return { payloadType: DSSE_PAYLOAD_TYPE, payload: payload.toString('base64'), signatures: [{ keyid: key.keyId, sig: sig.toString('base64') }] };
}

/** sha256 (hex) of the envelope's payload bytes: what the audit chain records for a certificate. */
export function envelopePayloadDigest(envelope: Pick<DsseEnvelope, 'payload'>): string {
  return crypto.createHash('sha256').update(Buffer.from(envelope.payload, 'base64')).digest('hex');
}

/** A fresh Ed25519 key for certificates: the raw public key (base64url) and the PKCS#8 PEM. */
export function generateCertificateKey(): { publicKey: string; privateKeyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x?: string };
  if (!jwk.x) throw new Error('ed25519 public key export failed');
  return { publicKey: jwk.x, privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString() };
}

/** The certificate key id: `sycert-` and the first 16 hex of sha256(raw public key). Stable for a key. */
export function certificateKeyId(publicKey: string): string {
  return `sycert-${crypto.createHash('sha256').update(Buffer.from(publicKey, 'base64url')).digest('hex').slice(0, 16)}`;
}

export type DsseVerification =
  | { ok: true; keyId: string; statement: AiChangeStatement; payloadDigest: string }
  | { ok: false; reason: string };

const HEX40_64 = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** Structural problems of a parsed statement (after its signature verified), or null. */
export function statementProblem(value: unknown): string | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return 'statement is not an object';
  const s = value as Partial<AiChangeStatement>;
  if (s._type !== IN_TOTO_STATEMENT_TYPE) return `statement _type is not ${IN_TOTO_STATEMENT_TYPE}`;
  if (!AI_CHANGE_PREDICATE_TYPES.includes(s.predicateType as string)) return `predicateType is not ${AI_CHANGE_PREDICATE_TYPES.join(' or ')}`;
  if (!Array.isArray(s.subject) || s.subject.length === 0) return 'statement has no subject';
  for (const sub of s.subject) {
    if (!sub || typeof sub.name !== 'string' || !sub.name || !sub.digest || typeof sub.digest !== 'object') return 'a subject has no name or digest';
    const entries = Object.entries(sub.digest);
    if (entries.length === 0) return 'a subject has an empty digest';
    for (const [alg, hex] of entries) if (typeof hex !== 'string' || !HEX40_64.test(hex)) return `subject digest ${alg} is not a lower-case hex digest`;
  }
  const p = s.predicate as Partial<AiChangePredicate> | undefined;
  if (!p || typeof p !== 'object') return 'statement has no predicate';
  if (typeof p.certificateId !== 'string' || !p.issuer || typeof p.issuer.tenantId !== 'string' || typeof p.issuer.keyId !== 'string') return 'predicate has no certificate id or issuer';
  if (!p.decisions || !Array.isArray(p.decisions.ids)) return 'predicate has no decision list';
  return null;
}

/**
 * Verify a DSSE envelope against Ed25519 public keys (by key id). The signature must verify over the PAE of the
 * exact payload bytes with a key whose id matches the signature's `keyid`; then the payload is parsed and checked.
 */
export function verifyAiChangeEnvelope(envelope: unknown, keys: readonly CertificatePublicKey[]): DsseVerification {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return { ok: false, reason: 'envelope is not an object' };
  const e = envelope as Partial<DsseEnvelope>;
  if (e.payloadType !== DSSE_PAYLOAD_TYPE) return { ok: false, reason: `payloadType is not ${DSSE_PAYLOAD_TYPE}` };
  if (typeof e.payload !== 'string' || !e.payload || !B64.test(e.payload)) return { ok: false, reason: 'payload is not base64' };
  if (!Array.isArray(e.signatures) || e.signatures.length === 0) return { ok: false, reason: 'envelope has no signature' };
  const payload = Buffer.from(e.payload, 'base64');
  if (payload.toString('base64') !== e.payload) return { ok: false, reason: 'payload is not canonical base64' };
  const pae = dssePae(e.payloadType, payload);
  let verifiedKey: string | null = null;
  let lastReason = 'no signature matches a known key id';
  for (const s of e.signatures) {
    if (!s || typeof s.keyid !== 'string' || typeof s.sig !== 'string' || !B64.test(s.sig)) { lastReason = 'a signature is malformed'; continue; }
    for (const k of keys.filter((key) => key.keyId === s.keyid)) {
      try {
        const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: k.publicKey }, format: 'jwk' });
        if (crypto.verify(null, pae, pub, Buffer.from(s.sig, 'base64'))) { verifiedKey = k.keyId; break; }
        lastReason = 'signature does not verify (the statement or the signature was changed)';
      } catch (err) {
        lastReason = `public key ${k.keyId} is unusable: ${(err as Error).message}`;
      }
    }
    if (verifiedKey) break;
  }
  if (!verifiedKey) return { ok: false, reason: lastReason };
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload.toString('utf8'));
  } catch {
    return { ok: false, reason: 'signed payload is not JSON' };
  }
  const problem = statementProblem(parsed);
  if (problem) return { ok: false, reason: problem };
  const statement = parsed as AiChangeStatement;
  if (statement.predicate.issuer.keyId !== verifiedKey) return { ok: false, reason: 'predicate issuer key id differs from the signing key' };
  return { ok: true, keyId: verifiedKey, statement, payloadDigest: crypto.createHash('sha256').update(payload).digest('hex') };
}
