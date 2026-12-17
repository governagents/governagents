/**
 * governagents-verify — verify an exported evidence bundle with nothing but the
 * file. Exit code 0 only when every entry re-hashes, every Merkle root
 * matches, and every receipt checks out. `--openssl` additionally runs
 * `openssl ts -verify` on RFC 3161 tokens against a CA file, which proves the
 * timestamp authority's signature rather than only the digest binding.
 */
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { verifyEvidenceBundle, type BundleVerification, type EvidenceBundle, type ExpectedEvidenceRange, type Rfc3161Receipt } from '@governagents/anchoring';

export interface VerifyOptions {
  /** Run `openssl ts -verify` on RFC 3161 tokens with this CA bundle. */
  tsaCaFile?: string | null;
  opensslBin?: string;
  /** Signer pins are trust inputs and must be obtained independently of the bundle. */
  trustedSelfAttestationKeys?: readonly { keyId: string; publicKey: string }[];
  /** An independently known range/head can establish bounded completeness. */
  expectedRange?: ExpectedEvidenceRange;
}

export interface CliReport {
  file: string;
  tenantId: string;
  range: { fromSeq: number; toSeq: number };
  verification: BundleVerification;
  trust: { signer: 'pinned' | 'untrusted' | 'mismatch' | 'not-applicable'; note: string };
  tsaSignature: 'verified' | 'unverified' | 'not-applicable';
  transparencyProof: 'not-verified' | 'not-applicable';
  openssl: Array<{ fromSeq: number; toSeq: number; ok: boolean; output: string }>;
  ok: boolean;
}

export function loadBundle(file: string): EvidenceBundle {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || (raw as Partial<EvidenceBundle>).kind !== 'audit-chain-bundle' || (raw as Partial<EvidenceBundle>).version !== 1) {
    throw new Error(`${file}: not a Govern Agents audit-chain-bundle v1`);
  }
  return raw as EvidenceBundle;
}

export function verifyFile(file: string, opts: VerifyOptions = {}): CliReport {
  const bundle = loadBundle(file);
  const verification = verifyEvidenceBundle(bundle, opts);
  const selfAnchors = verification.anchors.filter((a) => a.method === 'self');
  const trustStatus = selfAnchors.some((a) => a.signerTrust === 'mismatch')
    ? 'mismatch'
    : selfAnchors.length === 0
      ? 'not-applicable'
      : selfAnchors.every((a) => a.signerTrust === 'pinned') ? 'pinned' : 'untrusted';
  const trust: CliReport['trust'] = {
    signer: trustStatus,
    note: trustStatus === 'pinned'
      ? 'self-attestation signer matched an independently configured key'
      : trustStatus === 'untrusted'
        ? 'self-attestation verified against a key attached to the bundle; signer identity is not independently trusted'
        : trustStatus === 'mismatch'
          ? 'self-attestation key conflicts with the independently configured signer pin'
          : 'no self-attestation signer was present',
  };
  const openssl: CliReport['openssl'] = [];
  const bundleAnchors = Array.isArray(bundle.anchors) ? bundle.anchors : [];
  if (opts.tsaCaFile) {
    for (const a of bundleAnchors) {
      if (a?.method !== 'rfc3161') continue;
      const r = a.receipt as Rfc3161Receipt;
      if (!r || typeof r.tokenBase64 !== 'string') {
        openssl.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, ok: false, output: 'RFC 3161 receipt is malformed' });
        continue;
      }
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-verify-'));
      const tokenFile = path.join(dir, 'token.tst');
      try {
        fs.writeFileSync(tokenFile, Buffer.from(r.tokenBase64, 'base64'));
        const out = execFileSync(opts.opensslBin ?? 'openssl', ['ts', '-verify', '-digest', a.merkleRoot, '-in', tokenFile, '-token_in', '-CAfile', opts.tsaCaFile], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
        openssl.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, ok: /Verification: OK/.test(out), output: out.trim() });
      } catch (err) {
        const e = err as { stdout?: string; stderr?: string; message: string };
        openssl.push({ fromSeq: a.fromSeq, toSeq: a.toSeq, ok: false, output: (e.stderr || e.stdout || e.message).toString().trim() });
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  }
  const tsaAnchors = bundleAnchors.filter((a) => a?.method === 'rfc3161');
  const tsaSignature: CliReport['tsaSignature'] = tsaAnchors.length === 0
    ? 'not-applicable'
    : opts.tsaCaFile && openssl.length === tsaAnchors.length && openssl.every((o) => o.ok) ? 'verified' : 'unverified';
  const transparencyProof: CliReport['transparencyProof'] = bundleAnchors.some((a) => a?.method === 'rekor') ? 'not-verified' : 'not-applicable';
  return {
    file,
    tenantId: typeof bundle.tenantId === 'string' ? bundle.tenantId : 'unknown',
    range: bundle.range && Number.isSafeInteger(bundle.range.fromSeq) && Number.isSafeInteger(bundle.range.toSeq) ? bundle.range : { fromSeq: 0, toSeq: 0 },
    verification,
    trust,
    tsaSignature,
    transparencyProof,
    openssl,
    ok: verification.ok && verification.completeness.ok !== false && openssl.every((o) => o.ok),
  };
}

export function formatReport(report: CliReport): string {
  const lines: string[] = [];
  const v = report.verification;
  lines.push(`${report.file}: tenant ${report.tenantId}, entries ${report.range.fromSeq}..${report.range.toSeq}`);
  lines.push(`${v.chain.ok ? 'PASS' : 'FAIL'} chain: ${v.chain.entries} entries${v.chain.ok ? '' : ` — seq ${v.chain.firstBadSeq}: ${v.chain.reason}`} (head ${v.chain.headHash.slice(0, 16)}…)`);
  for (const a of v.anchors) {
    lines.push(`${a.ok ? 'PASS' : 'FAIL'} anchor ${a.fromSeq}..${a.toSeq} via ${a.method}${a.genTime ? ` at ${a.genTime}` : ''}${a.signerTrust ? ` (signer ${a.signerTrust})` : ''}${a.ok ? '' : ` — ${a.reason}`}`);
    for (const w of a.witnesses ?? []) lines.push(`  ${w.ok ? 'PASS' : 'FAIL'} witness ${w.method}${w.ok ? '' : ` — ${w.reason}`}`);
  }
  for (const o of report.openssl) lines.push(`${o.ok ? 'PASS' : 'FAIL'} openssl ts -verify ${o.fromSeq}..${o.toSeq}${o.ok ? '' : `: ${o.output}`}`);
  if (v.unanchoredSeqs) lines.push(`NOTE entries ${v.unanchoredSeqs.from}..${v.unanchoredSeqs.to} are chained but not yet anchored`);
  lines.push(`SIGNER TRUST: ${report.trust.signer} — ${report.trust.note}`);
  lines.push(`TSA SIGNATURE: ${report.tsaSignature}${report.tsaSignature === 'unverified' ? ' (provide --tsa-ca to verify the certificate chain/signature)' : ''}`);
  if (report.transparencyProof !== 'not-applicable') lines.push('REKOR: inclusion proof/checkpoint is not verified by this CLI; receipt signature alone is not transparency-log proof');
  lines.push(`COMPLETENESS: ${v.completeness.scope}${v.completeness.ok === null ? ' (not established)' : v.completeness.ok ? '' : ` — ${v.completeness.reason}`}`);
  lines.push(report.ok ? 'RESULT: integrity verified' : 'RESULT: FAILED');
  return lines.join('\n');
}

export { verifyEvidenceBundle } from '@governagents/anchoring';

// Proof certificates for AI-written code.
export * from './certificate';
