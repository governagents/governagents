/**
 * The proxy's evidence log: a hash-chained JSONL file with the same entry
 * shape and hashing as the control plane's audit chain, so an export is an
 * `audit-chain-bundle` that `governagents-verify` checks offline. Anchors are
 * self-attested with the proxy's Ed25519 key (a TSA is a control-plane
 * feature).
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import * as crypto from 'node:crypto';
import { anchorSigningKeyFromPem, canonicalJsonV2, generateAnchorSigningKey, lineHashFor, merkleRoot, selfAttest, ZERO_HASH, type AnchorSigningKey, type BundleEntry, type EvidenceBundle } from '@governagents/anchoring';
import { inspectionRecord, type InspectionRecord } from '@governagents/policy/coverage';

/**
 * In the OSS proxy: the inspection record each decision line carries in `after.inspection`. The request's
 * DLP scan past its budget is `partially-inspected` (`dlp-request-scan-limit`); otherwise `inspected`. The record is
 * inside `after`, so `after_hash` and the line hash cover it and the entry shape is unchanged: a line written before the
 * field existed has none, still verifies, and reads as not recorded (`evidenceInspectionByRequest`).
 */
export function requestInspection(requestScanLimitExceeded: boolean): InspectionRecord {
  return inspectionRecord({ partial: requestScanLimitExceeded ? ['dlp-request-scan-limit'] : [] });
}

/**
 * The response line's record (`tool.result`, `egress.response`): a response scan past its budget is
 * `response-dlp-scan-limit`, a body that is not text (returned as base64, never scanned) is `response-not-text`.
 */
export function responseInspection(scan: { text: boolean; limitExceeded: boolean }): InspectionRecord {
  return inspectionRecord({ partial: [...(scan.text ? [] : ['response-not-text' as const]), ...(scan.limitExceeded ? ['response-dlp-scan-limit' as const] : [])] });
}

export interface EvidenceInput {
  actor: string;
  action: string;
  resource: string;
  requestId: string;
  status: number;
  after?: unknown;
}

export class EvidenceLog {
  private seq = 0;
  private prevHash = ZERO_HASH;
  private entries: BundleEntry[] = [];
  private readonly key: AnchorSigningKey;

  constructor(private readonly file: string, private readonly tenantId: string, signingKeyPem: string | null, keyId: string) {
    this.key = signingKeyPem ? anchorSigningKeyFromPem(signingKeyPem, keyId) : generateAnchorSigningKey(`${keyId}-ephemeral`);
    if (existsSync(file)) {
      for (const line of readFileSync(file, 'utf8').split('\n')) {
        if (!line.trim()) continue;
        const e = JSON.parse(line) as BundleEntry;
        if (e.prev_hash !== this.prevHash || lineHashFor(e) !== e.line_hash) throw new Error(`evidence log ${file} is broken at seq ${e.seq}`);
        this.entries.push(e);
        this.seq = e.seq;
        this.prevHash = e.line_hash;
      }
    }
  }

  get keyId(): string { return this.key.keyId; }
  get publicKey(): string { return this.key.publicKey; }
  get length(): number { return this.entries.length; }

  append(input: EvidenceInput): BundleEntry {
    const seq = this.seq + 1;
    const afterHash = crypto.createHash('sha256').update(canonicalJsonV2(input.after ?? null)).digest('hex');
    const partial: BundleEntry = { seq, ts: new Date().toISOString(), tenant_id: this.tenantId, actor: input.actor, role: 'operator', action: input.action, resource: input.resource, request_id: input.requestId, status: input.status, before_hash: crypto.createHash('sha256').update('null').digest('hex'), after_hash: afterHash, prev_hash: this.prevHash, line_hash: '', after: input.after ?? null };
    partial.hash_version = 2;
    partial.line_hash = lineHashFor(partial);
    appendFileSync(this.file, `${JSON.stringify(partial)}\n`);
    this.entries.push(partial);
    this.seq = seq;
    this.prevHash = partial.line_hash;
    return partial;
  }

  /** Every entry (or a range), anchored right now with a self-attested receipt. */
  bundle(opts: { fromSeq?: number; toSeq?: number } = {}): EvidenceBundle {
    const from = opts.fromSeq ?? 1;
    const entries = this.entries.filter((e) => e.seq >= from && (opts.toSeq === undefined || e.seq <= opts.toSeq));
    const toSeq = entries.length ? entries[entries.length - 1]!.seq : from - 1;
    const priorHash = entries.length ? entries[0]!.prev_hash : ZERO_HASH;
    const anchors = entries.length
      ? [(() => {
          const root = merkleRoot(entries.map((e) => e.line_hash));
          const statement = { tenantId: this.tenantId, fromSeq: entries[0]!.seq, toSeq, headHash: entries[entries.length - 1]!.line_hash, merkleRoot: root };
          return { fromSeq: statement.fromSeq, toSeq, leafCount: entries.length, headHash: statement.headHash, merkleRoot: root, method: 'self' as const, receipt: selfAttest(this.key, statement), anchoredAt: new Date().toISOString() };
        })()]
      : [];
    return { version: 1, kind: 'audit-chain-bundle', tenantId: this.tenantId, tenantSlug: 'proxy', generatedAt: new Date().toISOString(), range: { fromSeq: from, toSeq }, priorHash, entries, anchors };
  }
}
