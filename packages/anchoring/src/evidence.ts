import * as crypto from 'node:crypto';

const REDACTED = '[redacted]';
const SECRET_KEY_PATTERN = /(authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|secret|password|credential|ciphertext|signature|private[_-]?key|client[_-]?secret|token[_-]?hash|handle[_-]?hash)/i;

export interface EvidenceExportManifest {
  version: 1 | 2;
  kind: string;
  tenantId: string;
  generatedAt: string;
  bodySha256: string;
  signature: {
    alg: 'HMAC-SHA256';
    keyId: string | null;
    value: string;
  } | null;
}

export interface CreateEvidenceExportManifestInput {
  version?: 1 | 2;
  kind: string;
  tenantId: string;
  body: unknown;
  generatedAt?: string;
  hmacKey?: string | null;
  keyId?: string | null;
}

export function redactEvidenceValue(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return value;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
  if (typeof value === 'bigint') return value.toString();
  if (depth > 8) return '[truncated]';
  if (Array.isArray(value)) return value.map((item) => redactEvidenceValue(item, depth + 1));
  if (typeof value !== 'object') return String(value);

  const output: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    output[key] = SECRET_KEY_PATTERN.test(key) ? REDACTED : redactEvidenceValue(child, depth + 1);
  }
  return output;
}

export function stableEvidenceJson(value: unknown, version: 1 | 2 = 2): string {
  return JSON.stringify(sortEvidenceValue(redactEvidenceValue(value), version));
}

export function hashEvidenceValue(value: unknown, version: 1 | 2 = 2): string {
  return crypto.createHash('sha256').update(stableEvidenceJson(value, version), 'utf8').digest('hex');
}

export function safeEvidencePreview(value: unknown, maxChars = 500): string {
  const redacted = redactEvidenceValue(value);
  const text = typeof redacted === 'string' ? redacted : JSON.stringify(sortEvidenceValue(redacted, 2));
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(0, maxChars - 3))}...`;
}

export function createEvidenceExportManifest(input: CreateEvidenceExportManifestInput): EvidenceExportManifest {
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  const version = input.version ?? 2;
  const bodySha256 = hashEvidenceValue(input.body, version);
  const signingPayload = evidenceManifestSigningPayload({
    version,
    kind: input.kind,
    tenantId: input.tenantId,
    generatedAt,
    bodySha256,
  });
  const signature = input.hmacKey
    ? {
        alg: 'HMAC-SHA256' as const,
        keyId: input.keyId ?? null,
        value: crypto.createHmac('sha256', input.hmacKey).update(signingPayload, 'utf8').digest('hex'),
      }
    : null;
  return { version, kind: input.kind, tenantId: input.tenantId, generatedAt, bodySha256, signature };
}

export function verifyEvidenceExportManifest(manifest: EvidenceExportManifest, body: unknown, hmacKey?: string | null): boolean {
  if (manifest.version !== 1 && manifest.version !== 2) return false;
  if (manifest.bodySha256 !== hashEvidenceValue(body, manifest.version)) return false;
  if (!manifest.signature) return !hmacKey;
  if (!hmacKey) return false;
  const expected = crypto
    .createHmac('sha256', hmacKey)
    .update(evidenceManifestSigningPayload(manifest), 'utf8')
    .digest('hex');
  const expectedBytes = Buffer.from(expected, 'hex');
  const actualBytes = Buffer.from(manifest.signature.value, 'hex');
  return expectedBytes.length === actualBytes.length && crypto.timingSafeEqual(expectedBytes, actualBytes);
}

function evidenceManifestSigningPayload(input: Pick<EvidenceExportManifest, 'version' | 'kind' | 'tenantId' | 'generatedAt' | 'bodySha256'>): string {
  return `${input.version}.${input.kind}.${input.tenantId}.${input.generatedAt}.${input.bodySha256}`;
}

function sortEvidenceValue(value: unknown, version: 1 | 2): unknown {
  if (Array.isArray(value)) return value.map((child) => sortEvidenceValue(child, version));
  if (!value || typeof value !== 'object') return value;
  const entries = Object.entries(value as Record<string, unknown>)
    .sort(([left], [right]) => version === 1 ? left.localeCompare(right) : left < right ? -1 : left > right ? 1 : 0)
    .map(([key, child]) => [key, sortEvidenceValue(child, version)] as const);
  return Object.fromEntries(entries);
}
