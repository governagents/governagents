/**
 * The execution-context digest `ecd1` ("Approvals bound to the execution context"): the shape the compiled hook
 * sends and the server stores on an approval, shared by both.
 *
 * The hook (`packages/cli/src/hook/ecd.ts`) computes it on the laptop from
 * files only and sends it as the body field `ecd`, inside the signed body:
 *
 *   { v: 'ecd1', digest, parts: { <name>: <hash> }, display: { <name>: <value> }, unresolved: [ … ] }
 *
 *   - `parts`: one hash per part of the context (`command`, `program`,
 *     `path`, `scripts`, `env.<NAME>`, `dotenv`, `kube.context`,
 *     `terraform.workspace`, `git.branch`, …). A part's hash is keyed with
 *     the agent's fingerprint key, which never leaves the laptop
 *     (`h1:<hmac-sha256, base32>`), so the server can compare parts but cannot
 *     guess the values behind them. One part is not keyed:
 *     `terraform.planFile` is the plan file's plain `sha256:<hex>`, because
 *     the approval card (1.7) compares it with the plan summary's hash.
 *   - `digest`: `ecd1:` + SHA-256 (base32) of `ecdDigestInput(parts)`. It is
 *     what `hookRequestHash` binds (`HookEventV2.ecd`); the server
 *     recomputes it from `parts` and drops an `ecd` whose digest does not
 *     match.
 *   - `display`: credential-stripped values for the approval card, labelled
 *     "reported by the developer's machine" (a kube context, an AWS profile,
 *     a branch, a database host). Never part of the digest.
 *   - `unresolved`: what the hook could not resolve (names and reasons,
 *     never values); it is also a part (`unresolved`), so a target that stops
 *     resolving changes the digest.
 *
 * Hashes are lower-case base32 (RFC 4648 alphabet, no padding;
 * `ecdHashText`), neither hex nor base64url: a long run of decimal digits in
 * hex (common over 64 characters) reads to the PII and card detectors as a
 * number, and base64url's `_` lets a random hash spell a token prefix such
 * as `vcp_`. A scan of the whole body must not find a secret where there is
 * none. `terraform.planFile` keeps the hex form the card compares.
 *
 * Pure: no imports. The hash itself is each side's (`node:crypto` in the
 * hook and on the server); this file fixes the bytes that are hashed.
 */

export const ECD_VERSION = 'ecd1' as const;

/** The signed-body field the compiled hook sends the digest in (split off before the adapter sees the payload). */
export const ECD_BODY_FIELD = 'ecd' as const;

/** The part that binds a Terraform plan file (plain `sha256:`, not keyed); `TERRAFORM_PLAN_PART` in `@governagents/tenant` names the same part. */
export const ECD_TERRAFORM_PLAN_PART = 'terraform.planFile';
/** The files a command acts on (`psql -f x.sql`, `kubectl apply -f k8s/`). */
export const ECD_FILES_PART = 'files';
/**
 * The same, for a command that also runs something else (`npm run build && wrangler deploy`): its other steps may write
 * those files, so the part binds an approval up to the run and is not compared after it.
 */
export const ECD_STEP_FILES_PART = 'files.steps';

export interface ExecutionContextDigest {
  v: typeof ECD_VERSION;
  /** `ecd1:<sha256 of ecdDigestInput(parts), base32>`. */
  digest: string;
  /** Part name to its hash: `h1:<52 base32>` (keyed), or `sha256:<64 hex>` for `terraform.planFile`. */
  parts: Record<string, string>;
  /** Credential-stripped values for the approval card; not part of the digest. */
  display: Record<string, string>;
  /** What could not be resolved: names and reasons, never values. Sorted, unique. */
  unresolved: string[];
}

/** Bounds both sides apply; past them a field is dropped (server) or cut (hook). */
export const ECD_LIMITS = {
  parts: 128,
  partNameChars: 96,
  display: 48,
  displayValueChars: 512,
  unresolved: 64,
  unresolvedChars: 256,
} as const;

/** A part or display name: lower-case area, then `.`-separated keys (`git.branch`, `env.DATABASE_URL`, `paas.vercel`). */
export const ECD_NAME_RE = /^[a-z][a-z0-9-]*(?:\.[A-Za-z0-9_-]+)*$/;
/** A part's hash. */
export const ECD_PART_VALUE_RE = /^(?:h1:[a-z2-7]{52}|sha256:[0-9a-f]{64})$/;
/** The digest. */
export const ECD_DIGEST_RE = /^ecd1:[a-z2-7]{52}$/;

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** Bytes as lower-case base32 (RFC 4648 alphabet, no padding): 32 bytes give 52 characters. */
export function ecdHashText(bytes: Uint8Array): string {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

/** Canonical JSON: object keys sorted (by UTF-16 code unit), no whitespace. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/** The exact text whose SHA-256 is the digest: `{"parts":{…},"v":"ecd1"}` in canonical JSON. */
export function ecdDigestInput(parts: Readonly<Record<string, string>>): string {
  return canonicalJson({ v: ECD_VERSION, parts });
}

const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/;

/**
 * An `ExecutionContextDigest` from untrusted JSON, every field checked and
 * bounded; null when it is not one (wrong version, a malformed digest or
 * part, too many parts). It does not check the digest against the parts
 * (the caller hashes `ecdDigestInput(parts)`). Display values and
 * unresolved entries that are malformed are dropped one by one.
 */
export function parseExecutionContextDigest(v: unknown): ExecutionContextDigest | null {
  if (!isRecord(v) || v.v !== ECD_VERSION) return null;
  if (typeof v.digest !== 'string' || !ECD_DIGEST_RE.test(v.digest)) return null;
  if (!isRecord(v.parts)) return null;
  const partEntries = Object.entries(v.parts);
  if (partEntries.length > ECD_LIMITS.parts) return null;
  const parts: Record<string, string> = {};
  for (const [name, hash] of partEntries) {
    if (name.length > ECD_LIMITS.partNameChars || !ECD_NAME_RE.test(name)) return null;
    if (typeof hash !== 'string' || !ECD_PART_VALUE_RE.test(hash)) return null;
    parts[name] = hash;
  }
  const display: Record<string, string> = {};
  if (isRecord(v.display)) {
    for (const [name, value] of Object.entries(v.display).slice(0, ECD_LIMITS.display)) {
      if (name.length > ECD_LIMITS.partNameChars || !ECD_NAME_RE.test(name)) continue;
      if (typeof value !== 'string' || value === '' || value.length > ECD_LIMITS.displayValueChars || CONTROL.test(value)) continue;
      display[name] = value;
    }
  }
  const unresolved: string[] = [];
  if (Array.isArray(v.unresolved)) {
    for (const u of v.unresolved) {
      if (unresolved.length >= ECD_LIMITS.unresolved) break;
      if (typeof u === 'string' && u !== '' && u.length <= ECD_LIMITS.unresolvedChars && !CONTROL.test(u)) unresolved.push(u);
    }
  }
  return { v: ECD_VERSION, digest: v.digest, parts, display, unresolved: [...new Set(unresolved)].sort() };
}

/**
 * The part names whose hashes differ between two contexts, or that only one
 * of them has, sorted. Names only: a value never appears.
 */
export function changedEcdParts(before: Readonly<Record<string, string>>, after: Readonly<Record<string, string>>): string[] {
  const names = new Set([...Object.keys(before), ...Object.keys(after)]);
  return [...names].filter((n) => before[n] !== after[n]).sort();
}

/** `changedEcdParts` for a digest taken after the run: without the files the command's own steps may have written. */
export function driftedEcdParts(approved: Readonly<Record<string, string>>, afterRun: Readonly<Record<string, string>>): string[] {
  return changedEcdParts(approved, afterRun).filter((n) => n !== ECD_STEP_FILES_PART);
}
