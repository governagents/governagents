/**
 * Vendor-published sample keys ("Keys printed in
 * vendor docs, such as Stripe's documentation key, are listed by exact
 * fingerprint with the source URL. They can be downgraded to flag on file
 * writes and shell commands only, and are still denied off-provider").
 *
 * Each sample is a value a vendor prints in its own documentation, so it is
 * public knowledge and opens no account; agents copy it into code and tests.
 * It is still a finding: detection and evidence redaction never change (the
 * value is masked as `⟦secret:<detector>:<fingerprint>⟧` like any other). Only
 * the action does, through `evaluateDlpRequest`'s exemption layer
 * (`./actions`):
 *   - on file writes and shell commands only (`VENDOR_SAMPLE_SURFACES`), deny
 *     becomes flag;
 *   - floor 1 still denies it to a host outside its provider's host set, so a
 *     shell command that sends it anywhere but the vendor is denied.
 *
 * Matching is server-side and by exact fingerprint. Hook traffic carries only
 * `⟦secret:<detector>:<fingerprint>⟧` tokens under the tenant's HMAC key, and a
 * hook-side match could never lower an outcome (local verdicts only add risk
 * ids), so `loadDlpProfile` (`packages/tenant/src/dlp.ts`) fingerprints each
 * sample under the tenant's key (`fingerprintSecret`) and the DLP step matches
 * tokens and raw values against those fingerprints.
 *
 * The values are stored as the vendor's prefix and the base64 of the rest, so
 * the repository's own secret scan (gitleaks, which decodes base64) stays
 * quiet: neither part alone is a key. A test decodes each one and checks that
 * the engine finds it with the listed detector, over the whole value, as a
 * sandbox key.
 *
 * Imports nothing.
 */

export interface VendorSample {
  /** Stable id, recorded on `dlp.exempted` (`dlp_vendor_sample:<id>`). */
  id: string;
  /** The detector the engine finds it with. */
  detector: string;
  /** The vendor's own page that prints it. */
  sourceUrl: string;
  /** What the page is, for the console. */
  source: string;
  /** The key's prefix as the vendor prints it (`sk_test_`). */
  prefix: string;
  /** The rest of the value, base64 (`vendorSampleValue` joins them). */
  bodyBase64: string;
}

/**
 * Checked on 16 October 2026 against the vendor's own pages. Add a sample only from the vendor's
 * own documentation or official repository, with its URL.
 */
export const VENDOR_SAMPLES: readonly VendorSample[] = Object.freeze([
  Object.freeze({
    id: 'stripe-php-readme-test-key',
    detector: 'secret.stripe-test-key',
    sourceUrl: 'https://github.com/stripe/stripe-php/blob/master/README.md',
    source: 'Stripe\'s official PHP library README ("Getting Started"), a sandbox secret key',
    prefix: 'sk_test_',
    bodyBase64: 'QlFva2lrSk92QmlJMkhsV2dING9sZlEy',
  }),
]);

/** The sample's value (in memory only: never logged, stored or sent). */
export function vendorSampleValue(sample: Pick<VendorSample, 'prefix' | 'bodyBase64'>): string {
  return sample.prefix + atob(sample.bodyBase64);
}
