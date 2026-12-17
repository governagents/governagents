/**
 * How `governagents scan` handles a value it reads: it detects
 * it with the hook's local detector catalog (`BUILTIN_SECRET_DETECTORS`), fingerprints it with
 * the function (`fingerprintSecret`, HMAC-SHA-256 over the detector id and the value), and never
 * keeps it in the report.
 *
 *   - **The fingerprint key** is 32 random bytes made for this run and never written or sent
 *     (`ephemeralFingerprintKey`): with no account there is no tenant key, so a fingerprint here only
 *     says "the same value" within one report (two files holding one AWS key show the same
 *     fingerprint). Signed in, the scan sends only its summary (`./summary.ts`), which holds no
 *     fingerprint at all, so the tenant's key is never needed here and the per-run key stays.
 *   - **Text that came from a file** (an MCP server's name or command, a section name, a doctor
 *     message, which can quote a config file) is printed only through `SecretRedactor.text`, which
 *     replaces every detected secret span with its fingerprint token.
 *   - **The leak guard**: every value the scan read as a credential is remembered for the run
 *     (`remember`), and the finished output is checked against them (`guard`): any occurrence is
 *     replaced with `[withheld]` and counted, so a bug in a renderer cannot print one. A guard that
 *     trips is reported in the output and fails `test/scan.test.ts`.
 *
 * Parse errors are never quoted: a JSON or TOML parser's message can include the text it stopped at,
 * which in these files is a credential.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { findingValue, fingerprintSecret, fingerprintToken, redactText, scanString, type HmacSha256, type SecretConfidence, type TextFinding } from '@governagents/policy/classify';
import { BUILTIN_SECRET_DETECTORS } from '../hook/local-scan';

/** The bytes of a fingerprint key: as long as the tenant key the hook holds. */
export const SCAN_FINGERPRINT_KEY_BYTES = 32;

/** The detector id a value read from a credential field is fingerprinted under when no detector recognises it. */
export const UNCLASSIFIED_DETECTOR = 'scan.unclassified';

/** What replaces a remembered value the guard finds in the output. */
export const WITHHELD = '[withheld]';

/** Values shorter than this are not guarded (they would match ordinary words); the renderers never print a value anyway. */
export const GUARD_MIN_LENGTH = 6;

const nativeHmac: HmacSha256 = (key, message) => new Uint8Array(createHmac('sha256', key).update(message).digest());

/** A key for one run: never written, never sent. */
export function ephemeralFingerprintKey(): Uint8Array {
  return new Uint8Array(randomBytes(SCAN_FINGERPRINT_KEY_BYTES));
}

/** A secret the detector found in a text: the detector, its confidence, and the fingerprint of the detected value. */
export interface DetectedSecret {
  detector: string;
  confidence: SecretConfidence | null;
  fingerprint: string;
  /** Where in the scanned text (the value's span). */
  start: number;
  end: number;
  /** The detected value, for the caller to match against a field; never put in a report. */
  value: string;
}

const SECRET_CLASSES: ReadonlySet<string> = new Set(['secret']);

export class SecretRedactor {
  private readonly values = new Set<string>();
  private trips = 0;

  constructor(private readonly key: Uint8Array, private readonly hmac: HmacSha256 = nativeHmac) {}

  /** The fingerprint of a value under a detector id (`fingerprintSecret`). */
  fingerprint(detector: string, value: string): string {
    this.remember(value);
    return fingerprintSecret(this.key, detector, value, this.hmac);
  }

  /** The secrets the hook's catalog finds in `text`, each fingerprinted; a token already in the text keeps its fingerprint. */
  detect(text: string): DetectedSecret[] {
    const scan = scanString(text, BUILTIN_SECRET_DETECTORS);
    return scan.findings.filter((f) => f.cls === 'secret').map((f: TextFinding) => {
      const value = findingValue(text, f);
      return {
        detector: f.detector,
        confidence: f.secret?.confidence ?? null,
        fingerprint: f.fingerprint ?? this.fingerprint(f.detector, value),
        start: f.valueStart ?? f.start,
        end: f.valueEnd ?? f.end,
        value,
      };
    });
  }

  /** `text` with every detected secret replaced by its fingerprint token, for printing. */
  text(text: string): string {
    if (text === '') return text;
    return redactText(text, BUILTIN_SECRET_DETECTORS, {
      classes: SECRET_CLASSES,
      unscanned: 'mask',
      mask: (f, value) => fingerprintToken(f.detector, f.fingerprint ?? this.fingerprint(f.detector, value)),
    }).text;
  }

  /** Remember a value read as a credential, so the guard keeps it out of the output. */
  remember(value: string): void {
    if (value.length >= GUARD_MIN_LENGTH) this.values.add(value);
  }

  /** The output with every remembered value withheld; the count of replacements adds to `tripped`. */
  guard(output: string): string {
    let out = output;
    // Longest first, so a value that contains another is withheld whole.
    for (const v of [...this.values].sort((a, b) => b.length - a.length)) {
      if (!out.includes(v)) continue;
      const parts = out.split(v);
      this.trips += parts.length - 1;
      out = parts.join(WITHHELD);
    }
    return out;
  }

  /** How many remembered values the guard withheld from the output (0 unless a renderer is wrong). */
  get tripped(): number {
    return this.trips;
  }
}
