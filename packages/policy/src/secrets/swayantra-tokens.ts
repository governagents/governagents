/**
 * Detectors for Govern Agents' own credentials ("SwaYantra's own credentials get one checksummed family"). Part of the clean-room rule
 * file (`clean-room.ts` spreads them in): we define these formats, so nothing is ported.
 *
 *   - `secret.swayantra-token`: the family, `swy<kind>_<body><checksum>`
 *     (`@swayantra/agent-identity/token-family`): API (`swya_`), MCP gateway and SCIM
 *     (`swyg_`), CLI (`swyc_`), fleet (`swyf_`), enrollment (`swye_`), approval and CLI
 *     revoke links (`swyv_`), delegation (`swyd_`) and license (`swyo_`) tokens, and any kind a later step
 *     adds (the rule matches every letter). The `swy-checksum` validator decides: a value whose
 *     CRC-32 fails is a placeholder or a typo and is not a finding, so a placeholder such as
 *     `swya_xxxxxxxx…` never causes a deny.
 *   - The forms minted before the family, still accepted (for one release, or for delegation
 *     and license tokens until their own expiry) and so still detected: `swyt_<slug>_<random>`
 *     (REST API), `swy_<slug>_<random>` (MCP gateway and SCIM), `syet_` (enrollment), `syal_`
 *     (approval links), `syd1.` (delegation) and `syl1.` (offline license).
 *
 * All of them are high confidence on every surface. Until then they are provider-prefixed rules,
 * so they rank ahead of the context rules (`secret.bearer`, `secret.env-assignment`) on an
 * overlapping span and evidence names them.
 *
 * Patterns are RE2. The claims part of a signed token has no upper bound (RE2 caps a repeat at
 * 1,000, and a license with many tenants and features is longer than that), so these rules have
 * no `maxLength` and the engine runs them once over the whole scanned text: a long token that
 * crosses a chunk window keeps its full extent. The random-body branch is
 * greedy; the engine trims a match glued to more letters or digits to the token whose checksum
 * holds (`swyTokenAt` in `./rule`).
 */
import type { SecretRuleSpec } from './rule';

/** No x run: an x run in a random body is not a placeholder; the catalog-wide rules catch x bodies. */
const LEGACY_STOPWORDS = ['example', 'placeholder', 'changeme', 'redacted'];
/** What may precede a prefix (see `PRE` in `./clean-room`; repeated here because that file imports this one). */
const PRE = String.raw`(?:^|[^0-9A-Za-z]|\\[nrtv]|%[0-9A-Fa-f]{2})`;
const DOCS = ['docs/dev/secrets.md#swayantras-own-token-family'];

/** Every rule this file defines; marks each high confidence, class live. */
export const SWAYANTRA_TOKEN_RULE_IDS = [
  'secret.swayantra-token',
  'secret.swayantra-legacy-api-token',
  'secret.swayantra-legacy-gateway-token',
  'secret.swayantra-legacy-enrollment-token',
  'secret.swayantra-legacy-approval-link',
  'secret.swayantra-legacy-delegation-token',
  'secret.swayantra-legacy-license',
] as const;

export const SWAYANTRA_TOKEN_RULES: SecretRuleSpec[] = [
  {
    id: 'secret.swayantra-token',
    description:
      "Govern Agents' own credential family swy<kind>_ (API, MCP gateway, CLI, fleet, enrollment, approval-link, delegation and license tokens): a random base62 body, or a signed <claims>.<signature> body, followed by a 6-character base62 CRC-32 of the body. Only a value whose checksum holds is a finding.",
    // No leading \b: the checksum, not the boundary, is what keeps this precise, so a token
    // glued to a word (`TOKEN_swya_…`) is still found. The signed branch is tried first; the
    // signature is Ed25519 (86 base64url characters) plus the 6-character checksum.
    regex: String.raw`swy[a-z]_(?:eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{92}|[0-9A-Za-z]{7,1000})`,
    keywords: ['swy'],
    validate: 'swy-checksum',
    references: DOCS,
    formatVerified: true,
  },
  {
    id: 'secret.swayantra-legacy-api-token',
    description: 'Govern Agents REST API token in the form minted before the token family: swyt_<tenant slug>_<43 base64url characters> (accepted for one release).',
    regex: String.raw`${PRE}swyt_[a-z0-9][a-z0-9-]{0,127}_([0-9A-Za-z_-]{43})`,
    secretGroup: 1,
    keywords: ['swyt_'],
    entropy: 3.5,
    stopwords: LEGACY_STOPWORDS,
    references: DOCS,
    formatVerified: true,
  },
  {
    id: 'secret.swayantra-legacy-gateway-token',
    description: 'Govern Agents MCP gateway or SCIM token in the form minted before the token family: swy_<tenant slug>_<43 base64url characters> (accepted for one release).',
    regex: String.raw`${PRE}swy_[a-z0-9][a-z0-9-]{0,127}_([0-9A-Za-z_-]{43})`,
    secretGroup: 1,
    keywords: ['swy_'],
    entropy: 3.5,
    stopwords: LEGACY_STOPWORDS,
    references: DOCS,
    formatVerified: true,
  },
  {
    id: 'secret.swayantra-legacy-enrollment-token',
    description: 'Govern Agents agent enrollment token in the form minted before the token family: syet_<43 base64url characters> (accepted for one release).',
    regex: String.raw`${PRE}syet_([0-9A-Za-z_-]{43})`,
    secretGroup: 1,
    keywords: ['syet_'],
    entropy: 3.5,
    stopwords: LEGACY_STOPWORDS,
    references: DOCS,
    formatVerified: true,
  },
  {
    id: 'secret.swayantra-legacy-approval-link',
    description: 'Govern Agents approval-link token in the form minted before the token family: syal_<64 hex characters> (accepted for one release).',
    regex: String.raw`${PRE}syal_([0-9a-f]{64})`,
    secretGroup: 1,
    keywords: ['syal_'],
    entropy: 3,
    references: DOCS,
    formatVerified: true,
  },
  {
    id: 'secret.swayantra-legacy-delegation-token',
    description: 'Govern Agents delegation token in the form minted before the token family: syd1.<base64url(claims)>.<base64url(Ed25519 signature)> (accepted until its own expiry).',
    regex: String.raw`${PRE}(syd1\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{86})`,
    secretGroup: 1,
    keywords: ['syd1.'],
    stripPrefix: true,
    references: DOCS,
    formatVerified: true,
  },
  {
    id: 'secret.swayantra-legacy-license',
    description: 'Govern Agents offline license in the form minted before the token family: syl1.<base64url(claims)>.<base64url(Ed25519 signature)> (accepted until its own expiry).',
    regex: String.raw`${PRE}(syl1\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{86})`,
    secretGroup: 1,
    keywords: ['syl1.'],
    stripPrefix: true,
    references: DOCS,
    formatVerified: true,
  },
];
