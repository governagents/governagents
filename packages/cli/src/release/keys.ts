/**
 * The release-manifest public keys compiled into the binary, by key id, so a key can rotate. `governagents release verify`, `update`,
 * `doctor` and the npm wrapper's launcher (`scripts/release/build-npm.mjs` bundles this table
 * into it) trust exactly these keys.
 *
 * **The release key.** `srm-2026-12-a`, made offline in December 2026. The private key is created
 * offline or in an HSM/KMS (key custody, `docs/dev/release.md`) and never touches CI or this
 * repository. Until a key id is listed here, every manifest is `unknown-key` to this build, so a
 * binary built from this tree trusts no release (fail-closed), and `scripts/release/stage.mjs`
 * refuses to stage a real release whose `manifest.signingKid` (`scripts/release/release-config.json`)
 * is not in this table.
 *
 * Adding a key (two human reviewers; security-critical, assumption 14):
 *   bun scripts/release/sign-manifest.mjs pubkey <public-key.pem> --kid srm-2026-11-a
 * prints the line to add below. It reads a public key only and refuses a private one.
 *
 * Rotating: ship a release whose table lists both the old and the new key, signed with the old one;
 * sign the next release with the new key; remove the old key one release later. A binary trusts the
 * keys it was built with, so an installed binary verifies the next release only if its table already
 * names the new key. Tests pass their own table and never add a key here.
 */
import type { ReleaseKeys } from './manifest';

export const RELEASE_MANIFEST_KEYS: ReleaseKeys = Object.freeze({
  // 'srm-YYYY-MM-a': '<base64url of the 32-byte Ed25519 public key>',
  // This key was made offline in December 2026; only this public half is here.
  'srm-2026-12-a': 'R17NgqvhkmtUomcHHlLDSFZS_gEcURBJFIPSDS42TJU',
});
