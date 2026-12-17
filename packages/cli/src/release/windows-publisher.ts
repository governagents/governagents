/**
 * The Authenticode publisher the Windows binary trusts for its own updates: `update` installs a new `swayantra.exe` only when
 * `Get-AuthenticodeSignature` reports it `Valid` and its signer certificate's subject is exactly this string.
 * `install.ps1` pins the same subject (`scripts/release/install-ps1.mjs` fills it from
 * `scripts/release/release-config.json` `windows.publisherSubject`, the pin).
 *
 * **Null for now.** No code-signing certificate exists yet, so no subject is known, and a
 * build from this tree refuses every Windows update at the Authenticode check (fail-closed, as
 * `./keys.ts` trusts no release key until one is listed). When the certificate arrives, set this to the
 * exact `SignerCertificate.Subject`, the same value as `windows.publisherSubject`;
 * `packages/cli/test/update-windows.test.ts` fails while the two differ. Printable ASCII only, with no `'`
 * (the installer carries it in a PowerShell single-quoted string).
 *
 * A certificate renewal under a new subject is a key rotation: ship a release that trusts both (this becomes a
 * list then), sign the next one with the new certificate. Tests pass their own subject and never set one here.
 */
export const WINDOWS_PUBLISHER_SUBJECT: string | null = null;
