# Security

Please do not report a security problem in a public issue.

Open the **Security** tab of this repository and choose **Report a vulnerability**. Only you and the maintainers can read the report. Tell us what you found, how to reproduce it and which version or commit you used.

Fixes go into the newest version.

## How we protect what you install

- **Every release is signed.** The npm package carries a list of the programs in the release, each with its fingerprint (SHA-256). That list is signed with a key that stays with a maintainer, away from GitHub and the build machines.
- **It checks before it runs.** The launcher compares the program for your computer with the signed list, using a public key built into it, and refuses one that does not match. `governagents update` checks the signature the same way.
- **Nothing runs when you install it.** The npm packages have no install scripts.
- **Dependencies are pinned and checked.** Exact versions are in the lockfile, and they are checked against a public list of known weaknesses before a change goes in. The proxy image is built from that lockfile, runs without administrator rights and holds only what the proxy needs.

Two things to know. The macOS and Windows programs are not yet signed with an Apple or Microsoft certificate, so a company that allows only signed programs will block them. The npm packages do not yet show npm's own provenance mark.
