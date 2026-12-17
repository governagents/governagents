/**
 * The Windows managed install's deployment payloads: the scripts an Intune Win32 app or a Group Policy computer startup script runs, and the
 * admin's README. `governagents install --managed --print-mdm --os windows --out <dir>` writes them into a package folder
 * with the signed `governagents-windows-x64.exe` (and the fleet-token file only when the admin passes one), and embeds the
 * release pin: the binary's SHA-256 and the Authenticode publisher the build pins. `GET
 * /fleet/mdm-payloads` (`fleetMdmPayloads` with `windows`) offers the same four files for the workspace, never with a
 * token and without a pin, because the console holds no binary to vouch for: those copies stop at their first check
 * and say to build the package with the CLI.
 *
 *   windows.install-ps1     Install-GovernAgents.ps1: runs as SYSTEM; checks `Get-AuthenticodeSignature` on the packaged
 *                           binary (`Valid`, the pinned publisher) and then its SHA-256 against the embedded value, as
 *                           the install.ps1 does; only then runs `install --managed --url … --tenant …`, with
 *                           `--fleet-token-file` when the token file is in the folder. Nothing in the folder runs
 *                           before the signature check passes, and the token is never on a command line.
 *   windows.detect-ps1      Detect-GovernAgents.ps1, an Intune custom detection script: exit 0 with a line on stdout when
 *                           `<ProgramFiles>\GovernAgents\governagents.exe` is the pinned binary, signed by the pinned
 *                           publisher; exit 1 with nothing on stdout otherwise.
 *   windows.uninstall-ps1   Uninstall-GovernAgents.ps1: the installed binary's `uninstall --managed`, after its signature check.
 *   windows.readme          README.md for the admin: Intune (Win32 app; Microsoft's Win32 Content Prep Tool wraps the
 *                           folder, Govern Agents does not ship it), Group Policy (a computer startup script; Group Policy
 *                           Software Installation needs an MSI, which is not built), the fleet token and its limits.
 *
 * Every value that lands in a PowerShell single-quoted string is checked against a pattern without a quote character,
 * and every script is printable ASCII (Windows PowerShell 5.1 reads a file without a byte-order mark as ANSI).
 *
 * Pure: no I/O (`pnpm lint:oss`).
 */
import { WINDOWS_MDM_PAYLOAD_IDS, type MdmPayload } from './managed-mdm';

export const WINDOWS_DEPLOYMENT_PAYLOAD_IDS = WINDOWS_MDM_PAYLOAD_IDS;
export type WindowsDeploymentPayloadId = (typeof WINDOWS_DEPLOYMENT_PAYLOAD_IDS)[number];
/** The binary's name in the package folder (the release artefact). */
export const WINDOWS_PACKAGE_EXE = 'governagents-windows-x64.exe';
/** The fleet-token file's name in the package folder: present only when the admin passed one. */
export const WINDOWS_PACKAGE_TOKEN = 'fleet-token';
export const WINDOWS_DEPLOYMENT_FILES: Readonly<Record<WindowsDeploymentPayloadId, string>> = Object.freeze({
  'windows.install-ps1': 'Install-GovernAgents.ps1',
  'windows.detect-ps1': 'Detect-GovernAgents.ps1',
  'windows.uninstall-ps1': 'Uninstall-GovernAgents.ps1',
  'windows.readme': 'README.md',
});

/** What the package build pins: the signed binary's SHA-256, the publisher its Authenticode signature must carry, its version. */
export interface WindowsReleasePin {
  sha256: string;
  publisher: string;
  version: string | null;
}

export interface WindowsDeploymentOptions {
  tenantSlug: string;
  /** The `--url` origin the installer enrolls through. */
  url: string;
  /** Null (the console): the scripts carry no pin and stop at their first check. */
  release?: WindowsReleasePin | null;
}

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
/** Printable ASCII without `'` (the rule for the pinned publisher in install.ps1). */
export const WINDOWS_PUBLISHER_RULE = /^[\x20-\x26\x28-\x7e]{3,400}$/;
const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/;
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

/** The `--url` the scripts pass: an https origin (plain http only to a loopback host), or the reason it is not one. */
export function deploymentUrl(url: string): { ok: true; origin: string } | { ok: false; reason: string } {
  let u: URL;
  try { u = new URL(url); } catch { return { ok: false, reason: `${url} is not a URL` }; }
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && LOOPBACK.has(u.hostname))) return { ok: false, reason: 'the url must be https (plain http only to localhost)' };
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return { ok: false, reason: 'the url must be an origin only' };
  if (!/^[\x21-\x26\x28-\x7e]+$/.test(u.origin)) return { ok: false, reason: 'the url holds a character the script cannot carry' };
  return { ok: true, origin: u.origin };
}

/** Why a release pin cannot go into the scripts, or null. */
export function releasePinProblem(p: WindowsReleasePin): string | null {
  if (!SHA256_RE.test(p.sha256)) return 'the SHA-256 must be 64 lowercase hex characters';
  if (!WINDOWS_PUBLISHER_RULE.test(p.publisher) || p.publisher.trim() !== p.publisher) return 'the publisher subject must be 3 to 400 printable ASCII characters with no single quote or outer spaces';
  if (p.version !== null && !VERSION_RE.test(p.version)) return 'the version holds a character the script cannot carry';
  return null;
}

const header = (title: string, o: { slug: string; origin: string; pin: WindowsReleasePin | null }) => [
  `# ${title}`,
  `# Govern Agents managed install for Windows, for the ${o.slug} workspace at ${o.origin}.`,
  o.pin
    ? `# Built by governagents install --managed --print-mdm --os windows --out: it pins governagents-windows-x64.exe ${o.pin.version ?? '(version not read)'} by its SHA-256 and its Authenticode publisher.`
    : '# Downloaded from the console (GET /fleet/mdm-payloads): it carries no release pin, so it stops at its first check. Build the package with',
  ...(o.pin ? [] : ['#   governagents install --managed --print-mdm --os windows --out <folder> --url <url> --tenant <slug> --binary <governagents-windows-x64.exe>', '# which embeds the signed binary\'s SHA-256 and publisher.']),
];

const STRICT = ['Microsoft.PowerShell.Core\\Set-StrictMode -Version 1.0', "$ErrorActionPreference = 'Stop'", "$ProgressPreference = 'SilentlyContinue'"];
const PIN_LINES = (pin: WindowsReleasePin | null) => [`$Expected = '${pin?.sha256 ?? ''}'`, `$Publisher = '${pin?.publisher ?? ''}'`, `$Version = '${pin?.version ?? ''}'`];
const NO_PIN = "if ($Expected -notmatch '^[0-9a-f]{64}$' -or $Publisher -eq '') { Fail 'this script carries no release pin (the console cannot vouch for a binary): build the package with governagents install --managed --print-mdm --os windows --out <folder>, which embeds the signed binary''s SHA-256 and publisher' }";
const ELEVATED = [
  '$identity = [Security.Principal.WindowsIdentity]::GetCurrent()',
  '$principal = Microsoft.PowerShell.Utility\\New-Object Security.Principal.WindowsPrincipal($identity)',
  "if (-not ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))) { Fail 'run this as SYSTEM (Intune: install behaviour System; Group Policy: a computer startup script) or from an elevated PowerShell' }",
];
/** `<ProgramFiles>` for a 64-bit process; a 32-bit host (Intune's default for scripts can be either) reads the native one. */
const PROGRAM_FILES = [
  'if ([Environment]::Is64BitProcess) { $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) } else { $programFiles = $env:ProgramW6432 }',
  "if (-not $programFiles) { Fail 'cannot find the Program Files folder' }",
  "$installed = Microsoft.PowerShell.Management\\Join-Path (Microsoft.PowerShell.Management\\Join-Path $programFiles 'GovernAgents') 'governagents.exe'",
];
const SIGNED = (file: string) => [
  `$signature = Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath ${file}`,
  `if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) { Fail "the binary's Authenticode signature is $($signature.Status), not Valid; nothing was run" }`,
  'if ($null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Subject -cne $Publisher) { Fail "the binary is not signed by $Publisher; nothing was run" }',
];

function installScript(o: { slug: string; origin: string; pin: WindowsReleasePin | null }): string {
  return [
    ...header('Install-GovernAgents.ps1', o),
    '#',
    '# Run as SYSTEM by an Intune Win32 app (install behaviour System) or a Group Policy computer startup script, from the',
    '# package folder. In order, stopping at the first failure; nothing in this folder runs before step 3 passes:',
    '#   1. it runs as SYSTEM or an elevated administrator;',
    '#   2. governagents-windows-x64.exe is next to this script;',
    '#   3. its Authenticode signature is Valid and signed by the pinned publisher (Get-AuthenticodeSignature);',
    '#   4. its SHA-256 is the one embedded below when the package was built;',
    '#   5. it runs governagents-windows-x64.exe install --managed --url <url> --tenant <slug>, with --fleet-token-file when',
    '#      a fleet-token file is in this folder (the token is never on a command line, which Intune and Group Policy log).',
    '# Exit code: the installer\'s (0 done, 1 failed); 1 when a check here fails.',
    ...STRICT,
    ...PIN_LINES(o.pin),
    `$Url = '${o.origin}'`,
    `$Tenant = '${o.slug}'`,
    'function Fail([string]$Message) { [Console]::Error.WriteLine("Install-GovernAgents: $Message"); exit 1 }',
    NO_PIN,
    ...ELEVATED,
    `$exe = Microsoft.PowerShell.Management\\Join-Path $PSScriptRoot '${WINDOWS_PACKAGE_EXE}'`,
    `if (-not (Microsoft.PowerShell.Management\\Test-Path -LiteralPath $exe -PathType Leaf)) { Fail "${WINDOWS_PACKAGE_EXE} is not next to this script ($PSScriptRoot)" }`,
    ...SIGNED('$exe'),
    '$actual = (Microsoft.PowerShell.Utility\\Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()',
    'if ($actual -cne $Expected) { Fail "the binary\'s SHA-256 is $actual, this package expects $Expected; nothing was run" }',
    "$arguments = @('install', '--managed', '--url', $Url, '--tenant', $Tenant)",
    `$token = Microsoft.PowerShell.Management\\Join-Path $PSScriptRoot '${WINDOWS_PACKAGE_TOKEN}'`,
    "if (Microsoft.PowerShell.Management\\Test-Path -LiteralPath $token -PathType Leaf) { $arguments += @('--fleet-token-file', $token) }",
    '& $exe @arguments',
    'exit $LASTEXITCODE',
    '',
  ].join('\n');
}

function detectScript(o: { slug: string; origin: string; pin: WindowsReleasePin | null }): string {
  return [
    ...header('Detect-GovernAgents.ps1', o),
    '#',
    '# An Intune detection rule (custom script). It prints one line and exits 0 when <ProgramFiles>\\GovernAgents\\governagents.exe',
    '# is the binary this package installs (its SHA-256) and is signed by the pinned publisher; otherwise it prints',
    '# nothing on stdout and exits 1, so Intune installs the package.',
    ...STRICT,
    ...PIN_LINES(o.pin),
    'function Fail([string]$Message) { [Console]::Error.WriteLine("Detect-GovernAgents: $Message"); exit 1 }',
    'try {',
    `  ${NO_PIN}`,
    ...PROGRAM_FILES.map((l) => `  ${l}`),
    "  if (-not (Microsoft.PowerShell.Management\\Test-Path -LiteralPath $installed -PathType Leaf)) { Fail 'not installed' }",
    ...SIGNED('$installed').map((l) => `  ${l}`),
    '  $actual = (Microsoft.PowerShell.Utility\\Get-FileHash -Algorithm SHA256 -LiteralPath $installed).Hash.ToLowerInvariant()',
    "  if ($actual -cne $Expected) { Fail 'another version is installed' }",
    '} catch { Fail $_.Exception.Message }',
    'Microsoft.PowerShell.Utility\\Write-Output "Govern Agents $Version is installed"',
    'exit 0',
    '',
  ].join('\n');
}

function uninstallScript(o: { slug: string; origin: string; pin: WindowsReleasePin | null }): string {
  return [
    ...header('Uninstall-GovernAgents.ps1', o),
    '#',
    '# Run as SYSTEM (Intune: the Win32 app\'s uninstall command). It runs the installed binary\'s uninstall --managed,',
    '# after checking that binary\'s Authenticode signature: the service template, the sign-in task, the machine config,',
    '# keys and fleet token, and the binary go (a file in use at the next restart); the quarantine folder stays.',
    ...STRICT,
    ...PIN_LINES(o.pin),
    'function Fail([string]$Message) { [Console]::Error.WriteLine("Uninstall-GovernAgents: $Message"); exit 1 }',
    NO_PIN,
    ...ELEVATED,
    ...PROGRAM_FILES,
    "if (-not (Microsoft.PowerShell.Management\\Test-Path -LiteralPath $installed -PathType Leaf)) { Microsoft.PowerShell.Utility\\Write-Output 'Govern Agents is not installed'; exit 0 }",
    ...SIGNED('$installed'),
    '& $installed uninstall --managed',
    'exit $LASTEXITCODE',
    '',
  ].join('\n');
}

function readme(o: { slug: string; origin: string; pin: WindowsReleasePin | null }): string {
  return [
    `# Govern Agents managed install for Windows: the ${o.slug} workspace`,
    '',
    o.pin
      ? `This folder deploys governagents-windows-x64.exe ${o.pin.version ?? ''} (SHA-256 ${o.pin.sha256}, signed by ${o.pin.publisher}) to Windows 11 x64 and Windows Server 2022 machines, enrolled in the ${o.slug} workspace at ${o.origin}.`.replace('  ', ' ')
      : `These files came from the console. They carry no release pin, so the scripts stop at their first check: build the package folder with \`governagents install --managed --print-mdm --os windows --out <folder> --url ${o.origin} --tenant ${o.slug} --binary <governagents-windows-x64.exe> [--fleet-token-file <file>]\`, which copies the signed binary in and embeds its SHA-256 and publisher.`,
    '',
    '## What it does',
    '',
    '`Install-GovernAgents.ps1` runs as SYSTEM. It checks the Authenticode signature of `governagents-windows-x64.exe` (Valid, the pinned publisher) and then its SHA-256; only then does it run `install --managed`, which:',
    '',
    '- puts the binary in `<ProgramFiles>\\GovernAgents\\` (full control for SYSTEM, Administrators and TrustedInstaller; read and execute for Users);',
    '- writes the machine configuration, one agent key per account and runtime, and the fleet token under `<ProgramData>\\GovernAgents\\`, with DACLs a standard user cannot change (a folder a user created there first is renamed aside and reported, never deleted; a junction there is removed, never followed);',
    '- enrolls one agent per account with a user profile (local, Active Directory and Entra ID users; not service or system accounts), sending the account name and git email once, never the SID;',
    '- registers `governagentsd` as a per-user service, and the sign-in task `\\GovernAgents\\EnrollNewAccounts`, which enrolls accounts that sign in later.',
    '',
    'Each developer then runs `governagents init` once to become the owner of their agents. A user who was signed in while the package installed has no `governagentsd` instance until they sign out and in once; until then the credential helpers are refused, and `governagents doctor` says so.',
    '',
    'This build does not write the runtimes\' managed settings (Claude Code, Cursor, Codex, Copilot CLI) or the VS Code plugin policies on Windows yet, and claims no runtime tier on Windows until the guarantee matrix measures it there.',
    '',
    '## Intune',
    '',
    '1. Wrap this folder with Microsoft\'s Win32 Content Prep Tool (`IntuneWinAppUtil.exe`; Govern Agents does not ship it), with `Install-GovernAgents.ps1` as the setup file.',
    '2. Add it as a Windows app (Win32): install command `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Install-GovernAgents.ps1`, uninstall command `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Uninstall-GovernAgents.ps1`, install behaviour **System**.',
    '3. Requirements: Windows 11 x64, or Windows Server 2022 (x64 only).',
    '4. Detection: a custom script, `Detect-GovernAgents.ps1`.',
    '',
    '## Group Policy',
    '',
    'Deploy as a computer startup script that runs `powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\\\<server>\\<share>\\GovernAgents\\Install-GovernAgents.ps1`. Keep the folder on a share that only the target computer accounts can read and only administrators can write, **never in SYSVOL**, which every domain user can read: the fleet-token file would be readable by everyone. Group Policy Software Installation needs an MSI, which SwaYantra does not build.',
    '',
    '## The fleet token',
    '',
    '- Create a fleet token for this deployment (the console, Machines), with a cap and an expiry that cover every account it will enroll, including accounts that sign in later: each account enrolled uses one.',
    '- The token goes into this folder as the file `fleet-token` only when you pass `--fleet-token-file` while building it; the console download never has one. A later package version without it keeps using the stored token.',
    '- The installer stores it in `<ProgramData>\\GovernAgents\\fleet-token` for SYSTEM and Administrators only. It is never printed, logged or put on a command line.',
    '- Once the token expires or is revoked, the sign-in task stops enrolling new accounts and `governagents doctor` on those accounts says why; a new package version carries a new token.',
    '',
    '## Local administrators',
    '',
    'A local administrator can remove a managed install. Withhold admin rights from the accounts it covers.',
    '',
  ].join('\n');
}

/** The four Windows deployment files as MDM payloads. Throws on a value a script cannot carry. */
export function windowsDeploymentPayloads(o: WindowsDeploymentOptions): MdmPayload[] {
  if (!SLUG_RE.test(o.tenantSlug)) throw new Error('windows deployment: the workspace slug is not a slug');
  const url = deploymentUrl(o.url);
  if (!url.ok) throw new Error(`windows deployment: ${url.reason}`);
  const pin = o.release ?? null;
  if (pin) { const p = releasePinProblem(pin); if (p) throw new Error(`windows deployment: ${p}`); }
  const x = { slug: o.tenantSlug, origin: url.origin, pin };
  const sources = Object.freeze([
    'https://learn.microsoft.com/mem/intune/apps/apps-win32-app-management (Win32 app management: the Content Prep Tool, install behaviour System, custom detection scripts; read 2026-10-20)',
    'https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-authenticodesignature (Get-AuthenticodeSignature; read 2026-10-20)',
  ]);
  const pinText = pin ? `It pins governagents-windows-x64.exe ${pin.version ?? ''} by SHA-256 ${pin.sha256} and the publisher ${pin.publisher}.`.replace('  ', ' ') : 'This copy carries no release pin (the console has no binary to vouch for), so it stops at its first check: build the package with governagents install --managed --print-mdm --os windows --out <folder>.';
  const one = (id: WindowsDeploymentPayloadId, format: MdmPayload['format'], content: string, description: string): MdmPayload => ({
    id, runtime: 'swayantra', os: 'windows', format, filename: WINDOWS_DEPLOYMENT_FILES[id], mediaType: 'text/plain',
    target: { path: `<package folder>\\${WINDOWS_DEPLOYMENT_FILES[id]}` }, content, description, sources,
  });
  return [
    one('windows.install-ps1', 'powershell', installScript(x), `The install script of the Windows managed install for ${o.tenantSlug}: run as SYSTEM by an Intune Win32 app or a Group Policy computer startup script, it checks the packaged binary's Authenticode signature and SHA-256 before anything runs, then runs governagents install --managed with the fleet-token file when the folder has one. ${pinText}`),
    one('windows.detect-ps1', 'powershell', detectScript(x), `An Intune custom detection script: exit 0 with one line when <ProgramFiles>\\GovernAgents\\governagents.exe is the pinned binary, signed by the pinned publisher. ${pin ? '' : 'Without a pin it never detects.'}`.trim()),
    one('windows.uninstall-ps1', 'powershell', uninstallScript(x), 'The uninstall script: the installed binary\'s uninstall --managed (the service, the sign-in task, the machine config, keys and fleet token, the binary; the quarantine folder stays).'),
    one('windows.readme', 'markdown', readme(x), 'For the admin: how to deploy the folder through Intune (a Win32 app) or Group Policy (a computer startup script, never from SYSVOL), and the fleet token\'s cap, expiry and limits.'),
  ].map((p) => { if (!/^[\x09\x0a\x0d\x20-\x7e]*$/.test(p.content)) throw new Error(`windows deployment: ${p.filename} is not printable ASCII`); return p; });
}
