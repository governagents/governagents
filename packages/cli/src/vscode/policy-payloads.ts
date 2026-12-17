/**
 * linuxPolicyJson(values)                our keys for `/etc/vscode/policy.json`, a flat object keyed by policy name.
 *                                          On Linux the root installer merges them into that file itself
 *                                          (`../writers/managed/vscode.ts`), keeping every other key.
 *   macosProfile(values, { tenantSlug })   a `.mobileconfig` with a `com.microsoft.VSCode` payload whose identifiers stay
 *                                          the same per tenant, so a redeploy replaces the profile. The admin's MDM
 *                                          installs it; the installer writes no profile.
 *   The builders live in `@governagents/connectors` (`vscode-policy-payloads.ts`), because `GET /fleet/mdm-payloads` serves
 * the same payloads with the tenant's current options and the API cannot import this package; the CLI's
 * `--print-mdm` (`../managed/mdm.ts`) and the managed VS Code writer use them from here. Names, value types and
 * minimum versions come from `capabilities.json` `copilot-vscode` `enterprisePolicies`, and the per-OS encoding
 * of each type from its locations' `valueEncoding`, never from code.
 *
 * Tier: nothing here claims one. VS Code is T5 until the plugin leg measures the shipped plugin with these payloads
 * installed (a Linux machine with `/etc/vscode/policy.json`, a macOS one with the profile installed by hand).
 *
 * Open source (`packages/cli`): no network, no tenant or database code.
 */
export {
  linuxPolicyJson,
  macosProfile,
  windowsRegistry,
  vscodeMdmPayloads,
  vscodeProfileIdentifier,
  VSCODE_MDM_REDEPLOY,
  VSCODE_REGISTRY_HIVE,
  type VscodeLinuxPolicyJson,
  type VscodeMacosProfile,
  type VscodeMdmOptions,
  type VscodeMdmSummary,
  type VscodePayloadValues,
  type VscodePayloadWithheld,
  type VscodeRegistryValue,
  type VscodeWindowsRegistry,
} from '@governagents/connectors';
