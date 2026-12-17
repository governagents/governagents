/**
 * The Windows managed locations: where each
 * runtime reads its machine-wide settings on Windows, built from the known folders (`FOLDERID_ProgramFiles`,
 * `FOLDERID_ProgramData`), never from the environment, out of `capabilities.json` `windowsManaged` (the vendors'
 * documented starting points, which the Windows capture confirms; the capture wins on any difference):
 *
 *   Claude Code   <ProgramFiles>\ClaudeCode\managed-settings.json            read (the organization's own file)
 *                 <ProgramFiles>\ClaudeCode\managed-settings.d\50-governagents.json   written (the drop-in)
 *                 HKLM and HKCU \SOFTWARE\Policies\ClaudeCode, value Settings      read (the policy registry key)
 *   Cursor        <ProgramData>\Cursor\hooks.json                             written
 *   Codex         <ProgramData>\OpenAI\Codex\requirements.toml                 written
 *   Copilot CLI   <ProgramData>\GitHub\Copilot\policy.d\governagents.json         written
 *                 <ProgramFiles>\GitHubCopilot\managed-settings.json           not written
 *
 * `windowsManagedTable` is the Windows path table (`./windows-table.ts`) with every `system` entry of these runtimes
 * replaced by the recorded location under this machine's known folders, and the ones the record does not name taken
 * out: a runtime with no recorded location has no managed file on Windows (Codex then gets the user install, T5).
 *
 * Not in the hook graph (it reads `@governagents/connectors`). Pure. Open source (`packages/cli`).
 */
import * as nodePath from 'node:path';
import { CAPABILITIES, windowsManagedFor, type CapabilitiesFile, type WindowsManagedLocation } from '@governagents/connectors';
import type { ConfigFileLocation, PlatformTable } from './index';
import { WINDOWS } from './windows-table';

const W = nodePath.win32;

/** The runtimes whose managed settings the Windows managed install writes (VS Code's policies are the registry's). */
export const WINDOWS_MANAGED_TABLE_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli'] as const;
export type WindowsManagedTableRuntime = (typeof WINDOWS_MANAGED_TABLE_RUNTIMES)[number];

/** This machine's known folders (`FOLDERID_ProgramFiles`, `FOLDERID_ProgramData`). */
export interface WindowsKnownRoots {
  programFiles: string;
  programData: string;
}

export type WindowsManagedFileLocation = Extract<WindowsManagedLocation, { kind: 'file' }>;
export type WindowsManagedRegistryLocation = Extract<WindowsManagedLocation, { kind: 'registry' }>;

/** A recorded file location as an absolute path under this machine's known folder. */
export function windowsManagedFilePath(loc: Pick<WindowsManagedFileLocation, 'folder' | 'path'>, roots: WindowsKnownRoots): string {
  const root = loc.folder === 'ProgramFiles' ? roots.programFiles : roots.programData;
  if (!W.isAbsolute(root)) throw new Error(`the ${loc.folder} known folder is not an absolute path (${JSON.stringify(root)})`);
  const p = W.join(root, loc.path);
  // The record's path is relative and has no `..` (validated), so the join stays under the known folder.
  return p;
}

/** The known folder a recorded file location is under. */
export const knownRootOf = (loc: Pick<WindowsManagedFileLocation, 'folder'>, roots: WindowsKnownRoots): string => (loc.folder === 'ProgramFiles' ? roots.programFiles : roots.programData);

/** A runtime's recorded file locations (none when `capabilities.json` records no `windowsManaged` for it). */
export function windowsManagedFiles(runtime: string, record: CapabilitiesFile = CAPABILITIES): WindowsManagedFileLocation[] {
  const r = windowsManagedFor(runtime as never, record);
  return (r?.locations ?? []).filter((l): l is WindowsManagedFileLocation => l.kind === 'file');
}

/** A runtime's recorded registry locations. */
export function windowsManagedRegistry(runtime: string, record: CapabilitiesFile = CAPABILITIES): WindowsManagedRegistryLocation[] {
  const r = windowsManagedFor(runtime as never, record);
  return (r?.locations ?? []).filter((l): l is WindowsManagedRegistryLocation => l.kind === 'registry');
}

/** The recorded file location for `id`, as an absolute path on this machine, or null when none is recorded. */
export function windowsManagedPath(id: string, roots: WindowsKnownRoots, record: CapabilitiesFile = CAPABILITIES): string | null {
  for (const runtime of WINDOWS_MANAGED_TABLE_RUNTIMES) {
    const loc = windowsManagedFiles(runtime, record).find((l) => l.id === id);
    if (loc) return windowsManagedFilePath(loc, roots);
  }
  return null;
}

/** The ids of the static Windows table's `system` entries that belong to the managed runtimes (replaced or dropped below). */
function managedIdsOf(t: PlatformTable): string[] {
  return Object.entries(t.configFiles).filter(([id, l]) => l.scope === 'system' && WINDOWS_MANAGED_TABLE_RUNTIMES.some((r) => id.startsWith(`${r}.`) || (r === 'copilot-cli' && id.startsWith('copilot.')))).map(([id]) => id);
}

/**
 * The Windows table with the managed runtimes' `system` entries built from this machine's known folders and the
 * record (`capabilities.json` `windowsManaged`); an entry the record does not name is dropped. Pure.
 */
export function windowsManagedTable(roots: WindowsKnownRoots, record: CapabilitiesFile = CAPABILITIES, base: PlatformTable = WINDOWS): PlatformTable {
  const files: Record<string, ConfigFileLocation> = { ...base.configFiles };
  for (const id of managedIdsOf(base)) delete files[id];
  for (const runtime of WINDOWS_MANAGED_TABLE_RUNTIMES) {
    for (const loc of windowsManagedFiles(runtime, record)) {
      files[loc.id] = Object.freeze({ scope: 'system' as const, path: windowsManagedFilePath(loc, roots), source: `${loc.source}; confirmed by the Windows capture on the managed Windows VM (live)` });
    }
  }
  return Object.freeze({ ...base, configFiles: Object.freeze(files) });
}
