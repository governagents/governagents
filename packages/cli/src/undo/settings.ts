/**
 * The settings of the copies `governagents undo` restores from (`./store.ts`).
 *
 * Three places, the first that names a value wins:
 *   1. the person's own choice on this computer, `undo/settings.json` in the state folder
 *      (`governagents undo settings`): it is their disk;
 *   2. the workspace's, from the hook's local profile (`undo`);
 *   3. `UNDO_DEFAULTS` (`@governagents/connectors/hooks`).
 * A value that does not read is skipped, never an error.
 *
 * Part of the hook graph (`scripts/lint-hook-imports.mjs`).
 */
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { UNDO_DEFAULTS, undoSettingsFrom, type UndoSettings, type UndoSettingsPatch } from '@governagents/connectors/hooks';

export { isSkipName, UNDO_BOUNDS, UNDO_DEFAULTS, undoSettingsFrom, type UndoSettings, type UndoSettingsPatch } from '@governagents/connectors/hooks';

export const UNDO_DIR = 'undo';
export const UNDO_SETTINGS_FILE = 'settings.json';
export const undoDir = (stateDir: string): string => path.join(stateDir, UNDO_DIR);
export const undoSettingsFile = (stateDir: string): string => path.join(undoDir(stateDir), UNDO_SETTINGS_FILE);

/** The person's own settings on this computer; none when the file is missing or does not read. */
export function readOwnUndoSettings(stateDir: string): UndoSettingsPatch {
  try { return undoSettingsFrom(JSON.parse(readFileSync(undoSettingsFile(stateDir), 'utf8'))); } catch { return {}; }
}

export function resolveUndoSettings(stateDir: string, workspace?: UndoSettingsPatch | null): UndoSettings {
  return { ...UNDO_DEFAULTS, ...(workspace ?? {}), ...readOwnUndoSettings(stateDir) };
}
