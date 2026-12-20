/** The workspace's undo settings as the hook last fetched them (`../hook/local-profile.ts`), for the commands a person runs. */
import { readdirSync, readFileSync } from 'node:fs';
import * as path from 'node:path';
import { undoSettingsFrom, type UndoSettingsPatch } from './settings';

/** From the newest cached profile; null when this computer has none. Nothing but the settings is read from it. */
export function cachedWorkspaceUndoSettings(stateDir: string): UndoSettingsPatch | null {
  let newest: { at: number; settings: UndoSettingsPatch } | null = null;
  try {
    const dir = path.join(stateDir, 'keys');
    for (const name of readdirSync(dir)) {
      if (!/^local-profile(?:\.[a-z-]+)?\.json$/.test(name)) continue;
      try {
        const doc = JSON.parse(readFileSync(path.join(dir, name), 'utf8')) as { fetchedAt?: unknown; profile?: { undo?: unknown } };
        const at = typeof doc.fetchedAt === 'number' ? doc.fetchedAt : 0;
        if (!newest || at > newest.at) newest = { at, settings: undoSettingsFrom(doc.profile?.undo) };
      } catch { /* the next one */ }
    }
  } catch { return null; }
  return newest?.settings ?? null;
}
