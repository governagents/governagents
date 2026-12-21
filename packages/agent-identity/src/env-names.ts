/**
 * Environment variable names: `GOVERNAGENTS_*` and the earlier `SWAYANTRA_*`.
 *
 * Settings are read under their `SWAYANTRA_*` names throughout the code. A
 * process calls `applyEnvNameAliases` once, before anything else reads its
 * environment, so that either name works:
 *
 *   - `GOVERNAGENTS_X` set: `SWAYANTRA_X` takes its value (the new name wins
 *     when both are set and differ);
 *   - only `SWAYANTRA_X` set: `GOVERNAGENTS_X` takes its value, and the old
 *     name is reported once through `warn` (never a refusal).
 *
 * No dependencies, so the servers and the command line tool can share it.
 */

export const NEW_ENV_PREFIX = 'GOVERNAGENTS_';
export const OLD_ENV_PREFIX = 'SWAYANTRA_';

export interface EnvNameAliasResult {
  /** Old names that were set without their new name. */
  readonly oldNamesUsed: string[];
  /** Names set under both prefixes with different values; the new name's value was kept. */
  readonly conflicts: string[];
}

type Env = Record<string, string | undefined>;

export function applyEnvNameAliases(env: Env = process.env, warn?: (line: string) => void): EnvNameAliasResult {
  const oldNamesUsed: string[] = [];
  const conflicts: string[] = [];
  for (const key of Object.keys(env)) {
    const value = env[key];
    if (value === undefined) continue;
    if (key.startsWith(NEW_ENV_PREFIX)) {
      const oldKey = OLD_ENV_PREFIX + key.slice(NEW_ENV_PREFIX.length);
      const oldValue = env[oldKey];
      if (oldValue !== undefined && oldValue !== value) conflicts.push(key);
      env[oldKey] = value;
    } else if (key.startsWith(OLD_ENV_PREFIX)) {
      const newKey = NEW_ENV_PREFIX + key.slice(OLD_ENV_PREFIX.length);
      if (env[newKey] === undefined) {
        env[newKey] = value;
        oldNamesUsed.push(key);
      }
    }
  }
  oldNamesUsed.sort();
  conflicts.sort();
  if (warn) {
    try {
      if (oldNamesUsed.length > 0) {
        warn(`[governagents] note: ${oldNamesUsed.length} setting(s) use the earlier SWAYANTRA_ name and still work; rename them to GOVERNAGENTS_: ${oldNamesUsed.join(', ')}`);
      }
      if (conflicts.length > 0) {
        warn(`[governagents] note: set under both names with different values, the GOVERNAGENTS_ value is used: ${conflicts.join(', ')}`);
      }
    } catch {
      // A failing logger never stops start-up.
    }
  }
  return { oldNamesUsed, conflicts };
}
