/**
 * Side-effect entry: import it first in a server's entry file, before any
 * module that reads `process.env`, so both `GOVERNAGENTS_*` and `SWAYANTRA_*`
 * names work (see `env-names.ts`).
 */
import { applyEnvNameAliases } from './env-names';

applyEnvNameAliases(process.env, (line) => console.warn(line));
