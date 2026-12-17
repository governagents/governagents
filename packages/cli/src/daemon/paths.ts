import { stateFile } from '../platform/state-dir';

/** The daemon's socket under the state folder (`~/.governagents`, or an existing `~/.swayantra`); its file name is part 4's. */
export const daemonSocketPath = (home: string): string => stateFile(home, 'run', 'governagentsd.sock');
