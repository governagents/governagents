// Passes: the dispatcher imports the hook entry statically and everything else lazily.
import { ok } from './clean-entry';

export const run = () => ok();
export const library = () => import('../../../src/index');
