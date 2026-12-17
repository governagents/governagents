// Fails: the dispatcher statically imports the CLI library (and so Cedar) beside the hook entry.
import { ok } from './clean-entry';
import { STARTER_PACKS } from '../../../src/index';

export const run = () => [ok(), STARTER_PACKS];
