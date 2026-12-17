// Passes: Node built-ins, Bun, an allowed subpath and a local file.
import { readFileSync } from 'node:fs';
import * as path from 'path';
import { TOOL_FAMILIES } from '@governagents/policy/contract';
import { helper } from './clean-helper';

export const ok = () => [readFileSync, path.join, TOOL_FAMILIES, helper];
export const lazyJson = () => import('./clean-data.json');
