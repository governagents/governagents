// Passes: the classifier and the detectors through their cedar-free subpaths.
// The lint walks `@governagents/policy/commands` into `unbash`, an allowed third-party package.
import { parseCommand } from '@governagents/policy/commands';
import { scanText } from '@governagents/policy/classify';

export const ok = () => [parseCommand('git status'), scanText('nothing here')];
