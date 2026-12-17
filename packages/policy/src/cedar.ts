import * as cedar from '@cedar-policy/cedar-wasm/nodejs';
import { createCedar } from './cedar-core';

export type * from './cedar-engine';
export type { SimulationSummary, SimulationDiff } from './cedar-core';

export const nodeCedar = createCedar(cedar);
export const {
  parsePolicySet, statementEffects, compileBundle, evaluate, resolveOutcome,
  preparsedPolicySetId, simulate, diffSimulation, cedarVersion,
} = nodeCedar;
