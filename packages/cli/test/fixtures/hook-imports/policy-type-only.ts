// Fails: type-only imports count too (stricter than run time).
import type { CompiledBundle } from '@governagents/policy';

export type B = CompiledBundle;
