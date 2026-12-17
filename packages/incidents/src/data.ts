/**
 * `@governagents/incidents/data`: the incident library's data and types with no runner,
 * for the browser (the public page) and any caller that must not reach Cedar. The package root may grow to reach
 * `./run.ts` and the `@governagents/policy` root; this entry never does (`test/replay-offline.test.ts` scans its graph).
 * The browser-safe engine is `@governagents/incidents/offline`.
 */
export { INCIDENT_IDS, INCIDENTS, incident } from './index';
export * from './types';
export * from './replay-types';
