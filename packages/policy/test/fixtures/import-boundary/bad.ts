// Fixture for test/import-boundary.test.ts: every import here must be reported. Never imported or run.
export * from '../../../src/cedar';
export * from './missing';
const name = 'x';
export const lazy = () => import(name);
