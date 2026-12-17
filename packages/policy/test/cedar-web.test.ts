import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import * as web from '@cedar-policy/cedar-wasm/web';
import { createCedar } from '../src/cedar-core';
import { nodeCedar } from '../src/cedar';
import { INCIDENTS } from '../../incidents/src/data';
import { replayIncidentOffline } from '../../incidents/src/offline';
import { incidentEventMapper, incidentRuntimes } from '../../incidents/src/run';

const require = createRequire(import.meta.url);
web.initSync({ module: readFileSync(join(dirname(require.resolve('@cedar-policy/cedar-wasm/nodejs')), '../web/cedar_wasm_bg.wasm')) });
const browserCedar = createCedar(web);

describe('Cedar web / Node parity', () => {
  test('default packs decide every recorded incident step identically', () => {
    for (const incident of INCIDENTS) {
      for (const runtime of incidentRuntimes(incident)) {
        const toEvent = incidentEventMapper(runtime);
        const browser = replayIncidentOffline(incident, runtime, { cedar: browserCedar, toEvent });
        const node = replayIncidentOffline(incident, runtime, { cedar: nodeCedar, toEvent });
        const decisions = (r: typeof browser) => ({
          result: r.result, stoppedStep: r.stoppedStep, stoppedBy: r.stoppedBy,
          steps: r.steps.map(({ outcome, riskIds, determining }) => ({ outcome, riskIds, determining })),
        });
        expect(decisions(browser)).toEqual(decisions(node));
      }
    }
  });

  test('two factories sharing a wasm module cannot overwrite each other\'s preparsed slots', () => {
    const another = createCedar(web);
    const source = { policyId: 'p', policySlug: 'p', version: 1, bindingId: 'b', mode: 'enforce' as const };
    const permit = browserCedar.compileBundle([{ ...source, cedar: 'permit(principal, action, resource);' }]);
    const forbid = another.compileBundle([{ ...source, cedar: 'forbid(principal, action, resource);' }]);
    expect(browserCedar.preparsedPolicySetId(permit)).not.toBe(another.preparsedPolicySetId(forbid));
    expect(browserCedar.preparsedPolicySetId(permit)).not.toBeNull();
  });
});
