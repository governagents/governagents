/**
 * `runtime-versions`: each installed runtime's
 * version, from its own `--version` (each writer's `detect()`), against what Govern Agents relies on:
 *
 *   - Claude Code before v2.1.295 ignores `onFailure: "block"`, so a hook that cannot start, crashes
 *     or times out lets the call through (the hook fails open there): `warn`;
 *   - a version the capabilities record (`packages/connectors/src/capabilities.json`) has no
 *     entry for: `warn`, since what that version does with a deny, an ask and a hook failure has not
 *     been measured, and behaviour is claimed only for a version that was observed;
 *   - a version that cannot be read: `warn`;
 *   - a runtime that is not installed: no finding.
 */
import { CAPABILITIES, capabilitiesFor, compareRuntimeVersions, type CapabilityRuntime } from '@governagents/connectors';
import { WRITER_LABELS } from '../../writers/index';
import type { DoctorCheck, DoctorFinding } from '../types';

const LABEL = WRITER_LABELS;

/** The versions the capabilities record has for a runtime, oldest first. */
export function recordedVersions(runtime: CapabilityRuntime): string[] {
  return Object.keys(CAPABILITIES.runtimes[runtime]?.versions ?? {}).sort(compareRuntimeVersions);
}

export const runtimeVersions: DoctorCheck = {
  id: 'runtime-versions',
  title: 'each runtime\'s version honours the fail-closed setting and has been measured',
  network: 'none',
  step: '5.6a',
  async run(ctx) {
    const out: DoctorFinding[] = [];
    for (const runtime of ctx.writerRuntimes) {
      const d = await ctx.detect(runtime);
      if (!d.installed) continue;
      const label = LABEL[runtime];
      const where = d.binaries[0]?.path;
      if (!d.version) {
        out.push({ status: 'warn', runtime, message: `${label} is installed${where ? ` (${where})` : ''}, but its version could not be read, so whether it honours the fail-closed setting is unknown`, fix: `update ${label}, and check that \`${d.binaries[0]?.name ?? ctx.platform.runtimes[runtime]?.binaries[0] ?? runtime} --version\` works` });
        continue;
      }
      if (d.failClosedSupported === false) {
        out.push({ status: 'warn', runtime, message: d.warnings[0] ?? `${label} ${d.version} does not honour the fail-closed setting: the hook fails open there`, fix: `update ${label}` });
      }
      const recorded = recordedVersions(runtime);
      if (!capabilitiesFor(runtime, d.version)) {
        out.push({ status: 'warn', runtime, message: `${label} ${d.version}: how this version handles a deny and a hook failure has not been measured (the capabilities record has ${recorded.join(', ') || 'no version'})`, fix: 'nothing to do on this machine; Govern Agents measures new runtime versions in its harness, and guarantees are claimed only for measured ones' });
      } else if (d.failClosedSupported !== false) {
        out.push({ status: 'ok', runtime, message: `${label} ${d.version}${where ? ` (${where})` : ''}: in the capabilities record${d.failClosedSupported ? ', honours the fail-closed setting' : ''}` });
      }
    }
    return out;
  },
};
