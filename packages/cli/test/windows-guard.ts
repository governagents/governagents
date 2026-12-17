/**
 * Windows-only suites cannot pass by not running ("Rules every W step follows"). The fail-not-skip guard
 * `dbTestsEnabled()` (`packages/tenant/src/test-utils.ts`) applies to the
 * database; this is its Windows form.
 *
 *   - `windowsTestsEnabled()` is true on a Windows host. On any other host it
 *     is false, so the suite is skipped, unless `EXPECT_WINDOWS_SUITES=1` is
 *     set, which is the Windows CI job's promise that these suites run there:
 *     then it throws, so a job that is not on Windows fails instead of passing
 *     with nothing run.
 *   - `describeWindows(name, fn)` is `describe` on Windows and `describe.skip`
 *     elsewhere. When the suite runs it writes a marker file named after it
 *     into `WINDOWS_SUITE_MARKERS` (default `packages/cli/dist/windows-suite-markers`).
 *     The Windows job lists the suites it expects, counts the markers and
 *     fails when fewer ran (`.github/workflows/ci.yml`, job `windows`).
 */
import { beforeAll, describe } from 'bun:test';
import { mkdirSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';

/** Where the markers go; the Windows job sets `WINDOWS_SUITE_MARKERS` to a directory of its own. */
export function windowsMarkerDir(env: Readonly<Record<string, string | undefined>> = process.env): string {
  return env.WINDOWS_SUITE_MARKERS || path.resolve(import.meta.dir, '..', 'dist', 'windows-suite-markers');
}

/** Whether the Windows-only suites run here; throws when they were promised (`EXPECT_WINDOWS_SUITES=1`) on another host. */
export function windowsTestsEnabled(platform: string = process.platform, env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  if (platform === 'win32') return true;
  if (env.EXPECT_WINDOWS_SUITES === '1') {
    throw new Error(`EXPECT_WINDOWS_SUITES=1 is set on ${platform}: the Windows-only suites run on a Windows host only (the CI job "windows" on windows-latest), so this run would pass without them`);
  }
  return false;
}

/** The marker file name for a suite: its name with every other character as `-`. */
export function markerName(suite: string): string {
  return `${suite.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '')}.ran`;
}

/** Write the marker that says `suite` ran. */
export function writeSuiteMarker(suite: string, dir: string = windowsMarkerDir()): string {
  mkdirSync(dir, { recursive: true });
  const file = path.join(dir, markerName(suite));
  writeFileSync(file, `${new Date().toISOString()}\n`);
  return file;
}

/** `describe` on Windows (with its marker written when it runs), `describe.skip` elsewhere. */
export function describeWindows(name: string, fn: () => void): void {
  if (!windowsTestsEnabled()) {
    describe.skip(name, fn);
    return;
  }
  describe(name, () => {
    beforeAll(() => { writeSuiteMarker(name); });
    fn();
  });
}
