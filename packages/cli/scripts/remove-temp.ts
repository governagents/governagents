/**
 * Remove a temporary folder. Windows can hold a just-exited program's file for a moment (EBUSY, CI run 45354244941), so
 * it is retried, and a folder that stays is a warning: cleaning up never decides a measurement. A module of its own, so
 * its test does not load a whole benchmark into the package's coverage (CI run 45613332433).
 */
import { rmSync } from 'node:fs';

export function removeTemp(dir: string, deps: { rm?: (d: string) => void; sleep?: (ms: number) => void } = {}): boolean {
  const rm = deps.rm ?? ((d: string) => rmSync(d, { recursive: true, force: true }));
  const sleep = deps.sleep ?? ((ms: number) => Bun.sleepSync(ms));
  for (let attempt = 1; ; attempt++) {
    try {
      rm(dir);
      return true;
    } catch (err) {
      if (attempt >= 10) {
        process.stderr.write(`the temporary folder ${dir} was left behind (${err instanceof Error ? err.message : String(err)})\n`);
        return false;
      }
      sleep(100);
    }
  }
}
