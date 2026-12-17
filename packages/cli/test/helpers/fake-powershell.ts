/**
 * A stand-in for Windows PowerShell in the Windows-job deadline test
 * (`../notify-windows.test.ts`): compiled with `bun build --compile` into a
 * folder of its own, it records how it was started (`argv.json` next to
 * itself), sleeps for 5 s and then writes `done`. The test build of the hook
 * starts it in place of `<System>\WindowsPowerShell\v1.0\powershell.exe`
 * (`HookTestOverrides.toastPowerShellPath`), and the test checks the hook
 * answered at its deadline while this was still asleep.
 */
import { writeFileSync } from 'node:fs';
import * as path from 'node:path';

const here = path.dirname(process.execPath);
writeFileSync(path.join(here, 'argv.json'), JSON.stringify({ pid: process.pid, argv: process.argv, cwd: process.cwd(), envNames: Object.keys(process.env), startedAt: Date.now() }));
await Bun.sleep(5_000);
writeFileSync(path.join(here, 'done'), String(Date.now()));
