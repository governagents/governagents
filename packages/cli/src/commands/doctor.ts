/**
 * `governagents doctor [--json] [--dir <repo>] [--url <origin>]`. Loaded with `import()` from the dispatcher's command table.
 *
 * It checks this machine's Govern Agents install without changing anything: the hook's configuration,
 * the binary against the signed release manifest, key permissions, each runtime's hook entries and
 * the binary they name, double registration, project settings that disable hooks, runtime versions,
 * and the control plane's reachability and clock. The checks are `src/doctor/checks/*.ts`, in the
 * list `DOCTOR_CHECKS`; `docs/dev/doctor.md` says what each one means and how to fix it.
 *
 *   --json          print the results as JSON (`src/doctor/run.ts`) instead of text
 *   --dir <repo>    the repository whose project settings to check (default: the git root above the
 *                   working directory, else the working directory)
 *   --url <origin>  probe this control plane instead of the configured one (https, or http on a
 *                   loopback host)
 *
 * The local checks need no login; the one request they send is `GET {apiBase}/readyz`, with no
 * credential. The three login checks (`hooks-live`, `agents-per-runtime`, `region`) read
 * `GET /cli/me` with this machine's CLI login, only to the hook config's pinned host
 * (`src/doctor/login.ts`); without a login each says "sign in to check". Exit 0 when nothing is
 * `fail`, 1 when something is, `'usage'` for words it does not know.
 *
 * On Windows the checks run on the Windows path table and the platform layer (`../windows-host.ts`):
 * the DACL rule for the keys, the machine-config trust rule, the Windows writers' `verify`. A layer that does not
 * load leaves those checks to say so (`fail`).
 */
import * as path from 'node:path';
import { DOCTOR_CHECKS } from '../doctor/checks/index';
import { createDoctorContext, parseUrlFlag, type DoctorOptions } from '../doctor/context';
import { doctorJson, doctorText, runDoctor } from '../doctor/run';
import { collectProtectionReports, protectionText, uploadProtectionSnapshot } from '../doctor/protection';
import type { ProtectionSnapshot } from '@governagents/connectors';
import type { ProtectionReport } from '@governagents/connectors';
import type { DoctorContext } from '../doctor/context';
import type { DoctorCheck } from '../doctor/types';
import { versionLine } from '../version';

export interface DoctorDeps {
  out: (text: string) => void;
  err: (text: string) => void;
  /** The context's seams (tests); the flags below override `projectDir` and `url`. */
  options?: DoctorOptions;
  checks?: readonly DoctorCheck[];
  upload?: (ctx: DoctorContext, snapshot: ProtectionSnapshot) => Promise<void>;
}

/** The flags, or null for words it does not know. */
export function parseDoctorArgs(args: readonly string[]): { json: boolean; dir: string | null; url: string | null; protection?: true; upload?: true } | null {
  let json = false;
  let dir: string | null = null;
  let url: string | null = null;
  let protection = false;
  let upload = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--json' && !json) { json = true; continue; }
    if (a === '--protection' && !protection) { protection = true; continue; }
    if (a === '--upload-protection' && !upload) { upload = true; continue; }
    if ((a === '--dir' || a === '--url') && args[i + 1] && !args[i + 1]!.startsWith('--')) {
      if (a === '--dir') { if (dir !== null) return null; dir = args[++i]!; }
      else { if (url !== null) return null; url = args[++i]!; }
      continue;
    }
    return null;
  }
  return { json, dir, url, ...(protection ? { protection: true } : {}), ...(upload ? { upload: true } : {}) };
}

export async function doctorMain(args: readonly string[], deps: Partial<DoctorDeps> = {}): Promise<number | 'usage'> {
  const out = deps.out ?? ((t: string) => process.stdout.write(`${t}\n`));
  const err = deps.err ?? ((t: string) => process.stderr.write(`${t}\n`));
  const flags = parseDoctorArgs(args);
  if (!flags) return 'usage';
  if (flags.url !== null && !parseUrlFlag(flags.url)) {
    err(`governagents doctor: --url must be an https origin (or http on a loopback host), not ${JSON.stringify(flags.url)}`);
    return 'usage';
  }
  let options: DoctorOptions = { ...(deps.options ?? {}) };
  // This machine on Windows (tests pass their own options, with a platform over a fake Win32).
  if (process.platform === 'win32' && !deps.options?.platform) {
    const { loadWindowsPlatform, windowsDoctorOptions } = await import('../windows-host');
    const win = await loadWindowsPlatform();
    if (!win.ok) err(`governagents doctor: ${win.reason.replace(/^(?:governagents|swayantra)[^:]*: /, '')}`);
    const { WINDOWS_TABLE } = await import('../platform/index');
    // The registry and the Windows managed install's reads (Windows only).
    const managed = win.ok ? (await import('../doctor/windows-managed-host')).windowsManagedDoctorOptions(win.platform) : {};
    options = { ...(win.ok ? { ...windowsDoctorOptions(win.platform), ...managed } : { platform: WINDOWS_TABLE, windows: null }), ...options };
  }
  if (flags.dir !== null) options.projectDir = path.resolve(options.cwd ?? process.cwd(), flags.dir);
  if (flags.url !== null) options.url = flags.url;
  const ctx = createDoctorContext(options);
  const results = await runDoctor(deps.checks ?? DOCTOR_CHECKS, ctx);
  let reports: ProtectionReport[] | undefined;
  if (flags.json || flags.protection || flags.upload) {
    try { reports = await collectProtectionReports(ctx, results); }
    catch (error) {
      results.push({ check: 'protection-report', status: 'fail', message: `Protection facts could not be collected: ${error instanceof Error ? error.message : String(error)}` });
    }
  }
  if (flags.upload) {
    if (!reports?.length) {
      err('Protection upload: no detected runtime to report');
      results.push({ check: 'protection-upload', status: 'fail', message: 'No detected runtime snapshot is available to upload' });
    }
    for (const report of reports ?? []) {
      if (!report.snapshot) continue;
      try {
        await (deps.upload ?? uploadProtectionSnapshot)(ctx, report.snapshot);
        results.push({ check: 'protection-upload', status: 'ok', runtime: report.snapshot.runtime, message: 'Device self-report uploaded; installation enforcement remains unverified' });
        err(`Protection snapshot uploaded for ${report.snapshot.runtime}; device self-report, not verified enforcement`);
      } catch (error) {
        const message = `Protection upload failed: ${error instanceof Error ? error.message : String(error)}`;
        results.push({ check: 'protection-upload', status: 'fail', runtime: report.snapshot.runtime, message });
        err(`${report.snapshot.runtime}: ${message}`);
      }
    }
  }
  out(flags.json ? doctorJson(results, reports) : [doctorText(results, `governagents doctor: ${versionLine(ctx.build)}`), ...(reports ? ['', protectionText(reports)] : [])].join('\n'));
  return results.some((r) => r.status === 'fail') ? 1 : 0;
}
