/**
 * `windows-managed`: on a Windows managed install,
 * the folders, files and keys only administrators can change, this account's entry and its keys' DACLs, the quarantine
 * folder, the binary's Authenticode signature and hash, each runtime's managed entries with their fail-closed flags, the
 * strays in `policy.d` and Cursor's folder, and the VS Code policies in HKLM (an HKCU value for the same policy is
 * reported). The reading is `../windows-managed.ts`; the Windows host gives it (`DoctorContext.windowsManaged`). It
 * reports nothing off Windows and nothing on a Windows user install.
 */
import { windowsManagedFindings } from '../windows-managed';
import type { DoctorCheck } from '../types';

export const windowsManaged: DoctorCheck = {
  id: 'windows-managed',
  title: 'on a Windows managed install: the folders, keys, binary and each runtime\'s managed settings only administrators can change, and the VS Code policies in HKLM',
  network: 'none',
  step: 'W.5b',
  async run(ctx) {
    if (ctx.platform.os !== 'win32') return [];
    if (!ctx.windowsManaged) return [{ status: 'warn', message: 'the Windows managed install could not be inspected here (the Windows platform layer did not load)', fix: 'run governagents doctor on the Windows machine itself' }];
    let host;
    try { host = await ctx.windowsManaged(); } catch (e) { return [{ status: 'warn', message: `the Windows managed install could not be inspected (${e instanceof Error ? e.message : String(e)})`, fix: 'run governagents doctor again' }]; }
    let vscodeVersion: string | null = null;
    try { vscodeVersion = (await import('../../scan/runtimes')).detectScanRuntime('copilot-vscode', { paths: ctx.paths, platform: ctx.platform, exec: ctx.exec }).version; } catch { vscodeVersion = null; }
    return windowsManagedFindings(host, { record: ctx.capabilities, registry: ctx.registry ?? null, version: ctx.build.version, vscodeVersion });
  },
};
