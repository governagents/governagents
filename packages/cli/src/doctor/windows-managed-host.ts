/**
 * The Windows managed checks' host on this Windows machine: the `bun:ffi` layer as the
 * developer (opened with `FILE_FLAG_OPEN_REPARSE_POINT`, never following a link), `readdirSync`, Windows PowerShell's
 * `Get-AuthenticodeSignature` by its absolute path (the check) and the publisher this build pins; and the registry
 * (`../platform/registry-ffi.ts`). Loaded by dynamic import on a Windows host only (`../commands/doctor.ts`), so nothing
 * on macOS or Linux evaluates `bun:ffi` here. Live: the `windows` job and the managed Windows VM run it.
 */
import { readdirSync } from 'node:fs';
import type { DoctorOptions } from './context';
import { loadRegistryApi } from '../platform/registry-ffi';
import { loadWin32 } from '../platform/win32-ffi';
import type { WindowsPlatform } from '../platform/windows';
import { spawnNoShell } from '../release/update-windows-host';
import { powershellAuthenticode } from '../release/update-windows';
import { WINDOWS_PUBLISHER_SUBJECT } from '../release/windows-publisher';
import { windowsManagedDoctorHostOver } from './windows-managed';

/** `doctor`'s registry and Windows managed host on this machine. */
export function windowsManagedDoctorOptions(win: WindowsPlatform): Pick<DoctorOptions, 'registry' | 'windowsManaged'> {
  if (process.platform !== 'win32') return {};
  const out: Pick<DoctorOptions, 'registry' | 'windowsManaged'> = {};
  try { out.registry = loadRegistryApi(); } catch { /* doctor says it could not read the registry */ }
  out.windowsManaged = async () => {
    const w = loadWin32();
    return windowsManagedDoctorHostOver(w, win, {
      list: (d) => { try { return readdirSync(d); } catch { return null; } },
      authenticode: powershellAuthenticode({ systemDir: win.systemDir(), home: win.homeDir(), localAppData: win.localAppDataDir(), spawn: spawnNoShell }),
      publisher: WINDOWS_PUBLISHER_SUBJECT,
    });
  };
  return out;
}
