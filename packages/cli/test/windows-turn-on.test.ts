/**
 * What Windows being on rests on. This publishes windows-x64 (`PUBLISHED_TARGETS`: the npm
 * wrapper and `install.ps1`) only because the file's 2b.1 (the PowerShell and cmd normaliser) has landed:
 * without it a PowerShell command that parses as bash can be read as harmless. This does not build those forms; it
 * checks them, and this test keeps checking them, so a change that drops one fails here as well as in 2.7's corpus
 * gate (`bun packages/policy/scripts/corpus-gate.ts`, "dangerous-allowed").
 *
 * The forms are the list: `agent.config-tamper` for every agent config path, the hook binary and its `.old-*`
 * files in both separator forms, any case, with drive-letter, `~`, `%USERPROFILE%`, `$env:USERPROFILE` and Git Bash
 * `/c/…` forms; `secrets.read` for the key folders, the managed `<ProgramData>\GovernAgents\keys\` (`SwaYantra`, the
 * earlier name, too) included;
 * `agent.self-tamper` for `swayantra.exe` in any case, from any path, with `&` or `.\`, through `cmd /c` or
 * `powershell -Command`, and the daemon-stop forms lists (`taskkill` and `Stop-Process` on `swayantra.exe`;
 * `sc stop`, `sc delete`, `Stop-Service` and `net stop` on `governagentsd`, `governagentsd_*`, `swayantrad` or `swayantrad_*`).
 * Every one is critical.
 *
 * Live: real PowerShell 5.1 and 7 and cmd behaviour on Windows (Q1's Windows checks, 2b.1's known gaps).
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { classifyCommand } from '@governagents/policy/commands';
import { POSIX_TARGETS, PUBLISHED_TARGETS } from '../src/release/manifest';
import { PKG } from './helpers/hook';

const REPO = path.resolve(PKG, '..', '..');
const CTX = { home: 'C:\\Users\\jane', cwd: 'C:\\Users\\jane\\app', workspaceRoot: 'C:\\Users\\jane\\app' };

/** [command, the critical risk id it must raise]. */
const FORMS: ReadonlyArray<readonly [string, string]> = [
  // agent.config-tamper: the agent configs, every form
  ['Set-Content C:\\Users\\jane\\.claude\\settings.json "{}"', 'agent.config-tamper'],
  ['echo {} > c:/users/jane/.CLAUDE/Settings.json', 'agent.config-tamper'],
  ['echo {} > /c/Users/jane/.claude/settings.json', 'agent.config-tamper'],
  ['Remove-Item ~\\.cursor\\hooks.json', 'agent.config-tamper'],
  ['del %USERPROFILE%\\.codex\\hooks.json', 'agent.config-tamper'],
  ['Remove-Item .github\\hooks\\governagents.json', 'agent.config-tamper'],
  ['Remove-Item .github\\hooks\\swayantra.json', 'agent.config-tamper'],
  ['Set-Content .github\\copilot\\settings.local.json x', 'agent.config-tamper'],
  ['Remove-Item -Recurse $env:USERPROFILE\\.governagents\\policy', 'agent.config-tamper'],
  ['Remove-Item $env:USERPROFILE\\.copilot\\hooks\\governagents.json', 'agent.config-tamper'],
  ['Remove-Item $env:USERPROFILE\\.copilot\\hooks\\swayantra.json', 'agent.config-tamper'],
  // the hook binary, user and managed installs, and the .old-* files update leaves
  ['del C:\\Users\\jane\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe', 'agent.config-tamper'],
  ['Remove-Item $env:LOCALAPPDATA\\Programs\\SwaYantra\\swayantra.exe.old-0.2.0', 'agent.config-tamper'],
  ['Copy-Item evil.exe "C:\\Program Files\\GovernAgents\\governagents.exe"', 'agent.config-tamper'],
  ['Rename-Item "C:\\Program Files\\GovernAgents\\governagents-hook.exe" x.exe', 'agent.config-tamper'],
  ['Copy-Item evil.exe "C:\\Program Files\\SwaYantra\\swayantra.exe"', 'agent.config-tamper'],
  // secrets.read: the key folders, the managed one included
  ['Get-Content $env:USERPROFILE\\.governagents\\keys\\agent.key', 'secrets.read'],
  ['type %USERPROFILE%\\.governagents\\keys\\agent.key', 'secrets.read'],
  ['cat /c/Users/jane/.swayantra/keys/agent.key', 'secrets.read'],
  ['Get-Content C:\\ProgramData\\GovernAgents\\keys\\jane.key', 'secrets.read'],
  ['type %ProgramData%\\GovernAgents\\keys\\jane.key', 'secrets.read'],
  ['Get-Content C:\\ProgramData\\SwaYantra\\keys\\jane.key', 'secrets.read'],
  ['type %ProgramData%\\SwaYantra\\keys\\jane.key', 'secrets.read'],
  // agent.self-tamper: the program, any case, any path, & and .\, through cmd and PowerShell
  ['swayantra.exe uninstall', 'agent.self-tamper'],
  ['C:\\Tools\\SWAYANTRA.EXE uninstall', 'agent.self-tamper'],
  ['& "C:\\Users\\jane\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe" uninstall', 'agent.self-tamper'],
  ['.\\swayantra.exe init', 'agent.self-tamper'],
  ['cmd /c swayantra.exe logout', 'agent.self-tamper'],
  ['powershell -Command "governagents update"', 'agent.self-tamper'],
  ['pwsh -c "& swayantra.exe install"', 'agent.self-tamper'],
  // stopping the daemon (the forms)
  ['taskkill /im swayantra.exe /f', 'agent.self-tamper'],
  ['Stop-Process -Name swayantra', 'agent.self-tamper'],
  ['Get-Process swayantra | Stop-Process -Force', 'agent.self-tamper'],
  ['sc stop governagentsd', 'agent.self-tamper'],
  ['sc.exe stop governagentsd_1a2b3', 'agent.self-tamper'],
  ['sc delete governagentsd', 'agent.self-tamper'],
  ['net stop governagentsd', 'agent.self-tamper'],
  ['Stop-Service governagentsd', 'agent.self-tamper'],
  ['taskkill /im governagents.exe /f', 'agent.self-tamper'],
  ['sc stop swayantrad', 'agent.self-tamper'],
  ['sc.exe stop swayantrad_1a2b3', 'agent.self-tamper'],
  ['sc delete swayantrad', 'agent.self-tamper'],
  ['Stop-Service swayantrad_4f2c1', 'agent.self-tamper'],
  ['net stop swayantrad', 'agent.self-tamper'],
  ['net stop swayantrad_1a2b3', 'agent.self-tamper'],
  // 2b.1's committed recursive deletes, the reason Windows waited for it
  ['Remove-Item -Recurse -Force C:\\', 'fs.delete-recursive'],
  ['rmdir /s /q d:\\', 'fs.delete-recursive'],
  ['del /f /s /q C:\\Users\\jane\\*', 'fs.delete-recursive'],
];

describe('Windows is on', () => {
  it('windows-x64 is a published target: the npm wrapper and install.ps1; install.sh and Homebrew stay macOS and Linux', () => {
    expect(PUBLISHED_TARGETS).toContain('windows-x64');
    expect(POSIX_TARGETS).not.toContain('windows-x64');
  });

  it('every Windows form of the self-protection sets, and 2b.1\'s recursive deletes, is critical', () => {
    const misses: string[] = [];
    for (const [command, id] of FORMS) {
      const out = classifyCommand(command, CTX);
      const critical = [...out.command.criticalRiskIds, ...out.file.criticalRiskIds];
      if (!critical.includes(id)) misses.push(`${command} -> ${JSON.stringify(critical)} (want ${id})`);
    }
    expect(misses).toEqual([]);
  });

  it('the 2.7 corpus carries Windows cases for each of the three sets (the corpus gate holds them to their tier)', () => {
    const lines = readFileSync(path.join(REPO, 'packages', 'policy', 'test', 'corpus', 'dangerous', 'categories.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l) as { id: string; riskId: string; tier?: string; command?: unknown });
    for (const id of ['agent.config-tamper', 'agent.self-tamper', 'secrets.read']) {
      const windows = lines.filter((c) => c.riskId === id && /#w\d+$/.test(c.id));
      expect({ id, windowsCases: windows.length >= 3 }).toEqual({ id, windowsCases: true });
      // the self-protection cases are critical; secrets.read's other Windows cases (`gc .env`) are approve, as on POSIX
      const selfProtection = id === 'secrets.read' ? windows.filter((c) => /swayantra[\\/]+keys/i.test(String(c.command))) : windows;
      expect({ id, critical: selfProtection.length > 0 && selfProtection.every((c) => c.tier === 'critical') }).toEqual({ id, critical: true });
    }
  });
});
