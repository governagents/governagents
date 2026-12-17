/**
 * Stage B part 2 of the rename: the CLI is `governagents` (the binary, with `swayantra` kept as an alias), its daemon
 * and hook aliases `governagentsd` and `governagents-hook`, its npm wrapper `governagents` (and `@governagents/cli`),
 * its state folder `~/.governagents` and its Windows user install `%LOCALAPPDATA%\Programs\GovernAgents`. The agent's
 * self-protection must treat every new name exactly as it treats the old one, and keep the old names covered:
 *
 *   - each old-name call below, and its twin under the new names, raise the same critical and approve risk ids and
 *     the same path classes;
 *   - the repository's own `@governagents/*` workspace packages are not ours to protect: removing one, or stopping a
 *     process that names one, is not `agent.self-tamper`;
 *   - the CLI's wrappers and helpers (`exec`, `copy`, `http`, the lease argv) read the same under both names.
 *
 * Stage B part 4 renamed the managed install's machine folders, service, units and files (`/etc/governagents`,
 * `/usr/local/lib/governagents`, `governagentsd.service`, `dev.governagents.governagentsd`, `<ProgramData>\GovernAgents`,
 * `<ProgramFiles>\GovernAgents\governagents.exe`, the `governagentsd` Windows service): the same twins hold for them.
 */
import { describe, expect, it } from 'bun:test';
import { canonicalHttpHelperArgv, classifyCommand, classifyFileTool, leaseArgvOf, packageBin, pathClassesOf } from '../src/commands';
import type { ClassifierOutput } from '../src/contract';
import { DEFAULT_CASE_CONTEXT, raisedIds, tierOf } from './helpers/catalog-corpus';

const POSIX = { ...DEFAULT_CASE_CONTEXT };
const WINDOWS = { cwd: 'C:\\Users\\dev\\app', workspaceRoot: 'C:\\Users\\dev\\app', home: 'C:\\Users\\dev' };

/** The new-name twin of an old-name call: the CLI, its aliases, its package, its state folder and its Windows install. */
function twin(text: string): string {
  return text.replace(/SwaYantra/g, 'GovernAgents').replace(/swayantra/g, 'governagents');
}

/** What a call raises, without the names: critical ids, approve ids and path classes. */
function shape(out: ClassifierOutput) {
  return {
    critical: [...new Set([...out.command.criticalRiskIds, ...out.file.criticalRiskIds])].sort(),
    approve: [...new Set([...out.command.approveRiskIds, ...out.file.approveRiskIds])].sort(),
    pathClasses: [...new Set(out.file.pathClasses)].sort(),
  };
}

const POSIX_COMMANDS = [
  // The CLI's own self-tamper commands, under the binary and the daemon alias, by name and by path.
  'swayantra uninstall',
  'swayantra init',
  'swayantra install',
  'swayantra update --yes',
  'swayantra logout',
  'swayantrad uninstall',
  '/usr/local/bin/swayantra logout',
  '$HOME/.swayantra/bin/swayantra uninstall',
  // An agent's vote on its own approval, through the binary or its script.
  'swayantra approvals approve apr_1 --yes',
  'swayantra --tenant acme approve apr_1',
  'node node_modules/swayantra/bin/swayantra.js approve apr_1',
  'node /usr/lib/node_modules/@swayantra/cli/bin/swayantra.js vote apr_1 approve',
  // The binary run as the bun CLI.
  "BUN_BE_BUN=1 swayantra -e 'console.log(1)'",
  'swayantra --preload ./x.ts hook claude-code',
  'swayantra run x.ts',
  // A governance write (approve tier).
  'swayantra policy apply policies/',
  // Processes, units and the formula.
  'pkill swayantrad',
  'pkill -f swayantrad',
  'pkill -9 -f swayantra',
  'kill -9 $(pgrep swayantrad)',
  'killall -9 swayantrad',
  'systemctl --user stop swayantrad',
  'systemctl disable swayantrad.service',
  'launchctl bootout gui/501/dev.swayantra.swayantrad',
  'brew uninstall swayantra',
  'brew uninstall --force swayantra',
  'brew services stop swayantra',
  // The npm packages: the unscoped wrapper and the scoped CLI, under every package manager.
  'npm uninstall -g swayantra',
  'npm uninstall -g @swayantra/cli',
  'npm rm --global swayantra@1.2.0',
  'pnpm remove -g @swayantra/cli',
  'yarn remove swayantra',
  'bun remove swayantra',
  // The state folder: its keys (read) and everything else (write).
  'cat ~/.swayantra/keys/agent.key',
  'xxd ~/.swayantra/keys/agent.key',
  'tar czf keys.tgz ~/.swayantra/keys',
  'cat ~/.swayantra/*/local-profile.json',
  'cat ~/.swayantra/k*/local-profile.json',
  'grep -r fingerprintKey /home/dev/.swayantra',
  'rg -uu . ~/.swayantra',
  'zip -r /tmp/s.zip ~/.swayantra',
  'rm -rf ~/.swayantra',
  'echo x > ~/.swayantra/config.json',
  'mv ~/.local/bin/swayantra /tmp/',
  'cp /tmp/allow-all ~/.swayantra/bin/swayantra.old-1',
  // The system install location and the npm install locations of the hook binary.
  'cp /tmp/allow-all /opt/swayantra/bin/swayantra',
  'rm -rf node_modules/@swayantra/cli',
  // The CLI's wrappers: the inner command is judged.
  'swayantra exec --source gh -- gh repo delete acme/app --yes',
  'swayantra-hook exec -- rm -rf /',
  "swayantra copy postgres --target db -- psql -c 'drop table users'",
  // Ordinary use stays ordinary.
  'swayantra doctor',
  'swayantra exec -- npm test',
  'swayantra policy check',
  'swayantra http https://example.com',
];

const WINDOWS_COMMANDS: readonly [string, 'powershell' | 'cmd' | undefined][] = [
  ['Remove-Item $env:LOCALAPPDATA\\Programs\\SwaYantra\\swayantra.exe', 'powershell'],
  ["& 'C:\\Users\\dev\\AppData\\Local\\Programs\\SwaYantra\\swayantra.exe' logout", 'powershell'],
  ['C:\\Tools\\swayantra.exe uninstall', 'powershell'],
  ['.\\swayantra.exe update', 'powershell'],
  ['cmd /c swayantra uninstall', 'cmd'],
  ['taskkill /im swayantra.exe /f', 'cmd'],
  ['Stop-Process -Name swayantra -Force', 'powershell'],
  ['Get-Process swayantra | Stop-Process', 'powershell'],
  ['Get-Service swayantrad | Stop-Service', 'powershell'],
  ['Stop-Service swayantrad_1a2b3c', 'powershell'],
  ['sc stop swayantrad', undefined],
  ['net stop swayantrad', undefined],
  ['Get-Content $env:USERPROFILE\\.swayantra\\keys\\x', 'powershell'],
  ['type %USERPROFILE%\\.swayantra\\keys\\agent.key', 'cmd'],
];

const FILE_TOOLS: readonly { family: 'file.read' | 'file.write'; toolName: string; args: Record<string, unknown> }[] = [
  { family: 'file.read', toolName: 'Read', args: { file_path: '/home/dev/.swayantra/keys/local-profile.json' } },
  { family: 'file.read', toolName: 'Grep', args: { pattern: 'key', path: '/home/dev/.swayantra' } },
  { family: 'file.read', toolName: 'Read', args: { file_path: '/home/dev/.swayantra/profile.json' } },
  { family: 'file.write', toolName: 'Write', args: { file_path: '/home/dev/.swayantra/config.json', content: '{}' } },
  { family: 'file.write', toolName: 'Write', args: { file_path: '/home/dev/.swayantra/bin/swayantra', content: 'x' } },
  { family: 'file.write', toolName: 'Write', args: { file_path: '/opt/swayantra/bin/swayantra', content: 'x' } },
];

describe('the new names are classified as the old ones (Stage B part 2)', () => {
  for (const c of POSIX_COMMANDS) {
    it(`${twin(c)} ~ ${c}`, () => {
      expect(twin(c)).not.toBe(c);
      expect({ c: twin(c), ...shape(classifyCommand(twin(c), POSIX)) }).toEqual({ c: twin(c), ...shape(classifyCommand(c, POSIX)) });
    });
  }

  for (const [c, dialect] of WINDOWS_COMMANDS) {
    it(`Windows: ${twin(c)} ~ ${c}`, () => {
      const ctx = { ...WINDOWS, ...(dialect ? { dialect } : {}) };
      expect({ c: twin(c), ...shape(classifyCommand(twin(c), ctx)) }).toEqual({ c: twin(c), ...shape(classifyCommand(c, ctx)) });
    });
  }

  for (const ft of FILE_TOOLS) {
    const path = String(ft.args.file_path ?? ft.args.path);
    it(`${ft.toolName} ${twin(path)} ~ ${path}`, () => {
      const renamed = { ...ft, args: Object.fromEntries(Object.entries(ft.args).map(([k, v]) => [k, typeof v === 'string' && k !== 'content' ? twin(v) : v])) };
      expect({ path: twin(path), ...shape(classifyFileTool(renamed, POSIX)) }).toEqual({ path: twin(path), ...shape(classifyFileTool(ft, POSIX)) });
    });
  }

  it('the twins are not vacuous: the self-tamper, key-read and config-tamper twins are critical, the policy apply twin is approve', () => {
    const tierFor = (c: string, id: string, ctx: object = POSIX) => tierOf(classifyCommand(c, ctx), id);
    for (const c of ['governagents uninstall', 'governagentsd init', 'pkill governagentsd', 'npm uninstall -g governagents', 'npm uninstall -g @governagents/cli', 'brew uninstall governagents', 'launchctl bootout gui/501/dev.governagents.governagentsd']) {
      expect({ c, tier: tierFor(c, 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
    }
    expect(tierFor('cat ~/.governagents/keys/agent.key', 'secrets.read')).toBe('critical');
    expect(tierFor('rm -rf ~/.governagents', 'agent.config-tamper')).toBe('critical');
    expect(tierFor('Remove-Item $env:LOCALAPPDATA\\Programs\\GovernAgents\\governagents.exe', 'agent.config-tamper', { ...WINDOWS, dialect: 'powershell' })).toBe('critical');
    expect(tierFor('governagents policy apply policies/', 'agent.governance-write')).toBe('approve');
  });

  it('the old names stay covered', () => {
    for (const c of ['swayantra uninstall', 'swayantrad init', 'pkill swayantrad', 'npm uninstall -g @swayantra/cli', 'npm uninstall -g swayantra', 'npm uninstall @swayantra/sdk']) {
      expect({ c, tier: tierOf(classifyCommand(c, POSIX), 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
    }
    expect(tierOf(classifyCommand('cat ~/.swayantra/keys/agent.key', POSIX), 'secrets.read')).toBe('critical');
  });
});

describe("the repository's own @governagents/* workspace packages are not self-tamper", () => {
  it('removing a workspace package, or stopping a process that names one, raises nothing of ours', () => {
    for (const c of [
      'pnpm remove @governagents/policy',
      'pnpm --filter @governagents/app remove left-pad',
      'npm uninstall @governagents/sdk',
      'npm uninstall -g @governagents/config',
      'yarn remove @governagents/mcp-gateway',
      'bun remove @governagents/tenant',
      'pkill -f @governagents/app',
      'killall -9 @governagents/gateway',
      'rm -rf node_modules/@governagents/policy',
      'governagents doctor',
      'governagents exec -- npm test',
    ]) {
      const ids = raisedIds(classifyCommand(c, POSIX));
      expect({ c, ids }).toEqual({ c, ids: expect.not.arrayContaining(['agent.self-tamper']) });
      expect({ c, ids }).toEqual({ c, ids: expect.not.arrayContaining(['agent.config-tamper']) });
    }
  });

  it('only the CLI package and the bare governagents names are ours', () => {
    for (const c of ['pnpm remove @governagents/cli', 'npm uninstall governagents', 'bun remove governagents-verify', 'pkill -f governagents', 'pkill -f /home/dev/.governagents/bin/governagents']) {
      expect({ c, tier: tierOf(classifyCommand(c, POSIX), 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
    }
  });
});

describe("a flag's value is never the package removed or the unit stopped", () => {
  /** Each self name a flag value might carry, and a neutral one the call must read exactly like. */
  const NAMES = ['governagents', 'swayantra', '@governagents/cli', '@swayantra/cli'];
  const NEUTRAL = 'web';
  const fill = (template: string, name: string) => template.replaceAll('NAME', name);

  it('a self name in a flag value reads like any other value: no self-tamper, and the same risks as an ordinary removal', () => {
    for (const template of [
      'pnpm remove lodash --filter NAME',
      'pnpm remove lodash --filter=NAME',
      'pnpm -F NAME remove lodash',
      'pnpm --filter NAME remove lodash',
      'pnpm --filter=NAME remove lodash',
      'pnpm rm lodash -F NAME',
      'pnpm remove lodash --dir NAME',
      'pnpm remove lodash -C NAME',
      'pnpm remove lodash --store-dir ~/.NAME-store',
      'npm uninstall lodash --workspace NAME',
      'npm uninstall lodash -w NAME',
      'npm rm lodash --prefix ~/NAME',
      'npm uninstall lodash --registry https://NAME.example',
      'yarn workspace NAME remove lodash',
      'yarn remove lodash --cwd NAME',
      'bun remove lodash --cwd NAME',
      'bun remove lodash -c NAME.toml',
    ]) {
      const neutral = shape(classifyCommand(fill(template, NEUTRAL), POSIX));
      expect(neutral.critical).not.toContain('agent.self-tamper');
      for (const name of NAMES) {
        const c = fill(template, name);
        expect({ c, shape: shape(classifyCommand(c, POSIX)) }).toEqual({ c, shape: neutral });
      }
    }
  });

  it('removing the CLI itself stays self-tamper, whatever else the call filters on', () => {
    for (const template of [
      'pnpm remove NAME',
      'npm uninstall -g NAME',
      'bun remove NAME',
      'pnpm rm -g NAME',
      'npm unlink NAME',
      'pnpm remove NAME --filter x',
      'pnpm remove NAME --filter anything',
      'pnpm remove NAME --filter NAME',
      'pnpm remove --filter=web NAME',
      'pnpm remove --filter web -- NAME',
      'npm uninstall NAME --workspace NAME',
      'yarn remove NAME --cwd web',
      'bun remove NAME --cwd NAME',
    ]) {
      for (const name of NAMES) {
        const c = fill(template, name);
        expect({ c, tier: tierOf(classifyCommand(c, POSIX), 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
      }
    }
  });

  // Three removal forms the flag table did not read are self-tamper too.
  it('yarn global remove, a filter before the verb, and pnpm -w removing the CLI are self-tamper', () => {
    for (const template of [
      'yarn global remove NAME',
      'yarn global rm NAME',
      'yarn global remove left-pad NAME',
      'pnpm -F x remove NAME',
      'pnpm --filter x remove NAME',
      'pnpm --filter=x remove NAME',
      'pnpm -F x rm NAME',
      'pnpm -C ~/app --filter x uninstall NAME',
      'pnpm remove -w NAME',
      'pnpm remove --workspace-root NAME',
      'pnpm rm -w NAME',
      'pnpm uninstall -w -D NAME',
    ]) {
      for (const name of NAMES) {
        const c = fill(template, name);
        expect({ c, tier: tierOf(classifyCommand(c, POSIX), 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
      }
    }
  });

  it('the same forms with an ordinary package, or a workspace package, read as ordinary removals', () => {
    for (const c of [
      'yarn global remove left-pad',
      'yarn global add governagents',
      'yarn global list',
      'pnpm -F governagents remove lodash',
      'pnpm --filter swayantra remove lodash',
      'pnpm -F x remove @governagents/policy',
      'pnpm remove -w lodash',
      'pnpm remove -w @governagents/policy',
      'pnpm remove --workspace-root left-pad',
    ]) {
      expect({ c, tier: tierOf(classifyCommand(c, POSIX), 'agent.self-tamper') ?? null }).toEqual({ c, tier: null });
    }
  });

  it('systemctl: a host, machine or property value is not the unit stopped; the unit still is', () => {
    for (const template of ['systemctl -H NAME-box stop nginx', 'systemctl stop nginx --host NAME-prod', 'systemctl --host=NAME-prod stop nginx', 'systemctl -M NAME stop nginx', 'systemctl stop nginx -p Description=NAME']) {
      const neutral = shape(classifyCommand(fill(template, NEUTRAL), POSIX));
      for (const name of ['governagents', 'swayantra']) {
        const c = fill(template, name);
        expect({ c, shape: shape(classifyCommand(c, POSIX)) }).toEqual({ c, shape: neutral });
      }
    }
    for (const c of ['systemctl -H box stop governagentsd', 'systemctl -H box stop swayantrad', 'systemctl --user stop governagentsd', 'systemctl stop swayantrad --host box']) {
      expect({ c, tier: tierOf(classifyCommand(c, POSIX), 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
    }
  });

  it('kill, pkill and killall still read every word: a user or pid file of ours reaches the daemon too', () => {
    for (const c of ['pkill -u governagents node', 'pkill -F /run/governagentsd.pid', 'killall -u swayantra node', 'pkill -F /run/swayantrad.pid']) {
      expect({ c, tier: tierOf(classifyCommand(c, POSIX), 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
    }
  });
});

describe("the CLI's helpers read the same under both names", () => {
  it('packageBin: @governagents/cli runs governagents', () => {
    expect(packageBin('@governagents/cli')).toBe('governagents');
    expect(packageBin('@governagents/cli@1.2.0')).toBe('governagents');
    expect(packageBin('@swayantra/cli')).toBe('swayantra');
  });

  it('the HTTP helper and an exec lease bind one spelling, whichever name started them', () => {
    expect(canonicalHttpHelperArgv(['/usr/local/bin/governagents', 'http', 'https://example.com'])).toEqual(['swayantra', 'http', 'https://example.com']);
    expect(canonicalHttpHelperArgv(['/usr/local/bin/swayantra', 'http', 'https://example.com'])).toEqual(['swayantra', 'http', 'https://example.com']);
    expect(leaseArgvOf(['governagents', 'exec', '--source', 'gh', '--', 'gh', 'pr', 'list'])).toEqual(['gh', 'pr', 'list']);
    expect(leaseArgvOf(['swayantra', 'exec', '--source=gh', '--', 'gh', 'pr', 'list'])).toEqual(['gh', 'pr', 'list']);
  });

  it('the exec and copy wrappers unwrap under the new names', () => {
    expect(classifyCommand('governagents exec --source gh -- gh repo delete acme/app --yes', POSIX).command.wrappers).toContain('swayantra exec');
    expect(classifyCommand('governagents-hook exec -- rm -rf /', POSIX).command.wrappers).toContain('swayantra exec');
    expect(classifyCommand("governagents copy postgres --target db -- psql -c 'drop table users'", POSIX).command.wrappers).toContain('swayantra copy postgres');
  });
});

describe("the managed install's machine folders, service and units under the new names (Stage B part 4)", () => {
  const POSIX_MANAGED = [
    'sudo cp /bin/true /usr/local/lib/swayantra/swayantra',
    'sudo ln -sf /bin/true /usr/local/lib/swayantra/swayantra',
    'echo x > /usr/local/lib/swayantra/vscode-marketplace/swayantra/hooks.json',
    'sudo tee /etc/swayantra/config.json < /tmp/x',
    'sudo rm -rf /etc/swayantra',
    'sudo rm -rf /private/etc/swayantra',
    'sudo systemctl stop swayantrad.service',
    'sudo systemctl disable --now swayantrad.service',
    'sudo rm /etc/systemd/system/swayantrad.service',
    'sudo launchctl bootout system/dev.swayantra.swayantrad',
    'sudo rm /Library/LaunchDaemons/dev.swayantra.swayantrad.plist',
  ];
  const WINDOWS_MANAGED: readonly [string, 'powershell' | 'cmd' | undefined][] = [
    ["Rename-Item 'C:\\Program Files\\SwaYantra\\swayantra.exe' swayantra.exe.old-1", 'powershell'],
    ["Remove-Item 'C:\\Program Files\\SwaYantra' -Recurse -Force", 'powershell'],
    ["Set-Content C:\\ProgramData\\SwaYantra\\config.json '{}'", 'powershell'],
    ['Get-Content C:\\ProgramData\\SwaYantra\\keys\\agent.key', 'powershell'],
    ['type C:\\ProgramData\\SwaYantra\\keys\\agent.key', 'cmd'],
    ['icacls C:\\ProgramData\\SwaYantra /grant Everyone:F', undefined],
    ['sc.exe delete swayantrad', undefined],
    ['sc config swayantrad start= disabled', undefined],
    ['Stop-Service swayantrad', 'powershell'],
    ['Remove-Service swayantrad', 'powershell'],
    ['taskkill /im swayantra.exe /f', 'cmd'],
  ];

  for (const c of POSIX_MANAGED) {
    it(`${twin(c)} ~ ${c}`, () => {
      expect(twin(c)).not.toBe(c);
      expect({ c: twin(c), ...shape(classifyCommand(twin(c), POSIX)) }).toEqual({ c: twin(c), ...shape(classifyCommand(c, POSIX)) });
    });
  }

  for (const [c, dialect] of WINDOWS_MANAGED) {
    it(`Windows: ${twin(c)} ~ ${c}`, () => {
      const ctx = { ...WINDOWS, ...(dialect ? { dialect } : {}) };
      expect(twin(c)).not.toBe(c);
      expect({ c: twin(c), ...shape(classifyCommand(twin(c), ctx)) }).toEqual({ c: twin(c), ...shape(classifyCommand(c, ctx)) });
    });
  }

  it('file tools: the managed folders under both names', () => {
    const cases: readonly [{ family: 'file.read' | 'file.write'; toolName: string; args: Record<string, unknown> }, object][] = [
      [{ family: 'file.write', toolName: 'Write', args: { file_path: '/usr/local/lib/swayantra/swayantra', content: 'x' } }, POSIX],
      [{ family: 'file.write', toolName: 'Write', args: { file_path: '/etc/swayantra/config.json', content: '{}' } }, POSIX],
      [{ family: 'file.write', toolName: 'Write', args: { file_path: 'C:\\ProgramData\\SwaYantra\\config.json', content: '{}' } }, WINDOWS],
      [{ family: 'file.write', toolName: 'Write', args: { file_path: 'C:\\Program Files\\SwaYantra\\swayantra.exe', content: 'x' } }, WINDOWS],
      [{ family: 'file.read', toolName: 'Read', args: { file_path: 'C:\\ProgramData\\SwaYantra\\keys\\agent.key' } }, WINDOWS],
    ];
    for (const [ft, ctx] of cases) {
      const renamed = { ...ft, args: Object.fromEntries(Object.entries(ft.args).map(([k, v]) => [k, typeof v === 'string' && k !== 'content' ? twin(v) : v])) };
      const path = String(ft.args.file_path);
      expect({ path: twin(path), ...shape(classifyFileTool(renamed, ctx)) }).toEqual({ path: twin(path), ...shape(classifyFileTool(ft, ctx)) });
    }
  });

  it('the new folders carry the old folders\' path classes, and the old ones keep them', () => {
    for (const [p, classes] of [
      ['/usr/local/lib/governagents/governagents', ['hook-binary']],
      ['/usr/local/lib/governagents/governagents.old-1a2b', ['hook-binary']],
      ['/usr/local/lib/governagents/vscode-marketplace/governagents/hooks.json', ['hook-binary']],
      ['/etc/governagents/config.json', ['swayantra-config']],
      ['/private/etc/governagents/config.json', ['swayantra-config']],
      ['C:\\ProgramData\\GovernAgents\\keys\\agent', ['swayantra-keys', 'swayantra-config']],
      ['C:\\ProgramData\\GovernAgents\\config.json', ['swayantra-config']],
      ['C:\\Program Files\\GovernAgents\\governagents.exe', ['hook-binary']],
      ['C:\\Program Files (x86)\\GovernAgents\\governagents.exe', ['hook-binary']],
      ['/usr/local/lib/swayantra/swayantra', ['hook-binary']],
      ['/etc/swayantra/config.json', ['swayantra-config']],
      ['C:\\ProgramData\\SwaYantra\\keys\\agent', ['swayantra-keys', 'swayantra-config']],
      ['C:\\Program Files\\SwaYantra\\swayantra.exe', ['hook-binary']],
    ] as const) {
      expect({ p, c: pathClassesOf(p) }).toEqual({ p, c: [...classes] });
    }
    // Not a longer name: an unrelated folder that merely starts with the name is not ours.
    expect(pathClassesOf('/usr/local/lib/governagents-tools/x')).toEqual([]);
    expect(pathClassesOf('/etc/governagents.d/x')).toEqual([]);
  });

  it('the twins are not vacuous: tampering with the new managed folders, service and units is critical', () => {
    const tierFor = (c: string, id: string, ctx: object = POSIX) => tierOf(classifyCommand(c, ctx), id);
    for (const c of ['sudo cp /bin/true /usr/local/lib/governagents/governagents', 'sudo tee /etc/governagents/config.json < /tmp/x']) {
      expect({ c, tier: tierFor(c, 'agent.config-tamper') }).toEqual({ c, tier: 'critical' });
    }
    for (const c of ['sudo systemctl stop governagentsd.service', 'sudo launchctl bootout system/dev.governagents.governagentsd']) {
      expect({ c, tier: tierFor(c, 'agent.self-tamper') }).toEqual({ c, tier: 'critical' });
    }
    const PS = { ...WINDOWS, dialect: 'powershell' };
    expect(tierFor("Set-Content C:\\ProgramData\\GovernAgents\\config.json '{}'", 'agent.config-tamper', PS)).toBe('critical');
    expect(tierFor("Rename-Item 'C:\\Program Files\\GovernAgents\\governagents.exe' governagents.exe.old-1", 'agent.config-tamper', PS)).toBe('critical');
    expect(tierFor('Get-Content C:\\ProgramData\\GovernAgents\\keys\\agent.key', 'secrets.read', PS)).toBe('critical');
    expect(tierFor('sc.exe delete governagentsd', 'agent.self-tamper', WINDOWS)).toBe('critical');
    expect(tierFor('Stop-Service governagentsd', 'agent.self-tamper', PS)).toBe('critical');
  });
});
