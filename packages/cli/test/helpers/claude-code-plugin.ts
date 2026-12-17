/**
 * Test helper: installs the Govern Agents Claude Code plugin into a throwaway home the way Claude Code
 * records a marketplace install (code.claude.com/docs/en/plugins/loading, read 2026-10-20): the plugin's files copied to
 * `~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/`, and a version-2 `installed_plugins.json` record with its
 * `scope`, `installPath` and `version`. `enabledPlugins` is written only when the test asks.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { claudeCodePluginFiles } from '../../src/claude-code-plugin/files';

export interface InstalledPluginFixture {
  id: string;
  installPath: string;
  hooksFile: string;
}

export function installPlugin(home: string, opts: { marketplace?: string; version?: string; scope?: string; projectPath?: string; enabled?: boolean; hooks?: unknown; settingsFile?: string; root?: string } = {}): InstalledPluginFixture {
  const marketplace = opts.marketplace ?? 'swayantra';
  const version = opts.version ?? '0.1.0';
  const id = `swayantra@${marketplace}`;
  const root = opts.root ?? path.join(home, '.claude', 'plugins');
  const installPath = path.join(root, 'cache', marketplace, 'swayantra', version);
  for (const f of claudeCodePluginFiles({ version })) {
    const p = path.join(installPath, f.path);
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, f.text);
  }
  const hooksFile = path.join(installPath, 'hooks', 'hooks.json');
  if (opts.hooks !== undefined) writeFileSync(hooksFile, `${JSON.stringify(opts.hooks, null, 2)}\n`);
  const record = { scope: opts.scope ?? 'user', installPath, version, installedAt: '2026-10-20T10:00:00.000Z', lastUpdated: '2026-10-20T10:00:00.000Z', ...(opts.projectPath ? { projectPath: opts.projectPath } : {}) };
  mkdirSync(root, { recursive: true });
  writeFileSync(path.join(root, 'installed_plugins.json'), `${JSON.stringify({ version: 2, plugins: { [id]: [record] } }, null, 2)}\n`);
  if (opts.enabled !== undefined) {
    const settings = opts.settingsFile ?? path.join(home, '.claude', 'settings.json');
    let doc: Record<string, unknown> = {};
    try { doc = JSON.parse(readFileSync(settings, 'utf8')) as Record<string, unknown>; } catch { doc = {}; }
    doc.enabledPlugins = { ...((doc.enabledPlugins as Record<string, boolean> | undefined) ?? {}), [id]: opts.enabled };
    mkdirSync(path.dirname(settings), { recursive: true });
    writeFileSync(settings, `${JSON.stringify(doc, null, 2)}\n`);
  }
  return { id, installPath, hooksFile };
}
