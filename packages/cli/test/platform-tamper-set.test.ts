/**
 * Every config file the per-OS path tables name (what the writers write and `doctor` reads) is in the
 * classifier's `agent.config-tamper` set (`@governagents/policy`'s path classes), so a governed call that edits one is gated.
 *
 * A new table entry outside the set fails here.
 */
import { describe, expect, it } from 'bun:test';
import { pathClassesOf } from '@governagents/policy/commands';
import { PLATFORM_TABLES } from '../src/platform/index';

const HOME = '/home/dev';
const PROJECT = '/home/dev/app';
/** The classes whose changes are `agent.config-tamper` (paths.ts `riskIdsFor`). */
const TAMPER = new Set(['agent-config', 'swayantra-config', 'swayantra-keys', 'hook-binary']);

/** Where a file lands with no override, and with each override whose directory has a documented default (`XDG_CONFIG_HOME`). */
function locations(scope: string, file: string, overrides: readonly { env: string; path: string }[] = []): string[] {
  const base = scope === 'system' ? file : `${scope === 'home' ? HOME : PROJECT}/${file}`;
  return [base, ...overrides.filter((o) => o.env === 'XDG_CONFIG_HOME').map((o) => `${HOME}/.config/${o.path}`)];
}

describe('the platform tables and the agent.config-tamper path set', () => {
  for (const [os, table] of Object.entries(PLATFORM_TABLES)) {
    it(`every ${os} config file is agent config`, () => {
      const entries = Object.entries(table.configFiles);
      expect(entries.length).toBeGreaterThan(0);
      for (const [id, entry] of entries) {
        for (const p of locations(entry.scope, entry.path, entry.overrides)) {
          const classes = pathClassesOf(p, { home: HOME, cwd: PROJECT, workspaceRoot: PROJECT });
          expect({ id, p, tamper: classes.some((c) => TAMPER.has(c)) }).toEqual({ id, p, tamper: true });
        }
      }
    });

    // The files the installer writes and doctor reads are hook, settings and policy files,
    // which stay floor-blocked. None of them may fall into the agent-definition carve-out, whose writes the tenant's
    // setting decides.
    it(`no ${os} config file is an agent definition`, () => {
      for (const [id, entry] of Object.entries(table.configFiles)) {
        for (const p of locations(entry.scope, entry.path, entry.overrides)) {
          const classes = pathClassesOf(p, { home: HOME, cwd: PROJECT, workspaceRoot: PROJECT });
          expect({ id, p, definition: classes.includes('agent-definition') }).toEqual({ id, p, definition: false });
        }
      }
    });
  }
});
