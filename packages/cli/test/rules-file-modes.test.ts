/** A rule write keeps a file's permission bits, and the sync state is 0600. Temp dir only. */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { realRulesFs, saveState } from '../src/rules/sync';

let dir = '';
beforeEach(() => { dir = mkdtempSync(path.join(os.tmpdir(), 'sy-rules-modes-')); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const mode = (f: string) => statSync(f).mode & 0o777;

describe('L8: file modes', () => {
  it('a developer\'s 0600 CLAUDE.md stays 0600 after a sync rewrites it', () => {
    const f = path.join(dir, 'CLAUDE.md');
    writeFileSync(f, 'mine\n');
    chmodSync(f, 0o600);
    realRulesFs.write(f, 'mine\n\nrules\n');
    expect(mode(f)).toBe(0o600);
  });

  it('the rules state file is written 0600', () => {
    const f = path.join(dir, 'rules-state.json');
    saveState(f, { v: 1, applied: {} }, { fs: realRulesFs, warn: () => {} });
    expect(mode(f)).toBe(0o600);
  });
});
