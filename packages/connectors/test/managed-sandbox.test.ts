/**
 * Claude Code's managed sandbox block and the shell-prefix spike record: the block holds only
 * documented keys with the values the step names, the allowlist is the one egress host with its port, the locks the
 * installer's `verify` checks are the block's own values, no text states a tier without "expected, unconfirmed", and
 * the wrapper ships only on a recorded pass of both conditions.
 */
import { describe, expect, it } from 'bun:test';
import {
  CLAUDE_CODE_SANDBOX_GAPS,
  CLAUDE_CODE_SANDBOX_LOCKS,
  CLAUDE_CODE_SANDBOX_SOURCES,
  CLAUDE_CODE_SANDBOX_TIER,
  SHELL_PREFIX_SPIKE,
  claudeCodeManagedSandbox,
  egressAllowedDomain,
  shellPrefixWrapperShips,
} from '../src/index';

const get = (doc: unknown, key: string): unknown => key.split('.').reduce<unknown>((at, k) => (at && typeof at === 'object' ? (at as Record<string, unknown>)[k] : undefined), doc);

describe('the managed sandbox block', () => {
  it('turns the sandbox on with failIfUnavailable, no retry, the managed-only allowlist of one host and the closed Booleans', () => {
    expect(claudeCodeManagedSandbox('acme.egress.example.invalid:443')).toEqual({
      enabled: true,
      failIfUnavailable: true,
      allowUnsandboxedCommands: false,
      enableWeakerNestedSandbox: false,
      enableWeakerNetworkIsolation: false,
      allowAppleEvents: false,
      filesystem: { denyRead: ['~/.npmrc', '~/.netrc', '~/.git-credentials', '~/.pypirc', '~/.config/gh', '~/.docker/config.json', '~/.kube'] },
      network: { allowManagedDomainsOnly: true, allowedDomains: ['acme.egress.example.invalid:443'], allowAllUnixSockets: false, allowLocalBinding: false },
    });
    // A fresh object each call: a writer that edits one cannot change the next.
    const a = claudeCodeManagedSandbox('x.example.invalid:443');
    (a.network as { allowedDomains: string[] }).allowedDomains.push('y.example.invalid');
    expect(claudeCodeManagedSandbox('x.example.invalid:443').network).toMatchObject({ allowedDomains: ['x.example.invalid:443'] });
  });

  it('every lock verify checks is a key of the block with the block\'s value, and each key is one the sources name', () => {
    const block = { sandbox: claudeCodeManagedSandbox('acme.egress.example.invalid:443') };
    const sources = CLAUDE_CODE_SANDBOX_SOURCES.join('\n');
    for (const lock of CLAUDE_CODE_SANDBOX_LOCKS) {
      expect(get(block, lock.key)).toBe(lock.value);
      expect(sources).toContain(lock.key.replace(/^sandbox\.network\./, 'sandbox.network.'));
    }
    expect(sources).toContain('sandbox.network.allowedDomains');
  });

  it('the allowlist entry is one host with its port; wildcards, paths, credentials and plain http elsewhere than localhost are refused', () => {
    expect(egressAllowedDomain('acme.egress.example.invalid')).toEqual({ ok: true, host: 'acme.egress.example.invalid', port: 443, entry: 'acme.egress.example.invalid:443', origin: 'https://acme.egress.example.invalid' });
    expect(egressAllowedDomain('https://acme.egress.example.invalid:8443/')).toMatchObject({ ok: true, entry: 'acme.egress.example.invalid:8443' });
    expect(egressAllowedDomain('http://localhost:8080')).toMatchObject({ ok: true, entry: 'localhost:8080', origin: 'http://localhost:8080' });
    expect(egressAllowedDomain('10.0.0.5')).toMatchObject({ ok: true, entry: '10.0.0.5:443' });
    for (const bad of ['', '*', '*.example.invalid', 'https://a.example.invalid/x', 'http://a.example.invalid', 'u:p@a.example.invalid', 'ftp://a.example.invalid', 'single', 'a_b.example.invalid']) {
      expect(egressAllowedDomain(bad).ok).toBe(false);
    }
  });

  it('states no tier without "expected, unconfirmed", and names what the sandbox leaves out', () => {
    expect(CLAUDE_CODE_SANDBOX_TIER).toContain('T1 expected, unconfirmed');
    expect(CLAUDE_CODE_SANDBOX_TIER).toContain('never the shared multi-tenant host');
    const gaps = CLAUDE_CODE_SANDBOX_GAPS.join(' ');
    for (const word of ['WebFetch', 'MCP servers', 'hooks', 'excludedCommands', '! prompt']) expect(gaps).toContain(word);
    expect(gaps).not.toMatch(/\bT[1-4]\b/);
  });
});

describe('the CLAUDE_CODE_SHELL_PREFIX spike', () => {
  it('has not run, so the wrapper does not ship; it ships only when both conditions pass', () => {
    expect(SHELL_PREFIX_SPIKE).toMatchObject({ variable: 'CLAUDE_CODE_SHELL_PREFIX', flag: '--exec-wrapper', results: null, conditions: { userCannotOverride: 'not-run', missingWrapperBlocks: 'not-run' } });
    expect(shellPrefixWrapperShips()).toBe(false);
    for (const userCannotOverride of ['pass', 'fail', 'not-run'] as const) {
      for (const missingWrapperBlocks of ['pass', 'fail', 'not-run'] as const) {
        expect(shellPrefixWrapperShips({ conditions: { userCannotOverride, missingWrapperBlocks } })).toBe(userCannotOverride === 'pass' && missingWrapperBlocks === 'pass');
      }
    }
    // What the documentation already says against it is recorded, not hidden.
    expect(SHELL_PREFIX_SPIKE.documented.join(' ')).toContain('launch environment');
    expect(SHELL_PREFIX_SPIKE.documented.join(' ')).toContain('hook commands');
  });
});
