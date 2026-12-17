import { describe, expect, it } from 'bun:test';
import { activationHandoffUrl, activationInstallIds } from '../src/init/activation';
import { renderUserConfig } from '../src/init/config-file';

describe('init activation handoff', () => {
  it('keeps stable per-runtime install IDs without treating arbitrary input as an ID', () => {
    const ids = activationInstallIds(['claude-code', 'cursor'], null);
    expect(ids['claude-code']).not.toBe(ids.cursor);
    expect(activationInstallIds(['claude-code'], ids)['claude-code']).toBe(ids['claude-code']);
    expect(activationInstallIds(['claude-code'], { 'claude-code': 'secret/path' })['claude-code']).not.toBe('secret/path');
  });
  it('contains correlation hints only and no CLI credential or fabricated runtime session', () => {
    const link = new URL(activationHandoffUrl('https://app.example.test/t/acme/api/v1', 'acme', 'claude-code', 'agent', 'install'));
    expect(link.pathname).toBe('/t/acme/admin/onboarding');
    expect([...link.searchParams.keys()]).toEqual(['agentId', 'runtime', 'installId']);
    expect(link.searchParams.get('sessionId')).toBeNull();
    expect(link.searchParams.get('agentId')).toBe('agent');
  });
  it('preserves install IDs only for the same pinned workspace', () => {
    const input = { url: 'https://app.example.test', tenant: 'acme', agents: [{ runtime: 'claude-code', agent: { agentId: 'agent', keyPath: '~/key' } }], bundlePublicKeys: [] };
    const initial = renderUserConfig(input, null);
    expect(renderUserConfig(input, initial).activationInstalls).toEqual(initial.activationInstalls);
    expect(renderUserConfig({ ...input, tenant: 'other' }, initial).activationInstalls).not.toEqual(initial.activationInstalls);
  });
});
