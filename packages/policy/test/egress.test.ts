import { describe, expect, it } from 'bun:test';
import { CLASSIFIER_VERSION } from '../src/commands';
import { classifierContractViolations, emptyClassifierOutput } from '../src/contract';
import { EGRESS_MAX_BODY_BYTES, egressBodyText, egressContractAttributes, egressResourceFor, validateEgressRequest } from '../src/egress';

describe('egress guard (policy package)', () => {
  it('refuses local, private, metadata, credentialed, non-http and oversized requests', () => {
    for (const url of ['http://localhost/x', 'http://127.0.0.1/', 'http://10.0.0.5/', 'http://192.168.1.1/', 'http://172.16.0.1/', 'http://100.64.0.1/', 'http://169.254.169.254/latest', 'http://metadata.google.internal/', 'ftp://example.com/', 'https://user:pw@example.com/', 'http://[::1]/', 'http://svc.internal/', 'http://box.local/', 'not a url']) {
      expect({ url, ok: validateEgressRequest({ method: 'GET', url }).ok }).toEqual({ url, ok: false });
    }
    expect(validateEgressRequest({ method: 'get', url: 'https://api.github.com/repos' })).toMatchObject({ ok: true, method: 'GET' });
    expect(validateEgressRequest({ method: 'TRACE', url: 'https://api.github.com/' }).ok).toBe(false);
    expect(validateEgressRequest({ method: 'POST', url: 'https://api.github.com/', body: 'x'.repeat(EGRESS_MAX_BODY_BYTES + 1) })).toMatchObject({ ok: false, reason: 'request body too large' });
    // 3 December 2026: the hosted gateway passes the operator's egressMaxBodyBytes; the refusal carries the limit in force.
    expect(validateEgressRequest({ method: 'POST', url: 'https://api.github.com/', body: 'x'.repeat(EGRESS_MAX_BODY_BYTES + 1) })).toMatchObject({ limit: EGRESS_MAX_BODY_BYTES });
    expect(validateEgressRequest({ method: 'POST', url: 'https://api.github.com/', body: 'x'.repeat(EGRESS_MAX_BODY_BYTES + 1) }, { maxBodyBytes: 8 * 1024 * 1024 }).ok).toBe(true);
    expect(validateEgressRequest({ method: 'POST', url: 'https://api.github.com/', body: 'x'.repeat(2048) }, { maxBodyBytes: 1024 })).toMatchObject({ ok: false, reason: 'request body too large', limit: 1024 });
  });

  it('refuses every non-public IPv4 literal from the shared address list with the same reason', () => {
    for (const url of ['https://192.0.2.10/', 'https://198.51.100.1/', 'https://203.0.113.5/x', 'https://224.0.0.251/', 'https://239.1.2.3/', 'https://168.63.129.16/', 'https://240.0.0.1/', 'https://255.255.255.255/', 'https://198.18.0.1/', 'https://192.88.99.1/', 'https://100.100.100.200/', 'https://2130706433/', 'https://0x7f.1/', 'https://0177.0.0.1/']) {
      expect({ url, v: validateEgressRequest({ method: 'GET', url }) }).toEqual({ url, v: { ok: false, reason: 'private network targets are not allowed' } });
    }
    for (const url of ['http://127.0.0.1/', 'http://10.0.0.5/', 'http://169.254.169.254/latest', 'http://100.64.0.1/']) expect(validateEgressRequest({ method: 'GET', url })).toEqual({ ok: false, reason: 'private network targets are not allowed' });
    // names, IPv6 literals and public literals behave as before
    expect(validateEgressRequest({ method: 'GET', url: 'http://0.0.0.0/' })).toEqual({ ok: false, reason: 'local targets are not allowed' });
    expect(validateEgressRequest({ method: 'GET', url: 'http://[2606:4700::1111]/' })).toEqual({ ok: false, reason: 'IPv6 literals are not allowed' });
    expect(validateEgressRequest({ method: 'GET', url: 'https://8.8.8.8/dns' })).toMatchObject({ ok: true });
    expect(validateEgressRequest({ method: 'GET', url: 'http://172.32.0.1/' })).toMatchObject({ ok: true });
  });

  it('a trailing dot does not lift the name refusals, and metadata.goog is refused', () => {
    for (const url of ['https://localhost./', 'https://localhost../', 'https://api.localhost./', 'https://x.local./', 'https://svc.internal./', 'https://LOCALHOST./']) {
      expect({ url, v: validateEgressRequest({ method: 'GET', url }) }).toEqual({ url, v: { ok: false, reason: 'local targets are not allowed' } });
    }
    // metadata.google.internal is an *.internal name: refused there first, with or without the dot, as before
    expect(validateEgressRequest({ method: 'GET', url: 'http://metadata.google.internal./computeMetadata/v1/' })).toEqual({ ok: false, reason: 'local targets are not allowed' });
    for (const url of ['http://metadata.goog/computeMetadata/v1/', 'https://metadata.goog./', 'https://METADATA.GOOG/']) {
      expect({ url, v: validateEgressRequest({ method: 'GET', url }) }).toEqual({ url, v: { ok: false, reason: 'cloud metadata endpoints are not allowed' } });
    }
    expect(validateEgressRequest({ method: 'GET', url: 'https://127.0.0.1./' })).toEqual({ ok: false, reason: 'private network targets are not allowed' });
    // a public name with a trailing dot still passes
    expect(validateEgressRequest({ method: 'GET', url: 'https://api.github.com./repos' })).toMatchObject({ ok: true, method: 'GET' });
  });

  it('shapes the egress resource with host, method, path, scheme and port', () => {
    expect(egressResourceFor(new URL('https://API.GitHub.com/repos/a?x=1'), 'DELETE')).toMatchObject({ toolId: 'egress:api.github.com', serverName: 'egress', toolName: 'DELETE api.github.com', actionClass: 'irreversible-write', kind: 'egress', attributes: { host: 'api.github.com', method: 'DELETE', path: '/repos/a', scheme: 'https', port: 443 } });
    expect(egressResourceFor(new URL('http://example.org:8080/'), 'GET').attributes).toMatchObject({ port: 8080, scheme: 'http' });
    expect(egressResourceFor(new URL('http://example.org/'), 'GET').attributes.port).toBe(80);
  });

  it('carries the HTTP classifier contract attributes: op, command.http with GraphQL operations, the vendor ids, sentinels', () => {
    const plain = egressResourceFor(new URL('https://api.github.com/repos/a'), 'GET');
    const empty = emptyClassifierOutput();
    expect(plain.attributes).toEqual({
      host: 'api.github.com',
      method: 'GET',
      path: '/repos/a',
      scheme: 'https',
      port: 443,
      op: 'http.request',
      command: { ...empty.command, http: { method: 'GET', host: 'api.github.com', path: '/repos/a', graphqlOperations: [] } },
      file: empty.file,
      classifierVersion: CLASSIFIER_VERSION,
    });
    const body = JSON.stringify([{ query: 'query { me { id } }' }, { query: 'mutation { a: volumeDelete(volumeId: "v") }' }]);
    const railway = egressResourceFor(new URL('https://backboard.railway.com/graphql/v2'), 'POST', body);
    expect(railway.attributes.command.http).toEqual({ method: 'POST', host: 'backboard.railway.com', path: '/graphql/v2', graphqlOperations: ['me', 'volumeDelete'] });
    expect(railway.attributes.command.riskIds).toEqual(['paas.delete']);
    // The resource's actionClass still comes from the method: the classify step moves it to deriveActionClass.
    expect(railway.actionClass).toBe('reversible-write');
    expect(egressResourceFor(new URL('https://api.heroku.com/apps/shop'), 'DELETE').attributes.command.riskIds).toEqual(['paas.delete']);
    for (const r of [plain, railway]) {
      const { op, command, file, classifierVersion } = r.attributes;
      expect(classifierContractViolations({ op, command, file, classifierVersion })).toEqual([]);
    }
    expect(egressContractAttributes(new URL('https://x.example/'), 'HEAD').command.http.method).toBe('HEAD');
  });

  it('egressBodyText decodes a base64 UTF-8 body, and gives null for binary or no body', () => {
    expect(egressBodyText({ body: '{"a":1}' })).toBe('{"a":1}');
    expect(egressBodyText({ body: btoa('{"query":"mutation { volumeDelete(volumeId: \\"v\\") }"}'), bodyEncoding: 'base64' })).toContain('volumeDelete');
    expect(egressBodyText({ body: btoa(String.fromCharCode(0xff, 0xfe, 0x00, 0x81)), bodyEncoding: 'base64' })).toBeNull();
    expect(egressBodyText({ body: '!!not base64!!', bodyEncoding: 'base64' })).toBeNull();
    expect(egressBodyText({ body: null })).toBeNull();
    expect(egressBodyText({})).toBeNull();
  });
});
