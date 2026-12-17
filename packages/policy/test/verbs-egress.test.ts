import { describe, expect, it } from 'bun:test';
import { ACTIONS, HTTP_CLASSIFY_MAX_BODY, classifyHttpMethod, classifyHttpRequest, classifyToolByVerb, compileBundle, egressResourceFor, evaluate, moreSevere, parseRequestUrl, resolveOutcome, starterPack } from '../src/index';

describe('verb heuristics', () => {
  it('classifies tool names by their verb, with confidence', () => {
    expect(classifyToolByVerb('delete_repository')).toMatchObject({ actionClass: 'irreversible-write', confidence: 'high', matched: 'delete' });
    expect(classifyToolByVerb('getIssue')).toMatchObject({ actionClass: 'informational', matched: 'get' });
    expect(classifyToolByVerb('create_pull_request')).toMatchObject({ actionClass: 'reversible-write', matched: 'create' });
    expect(classifyToolByVerb('refund_payment')).toMatchObject({ actionClass: 'financial' });
    expect(classifyToolByVerb('send_email')).toMatchObject({ actionClass: 'customer-facing' });
    expect(classifyToolByVerb('esign_document')).toMatchObject({ actionClass: 'legal' });
    expect(classifyToolByVerb('frobnicate', 'Search the index for a record')).toMatchObject({ actionClass: 'informational', confidence: 'low', matched: 'search' });
    expect(classifyToolByVerb('frobnicate')).toMatchObject({ actionClass: 'reversible-write', confidence: 'low', matched: null });
  });
  it('classifies HTTP methods', () => {
    expect(classifyHttpMethod('get').actionClass).toBe('informational');
    expect(classifyHttpMethod('POST').actionClass).toBe('reversible-write');
    expect(classifyHttpMethod('DELETE').actionClass).toBe('irreversible-write');
  });
});

describe('egress resources', () => {
  const bundle = compileBundle([{ policyId: 'p', policySlug: 'egress', version: 1, cedar: starterPack('egress-allowlist')!.cedar, bindingId: 'b', mode: 'enforce' }]);
  const principal = { id: 'a', slug: 'bot', runtime: 'custom', riskTier: 'standard' };
  const req = (host: string, method: string, approved = false) =>
    evaluate(bundle, {
      principal,
      action: ACTIONS.httpRequest,
      resource: { id: host, server: 'egress', name: `${method} ${host}`, actionClass: classifyHttpMethod(method).actionClass, kind: 'egress', attributes: { host, method, path: '/v1', scheme: 'https' } },
      context: { arguments: {}, dataClasses: [], approved, spendCents: 0 },
    });
  it('the allowlist pack permits listed reads, listed writes, and gates irreversible calls behind approval', () => {
    expect(req('api.github.com', 'GET').decision).toBe('allow');
    expect(req('api.openai.com', 'GET').decision).toBe('allow');
    expect(req('evil.example', 'GET').decision).toBe('deny');
    expect(req('api.openai.com', 'POST').decision).toBe('deny');
    expect(req('api.github.com', 'POST').decision).toBe('allow');
    const del = req('api.github.com', 'DELETE');
    expect(del.decision).toBe('deny');
    expect(resolveOutcome(del, bundle).outcome).toBe('denied');
    expect(req('api.github.com', 'DELETE', true).decision).toBe('allow');
  });
  it('tool policies do not accidentally match egress and vice versa', () => {
    const toolBundle = compileBundle([{ policyId: 'p', policySlug: 'ro', version: 1, cedar: starterPack('read-only-by-default')!.cedar, bindingId: 'b', mode: 'enforce' }]);
    expect(evaluate(toolBundle, { principal, action: ACTIONS.httpRequest, resource: { id: 'api.github.com', server: 'egress', name: 'GET api.github.com', actionClass: 'informational', kind: 'egress', attributes: { host: 'api.github.com', method: 'GET' } } }).decision).toBe('deny');
  });
});

describe('classifyHttpRequest', () => {
  it('without GraphQL the method decides, as classifyHttpMethod', () => {
    for (const m of ['GET', 'post', 'DELETE', 'PUT']) {
      const c = classifyHttpRequest({ method: m, url: 'https://api.example.com/v1/x?token=abc' });
      expect(c.actionClass).toBe(classifyHttpMethod(m).actionClass);
      expect(c).toMatchObject({ method: m.toUpperCase(), host: 'api.example.com', path: '/v1/x', graphqlOperations: [], graphqlTypes: [], riskIds: [] });
    }
    expect(classifyHttpRequest({ url: 'example.com/a' })).toMatchObject({ method: 'GET', host: 'example.com', path: '/a' });
    expect(classifyHttpRequest({ url: 'not a url at all %%%' })).toMatchObject({ host: '', path: '' });
  });

  it('GraphQL: queries are informational, mutations take their most consequential root field', () => {
    const url = 'https://api.example.com/graphql';
    expect(classifyHttpRequest({ method: 'POST', url, body: '{"query":"{ viewer { login } }"}' })).toMatchObject({ actionClass: 'informational', graphqlOperations: ['viewer'], graphqlTypes: ['query'] });
    expect(classifyHttpRequest({ method: 'POST', url, body: '{"query":"mutation { addStar(id: 1) { ok } removeAll: deleteEverything { ok } }"}' })).toMatchObject({ actionClass: 'irreversible-write', graphqlOperations: ['addStar', 'deleteEverything'], graphqlTypes: ['mutation'] });
    expect(classifyHttpRequest({ method: 'POST', url, body: '{"query":"mutation { frobnicate }"}' }).actionClass).toBe('reversible-write');
    expect(classifyHttpRequest({ method: 'POST', url, body: 'mutation { refundPayment(id: 1) }' }).actionClass).toBe('financial');
    expect(classifyHttpRequest({ method: 'GET', url: `${url}?query=${encodeURIComponent('{ me { id } }')}` }).graphqlOperations).toEqual(['me']);
    expect(classifyHttpRequest({ method: 'POST', url, body: 'operationName=x&query=' + encodeURIComponent('mutation { volumeDelete(volumeId: 1) }') }).graphqlOperations).toEqual(['volumeDelete']);
  });

  it('a body longer than the cap is cut, and the cut document still names what it can (and is opaque: its end was not read)', () => {
    const pad = ' '.repeat(HTTP_CLASSIFY_MAX_BODY);
    const c = classifyHttpRequest({ method: 'POST', url: 'https://backboard.railway.com/graphql/v2', body: `mutation { volumeDelete(volumeId: "v") ${pad} }` });
    expect(c.graphqlOperations).toEqual(['volumeDelete']);
    expect(c.riskIds).toEqual(['paas.delete', 'shell.opaque']);
  });

  it('a GraphQL mutation hidden past a cut is opaque, never clean (review fix)', () => {
    const url = 'https://backboard.railway.com/graphql/v2';
    const padded = (n: number) => JSON.stringify({ query: `query { me { id } }\n# ${'x'.repeat(n)}\nmutation { volumeDelete(volumeId: "v") }` });
    // Under the document cap: read in full, the vendor rule fires.
    expect(classifyHttpRequest({ method: 'POST', url, body: padded(70_000) }).riskIds).toEqual(['paas.delete']);
    // Past GRAPHQL_MAX_DOCUMENT (262,144): the mutation is never seen, so the request is opaque.
    const cut = classifyHttpRequest({ method: 'POST', url, body: padded(300_000) });
    expect(cut.riskIds).toContain('shell.opaque');
    expect(cut.riskIds).not.toContain('paas.delete');
    // Past the 1 MB body cap on a GraphQL path, whatever the body holds.
    expect(classifyHttpRequest({ method: 'POST', url, body: `{"x":"${'y'.repeat(HTTP_CLASSIFY_MAX_BODY)}"}` }).riskIds).toContain('shell.opaque');
    // A batch past GRAPHQL_MAX_BATCH (256) leaves documents unread.
    const batch = JSON.stringify([...Array.from({ length: 256 }, () => ({ query: '{ me { id } }' })), { query: 'mutation { volumeDelete(volumeId: "v") }' }]);
    expect(classifyHttpRequest({ method: 'POST', url, body: batch }).riskIds).toEqual(['shell.opaque']);
    // A document that does not parse on an endpoint, and a cut document off one.
    expect(classifyHttpRequest({ method: 'POST', url, body: '{"query":"mutation { volumeDelete(volumeId: "}' }).riskIds).toContain('shell.opaque');
    expect(classifyHttpRequest({ method: 'POST', url: 'https://api.example.com/v1/run', body: padded(300_000) }).riskIds).toEqual(['shell.opaque']);
    // An ordinary JSON API and a short query stay clean.
    expect(classifyHttpRequest({ method: 'POST', url: 'https://search.example.com/x', body: '{"query":"red shoes"}' }).riskIds).toEqual([]);
    expect(classifyHttpRequest({ method: 'POST', url, body: '{"query":"{ me { id } }"}' }).riskIds).toEqual([]);
  });

  it('a pull request merge through GitHub\'s API is git.push-default-branch at egress too', () => {
    expect(classifyHttpRequest({ method: 'PUT', url: 'https://api.github.com/repos/acme/app/pulls/7/merge', body: '{"sha":"a","merge_method":"merge"}' }).riskIds).toEqual(['git.push-default-branch']);
    expect(classifyHttpRequest({ method: 'POST', url: 'https://api.github.com/repos/acme/app/merges', body: '{"base":"main","head":"f"}' }).riskIds).toEqual(['git.push-default-branch']);
    expect(classifyHttpRequest({ method: 'GET', url: 'https://api.github.com/repos/acme/app/pulls/7/merge' }).riskIds).toEqual([]);
  });

  it('at egress also on GitHub Enterprise, for routed paths and the branch and merge-queue mutations (P1 review of 6655a638)', () => {
    const merge = (method: string, url: string, body = '') => classifyHttpRequest({ method, url, body }).riskIds;
    expect(merge('PUT', 'https://ghe.example.com/api/v3/repos/acme/app/pulls/7/merge')).toEqual(['git.push-default-branch']);
    expect(merge('PUT', 'https://api.github.com//repos/acme/app/pulls/7/%6derge')).toEqual(['git.push-default-branch']);
    expect(merge('POST', 'https://ghe.example.com/api/graphql', '{"query":"mutation { enqueuePullRequest(input: {pullRequestId: \\"x\\"}) { clientMutationId } }"}')).toEqual(['git.push-default-branch']);
    expect(merge('POST', 'https://api.github.com/graphql', '{"query":"mutation { mergeBranch(input: {repositoryId: \\"r\\", base: \\"main\\", head: \\"f\\"}) { clientMutationId } }"}')).toEqual(['git.push-default-branch']);
    expect(merge('GET', 'https://ghe.example.com/api/v3/repos/acme/app/pulls/7/merge')).toEqual([]);
    expect(merge('POST', 'https://ghe.example.com/api/graphql', '{"query":"query { viewer { login } }"}')).toEqual([]);
  });

  it('helpers: moreSevere and parseRequestUrl', () => {
    expect(moreSevere(classifyHttpMethod('GET'), classifyHttpMethod('DELETE')).actionClass).toBe('irreversible-write');
    expect(moreSevere(classifyHttpMethod('DELETE'), classifyHttpMethod('GET')).actionClass).toBe('irreversible-write');
    expect(parseRequestUrl('example.com')?.href).toBe('http://example.com/');
    expect(parseRequestUrl(new URL('https://a.example/'))?.host).toBe('a.example');
  });

  it('egress policies can read the new attributes: a pack line forbidding volumeDelete works on a batched POST', () => {
    const bundle = compileBundle([
      { policyId: 'p', policySlug: 'egress', version: 1, cedar: starterPack('egress-allowlist')!.cedar, bindingId: 'b', mode: 'enforce' },
      { policyId: 'q', policySlug: 'no-volume-delete', version: 1, cedar: 'permit(principal, action == SwaYantra::Action::"http.request", resource); forbid(principal, action == SwaYantra::Action::"http.request", resource) when { resource.command.http.graphqlOperations.contains("volumeDelete") || resource.command.riskIds.contains("paas.delete") };', bindingId: 'c', mode: 'enforce' },
    ]);
    const principal = { id: 'a', slug: 'bot', runtime: 'custom', riskTier: 'standard' };
    const call = (body: string) => {
      const tool = egressResourceFor(new URL('https://backboard.railway.com/graphql/v2'), 'POST', body);
      return evaluate(bundle, { principal, action: ACTIONS.httpRequest, resource: { id: tool.attributes.host, server: 'egress', name: tool.toolName, actionClass: tool.actionClass, kind: 'egress', attributes: tool.attributes }, context: { arguments: {}, dataClasses: [], approved: false, spendCents: 0 } });
    };
    expect(call(JSON.stringify([{ query: '{ me { id } }' }, { query: 'mutation { x: volumeDelete(volumeId: "v") }' }])).decision).toBe('deny');
    expect(call(JSON.stringify({ query: '{ me { id } }' })).decision).toBe('allow');
  });
});
