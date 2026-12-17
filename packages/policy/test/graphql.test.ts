import { describe, expect, it } from 'bun:test';
import { classifyCommand, extractCredentialIntents, graphqlFromRequest, parseHttpHelperArgs } from '../src/commands';
import { classifyHttpRequest } from '../src/verbs';

const url = 'https://backboard.railway.com/graphql/v2';
const classify = (body: unknown) => classifyHttpRequest({ method: 'POST', url, body: JSON.stringify(body) });

describe('GraphQL HTTP helper classification (7.3.4)', () => {
  it('classifies every mutation, not the alias or the requested operationName', () => {
    const body = [
      { query: '{ projectToken { projectId } }' },
      { operationName: 'NotInTheDocument', query: 'mutation Destroy { a: volumeDelete(volumeId: "v") b: projectDelete(id: "p") }' },
    ];
    const result = classify(body);
    expect(result.riskIds).toContain('paas.delete');
    expect(result.graphqlOperations).toEqual(['projectToken', 'volumeDelete', 'projectDelete']);
    expect(graphqlFromRequest(JSON.stringify(body), new URL(url)).operationNames).toEqual(['NotInTheDocument']);
  });

  it('follows named and inline root fragments, including a destructive operation beside a read', () => {
    const result = classify({ operationName: 'Read', query: 'query Read { projectToken { projectId } } mutation Remove { ...F ... on Mutation { b: projectDelete(id:"p") } } fragment F on Mutation { a: volumeDelete(volumeId:"v") }' });
    expect(result.graphqlOperations).toContain('volumeDelete');
    expect(result.graphqlOperations).toContain('projectDelete');
    expect(result.riskIds).toContain('paas.delete');
  });

  it('makes unreadable GraphQL bodies opaque, never a clean POST', () => {
    for (const body of ['{"query":42}', '{"query":', '{"query":"mutation { a: volumeDelete("}', '[{"query":"{ projectToken { projectId } }"}, {}]']) {
      expect({ body, risks: classifyHttpRequest({ method: 'POST', url, body }).riskIds }).toMatchObject({ risks: expect.arrayContaining(['shell.opaque']) });
    }
  });

  it('recognises the helper as an HTTP credential intent without recording its headers or body', () => {
    const command = `swayantra http POST ${url} -H content-type:application/json --data @request.json`;
    const classified = classifyCommand(command);
    expect(classified.command.http).toMatchObject({ method: 'POST', host: 'backboard.railway.com' });
    const intents = extractCredentialIntents({ command, output: classified });
    expect(intents).toContainEqual(expect.objectContaining({ kind: 'http', segment: 0, host: 'backboard.railway.com', method: 'POST', path: '/graphql/v2' }));
  });

  it('shares a strict helper grammar: no ambiguous flags, headers, credentials or silently dropped bodies', () => {
    expect(parseHttpHelperArgs(['post', url, '-H', 'Content-Type: application/json', '--data', '-'])).toEqual({ method: 'POST', url, headers: { 'content-type': 'application/json' }, data: '-' });
    for (const args of [
      ['POST', url, '-H', 'Content-Type: a', '-H', 'content-type: b'],
      ['POST', url, '-H', 'x-test: a\nb'],
      ['POST', url, '--data', 'inline'],
      ['GET', url, '--data', '@x'],
      ['POST', url, '--unknown', 'x'],
    ]) expect(() => parseHttpHelperArgs(args)).toThrow();
  });
});
