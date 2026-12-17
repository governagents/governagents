import { describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { acceptsRequestedLifetime, assumeRole, cleanupCredential, deleteGithubUserToken, exchangeGithubUserCode, githubUserInstallation, githubUserIsAccountAdmin, listInstallationRepositories, ProviderError, createScopedPostgresRole, decryptSecret, POSTGRES_MIN_VERSION_NUM, PostgresVersionRefused, revokePostgresRole, encryptSecret, githubAppJwt, githubInstallationToken, issueFromProvider, oauthToken, quoteIdent, revokeGithubInstallationToken, signV4, signingKey, staticCredential } from '../src/index';

describe('@governagents/broker', () => {
  it('SigV4 matches the AWS test-suite vector (get-vanilla) and signs STS bodies', () => {
    // https://docs.aws.amazon.com/IAM/latest/UserGuide/signature-v4-test-suite.html — get-vanilla
    const signed = signV4({ method: 'GET', url: 'https://example.amazonaws.com/', headers: {}, body: '', accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', region: 'us-east-1', service: 'service', amzDate: '20150830T123600Z' });
    expect(signed.signature).toBe('5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31');
    expect(signed.headers.authorization).toBe('AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31');
    expect(signingKey('wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', '20150830', 'us-east-1', 'iam').toString('hex')).toBe('c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9');
  });

  it('AssumeRole posts a signed form with the scope-down policy and parses the XML', async () => {
    let captured: { url: string; headers: Record<string, string>; body: string } | null = null;
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      captured = { url, headers: init!.headers as Record<string, string>, body: String(init!.body) };
      return new Response('<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAXYZ</AccessKeyId><SecretAccessKey>s3cr3t</SecretAccessKey><SessionToken>tok</SessionToken><Expiration>2030-01-01T00:15:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>', { status: 200 });
    }) as never;
    const cred = await assumeRole({ accessKeyId: 'AKIA1234567890ABCDEF', secretAccessKey: 'x', region: 'eu-west-1', roleArn: 'arn:aws:iam::123:role/agent', roleSessionName: 'bot', durationSeconds: 900, policy: '{"Version":"2012-10-17","Statement":[]}', tags: { agent: 'bot' }, fetchImpl });
    expect(captured!.url).toBe('https://sts.eu-west-1.amazonaws.com/');
    expect(captured!.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIA1234567890ABCDEF\/\d{8}\/eu-west-1\/sts\/aws4_request/);
    const form = new URLSearchParams(captured!.body);
    expect(form.get('Action')).toBe('AssumeRole');
    expect(form.get('Policy')).toContain('Statement');
    expect(form.get('Tags.member.1.Key')).toBe('agent');
    expect(JSON.parse(cred.secret)).toMatchObject({ accessKeyId: 'ASIAXYZ', sessionToken: 'tok' });
    expect(cred.expiresAt.toISOString()).toBe('2030-01-01T00:15:00.000Z');
    expect(cred.inject).toBeNull();
    // A failure carries the status, never the STS message or body.
    const failing = (async () => new Response('<Error><Message>Access denied for arn:aws:iam::123:role/agent</Message></Error>', { status: 403 })) as never;
    const err = await assumeRole({ accessKeyId: 'a', secretAccessKey: 'b', region: 'us-east-1', roleArn: 'arn', roleSessionName: 'x', fetchImpl: failing }).then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(ProviderError);
    expect(err).toMatchObject({ provider: 'aws-sts', status: 403 });
    expect((err as Error).message).toContain('HTTP 403');
    expect((err as Error).message).not.toContain('Access denied');
  });

  it('GitHub App: the JWT verifies with the app key and the installation token is narrowed and revocable', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const jwt = githubAppJwt('12345', pem, new Date('2030-01-01T00:00:00Z'));
    const [h, p, s] = jwt.split('.');
    expect(JSON.parse(Buffer.from(h!, 'base64url').toString())).toEqual({ alg: 'RS256', typ: 'JWT' });
    const claims = JSON.parse(Buffer.from(p!, 'base64url').toString()) as { iss: string; exp: number; iat: number };
    expect(claims.iss).toBe('12345');
    expect(claims.exp - claims.iat).toBe(540);
    expect(crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s!, 'base64url'))).toBe(true);
    const calls: Array<{ url: string; method: string; body: string | undefined; auth: string }> = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      calls.push({ url, method: init?.method ?? 'GET', body: init?.body as string | undefined, auth: (init?.headers as Record<string, string>).authorization });
      if (init?.method === 'DELETE') return new Response(null, { status: 204 });
      return Response.json({ token: 'ghs_abcdefghijklmnopqrstuvwxyz0123', expires_at: '2030-01-01T01:00:00Z', permissions: { contents: 'read' } });
    }) as never;
    const cred = await githubInstallationToken({ appId: '12345', privateKeyPem: pem, installationId: '777', permissions: { contents: 'read' }, repositories: ['app'], fetchImpl });
    expect(calls[0]!.url).toBe('https://api.github.com/app/installations/777/access_tokens');
    expect(JSON.parse(calls[0]!.body!)).toEqual({ permissions: { contents: 'read' }, repositories: ['app'] });
    expect(cred.scope.repositoriesReported).toBe(false);
    expect(calls[0]!.auth.startsWith('Bearer eyJ')).toBe(true);
    expect(cred).toMatchObject({ provider: 'github-app', hint: 'ghs_abcdefgh', scope: { permissions: { contents: 'read' }, repositories: ['app'] }, inject: { header: 'authorization', value: 'Bearer ghs_abcdefghijklmnopqrstuvwxyz0123' } });
    expect(await revokeGithubInstallationToken(cred.secret, { fetchImpl })).toEqual({ confirmed: true, status: 204 });
    expect(calls[1]).toMatchObject({ url: 'https://api.github.com/installation/token', method: 'DELETE' });
    // A 204 is confirmed (the provider accepted the request); anything else is failed with the status only.
    expect(await cleanupCredential(cred, {}, { fetchImpl })).toEqual({ status: 'confirmed', detail: 'HTTP 204' });
    const refusing = (async () => Response.json({ message: 'Bad credentials REVOKE-MARKER' }, { status: 401 })) as never;
    expect(await cleanupCredential(cred, {}, { fetchImpl: refusing })).toEqual({ status: 'failed', detail: 'HTTP 401' });
    expect(await cleanupCredential({ ...cred, secret: null }, {}, { fetchImpl })).toEqual({ status: 'failed', detail: 'no revocation handle' });
  });

  it('OAuth: token exchange and client credentials send the right grant, and the reply becomes a bearer credential', async () => {
    const bodies: URLSearchParams[] = [];
    const fetchImpl = (async (_url: string, init?: RequestInit) => {
      bodies.push(new URLSearchParams(String(init!.body)));
      return Response.json({ access_token: 'at_1234567890abcdef', token_type: 'bearer', expires_in: 300, scope: 'read:issues', issued_token_type: 'urn:ietf:params:oauth:token-type:access_token' });
    }) as never;
    const now = new Date('2030-01-01T00:00:00Z');
    const ex = await oauthToken({ tokenEndpoint: 'https://idp.example/token', clientId: 'c', clientSecret: 's', grant: 'token-exchange', subjectToken: 'subj', scope: 'read:issues', audience: 'api', fetchImpl, now });
    expect(bodies[0]!.get('grant_type')).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
    expect(bodies[0]!.get('subject_token')).toBe('subj');
    expect(bodies[0]!.get('audience')).toBe('api');
    expect(ex).toMatchObject({ secret: 'at_1234567890abcdef', hint: 'at_123456789', inject: { header: 'authorization', value: 'Bearer at_1234567890abcdef' }, scope: { grant: 'token-exchange', scope: 'read:issues' } });
    expect(ex.expiresAt.toISOString()).toBe('2030-01-01T00:05:00.000Z');
    await oauthToken({ tokenEndpoint: 'https://idp.example/token', clientId: 'c', grant: 'client-credentials', scope: 'x', fetchImpl });
    expect(bodies[1]!.get('grant_type')).toBe('client_credentials');
    expect(bodies[1]!.get('client_id')).toBe('c');
    await expect(oauthToken({ tokenEndpoint: 'https://idp.example/token', clientId: 'c', grant: 'token-exchange', fetchImpl })).rejects.toThrow(/subject token/);
  });

  it('OAuth: no expires_in means no lifetime (null, never 900 s); expires_in 3600 is now + 3600 s; a failure carries the status only', async () => {
    const now = new Date('2030-01-01T00:00:00Z');
    const reply = (body: Record<string, unknown>, status = 200) => (async () => Response.json(body, { status })) as never;
    const none = await oauthToken({ tokenEndpoint: 'https://idp.example/token', clientId: 'c', grant: 'client-credentials', fetchImpl: reply({ access_token: 'at_no_lifetime_0123456789', token_type: 'Bearer' }), now });
    expect(none.expiresAt).toBeNull();
    for (const bad of [0, -5, 'soon', null]) {
      const out = await oauthToken({ tokenEndpoint: 'https://idp.example/token', clientId: 'c', grant: 'client-credentials', fetchImpl: reply({ access_token: 'at_odd_lifetime_0123456789', expires_in: bad }), now });
      expect({ bad, expiresAt: out.expiresAt }).toEqual({ bad, expiresAt: null });
    }
    const hour = await oauthToken({ tokenEndpoint: 'https://idp.example/token', clientId: 'c', grant: 'client-credentials', fetchImpl: reply({ access_token: 'at_one_hour_0123456789', expires_in: 3600 }), now });
    expect(hour.expiresAt!.toISOString()).toBe('2030-01-01T01:00:00.000Z');
    const secretText = 'client_secret for tenant acme is wrong: s3cr3t-hint';
    const err = await oauthToken({ tokenEndpoint: 'https://idp.example/token', clientId: 'c', clientSecret: 's', grant: 'client-credentials', fetchImpl: reply({ error: 'invalid_client', error_description: secretText }, 401), now }).then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(ProviderError);
    expect(err).toMatchObject({ provider: 'oauth-exchange', status: 401 });
    expect((err as Error).message).toContain('401');
    expect((err as Error).message).not.toContain(secretText);
    expect((err as Error).message).not.toContain('invalid_client');
  });

  it('GitHub: a failed installation token request carries the status only', async () => {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const err = await githubInstallationToken({ appId: '1', privateKeyPem: pem, installationId: '2', fetchImpl: (async () => Response.json({ message: 'Bad credentials for installation 2' }, { status: 401 })) as never }).then(() => null, (e: unknown) => e);
    expect(err).toMatchObject({ provider: 'github-app', status: 401 });
    expect((err as Error).message).not.toContain('Bad credentials');
  });

  it('requested lifetimes: only AWS, Postgres and Kubernetes accept one', () => {
    expect(['aws-sts', 'postgres-role', 'kubernetes-token'].every(acceptsRequestedLifetime)).toBe(true);
    expect(['oauth-exchange', 'static', 'github-app'].some(acceptsRequestedLifetime)).toBe(false);
  });

  it('scoped Postgres roles: a PG16 check, CREATE ROLE … VALID UNTIL, GRANT … WITH INHERIT TRUE, SET FALSE', async () => {
    const sql: string[] = [];
    const exec = async (s: string) => { sql.push(s); return s.includes('server_version_num') ? [{ v: 160004 }] : []; };
    const cred = await createScopedPostgresRole({ exec, baseRole: 'swayantra_app', host: 'db.internal', port: 5432, database: 'swayantra', ttlSeconds: 600, now: new Date('2030-01-01T00:00:00Z') });
    expect(sql[0]).toBe(`SELECT current_setting('server_version_num')::int AS v`);
    expect(sql[1]).toMatch(/^CREATE ROLE "sy_[0-9a-f]{12}" LOGIN PASSWORD '[A-Za-z0-9_-]{32}' VALID UNTIL '2030-01-01T00:10:00.000Z'$/);
    const u = new URL(cred.secret);
    expect(sql[2]).toBe(`GRANT "swayantra_app" TO "${u.username}" WITH INHERIT TRUE, SET FALSE`);
    expect(sql.some((s) => s.includes('IN ROLE'))).toBe(false);
    expect(u.username).toBe((cred.cleanup as { role: string }).role);
    expect(u.hostname).toBe('db.internal');
    expect(u.pathname).toBe('/swayantra');
    expect(cred.hint).toBe(u.username);
    expect(() => quoteIdent('bad;name')).toThrow();
  });

  it('scoped Postgres roles: servers before PostgreSQL 16, or an unread version, are refused before any role exists', async () => {
    for (const rows of [[{ v: 150008 }], [], undefined]) {
      const sql: string[] = [];
      const exec = async (s: string) => { sql.push(s); return rows; };
      const err = await createScopedPostgresRole({ exec, baseRole: 'swayantra_app', host: 'h', database: 'd', ttlSeconds: 600 }).catch((e) => e);
      expect(err).toBeInstanceOf(PostgresVersionRefused);
      expect(sql).toHaveLength(1);
    }
    expect(POSTGRES_MIN_VERSION_NUM).toBe(160000);
    // A GRANT that fails drops the half-made role and rethrows.
    const sql: string[] = [];
    const exec = async (s: string) => { sql.push(s); if (s.startsWith('GRANT')) throw new Error('permission denied'); return [{ v: 160000 }]; };
    await expect(createScopedPostgresRole({ exec, baseRole: 'swayantra_app', host: 'h', database: 'd', ttlSeconds: 600 })).rejects.toThrow('permission denied');
    expect(sql[3]).toMatch(/^DROP ROLE IF EXISTS "sy_[0-9a-f]{12}"$/);
  });

  it('revokePostgresRole: NOLOGIN, terminate, recount, DROP OWNED, DROP ROLE; unconfirmed while a session remains', async () => {
    const script = (opts: { present?: boolean; remaining?: number; failDrop?: boolean }) => {
      const sql: string[] = [];
      const exec = async (s: string) => {
        sql.push(s);
        if (s.includes('FROM pg_roles')) return opts.present === false ? [] : [{ present: 1 }];
        if (s.includes('count(*)')) return [{ n: opts.remaining ?? 0 }];
        if (s.includes('pg_terminate_backend')) return [{ pid: 7, terminated: true }];
        if (opts.failDrop && s.startsWith('DROP ROLE')) throw new Error('role "sy_abc" cannot be dropped SECRET-MARKER');
        return [];
      };
      return { sql, exec };
    };
    const ok = script({});
    const res = await revokePostgresRole(ok.exec, 'sy_abc');
    expect(res.confirmed).toBe(true);
    expect(res.remainingSessions).toBe(0);
    expect(res.steps.map((s) => s.step)).toEqual(['lookup', 'nologin', 'terminate', 'drop-owned', 'drop-role']);
    expect(ok.sql).toEqual([
      `SELECT 1 AS present FROM pg_roles WHERE rolname = 'sy_abc'`,
      'ALTER ROLE "sy_abc" NOLOGIN',
      `SELECT pid, pg_terminate_backend(pid, 5000) AS terminated FROM pg_stat_activity WHERE usename = 'sy_abc'`,
      `SELECT count(*)::int AS n FROM pg_stat_activity WHERE usename = 'sy_abc'`,
      'DROP OWNED BY "sy_abc"',
      'DROP ROLE IF EXISTS "sy_abc"',
    ]);
    // A session that outlived termination: no drop, unconfirmed, retried later.
    const stuck = script({ remaining: 1 });
    const r2 = await revokePostgresRole(stuck.exec, 'sy_abc');
    expect(r2).toMatchObject({ confirmed: false, remainingSessions: 1 });
    expect(r2.steps.at(-1)).toEqual({ step: 'terminate', ok: false, detail: '1 session(s) remain' });
    expect(stuck.sql.some((s) => s.startsWith('DROP'))).toBe(false);
    // A failed DROP ROLE is unconfirmed, with a fixed reason.
    const r3 = await revokePostgresRole(script({ failDrop: true }).exec, 'sy_abc');
    expect(r3.confirmed).toBe(false);
    expect(JSON.stringify(r3)).not.toContain('SECRET-MARKER');
    expect(r3.steps.at(-1)).toEqual({ step: 'drop-role', ok: false, detail: 'DROP ROLE failed' });
    // An already-dropped role is confirmed without further statements.
    const gone = script({ present: false });
    expect(await revokePostgresRole(gone.exec, 'sy_abc')).toMatchObject({ confirmed: true, remainingSessions: 0 });
    expect(gone.sql.some((s) => s.startsWith('ALTER') || s.startsWith('DROP'))).toBe(false);
    // An exec that returns no rows cannot prove the sessions are gone: unconfirmed.
    expect((await revokePostgresRole(async () => {}, 'sy_abc')).confirmed).toBe(false);
    await expect(revokePostgresRole(ok.exec, "x'; DROP")).rejects.toThrow('invalid identifier');
  });

  it('static credentials, the dispatcher, and at-rest encryption', async () => {
    process.env.SWAYANTRA_CRYPTO_KEY = process.env.SWAYANTRA_CRYPTO_KEY ?? 'unit-test-crypto-key-with-enough-length';
    const st = staticCredential({ secret: 'tok_static_123456' });
    expect(st).toMatchObject({ provider: 'static', hint: 'tok_static_1', inject: { header: 'authorization', value: 'Bearer tok_static_123456' } });
    // A static secret has no provider lifetime; no requested lifetime gives it one.
    expect(st.expiresAt).toBeNull();
    const viaDispatch = await issueFromProvider({ provider: 'static', config: { header: 'x-api-key', prefix: '' }, secrets: { token: 'k' }, scope: {}, ttlSeconds: 60, subject: 'bot' });
    expect(viaDispatch.inject).toEqual({ header: 'x-api-key', value: 'k' });
    expect(viaDispatch.expiresAt).toBeNull();
    await expect(issueFromProvider({ provider: 'github-app', config: {}, secrets: {}, scope: {}, ttlSeconds: 60, subject: 'bot' })).rejects.toThrow(/appId is required/);
    const ct = encryptSecret('{"token":"hunter2"}');
    expect(ct).not.toContain('hunter2');
    expect(decryptSecret(ct)).toBe('{"token":"hunter2"}');
    expect(() => decryptSecret('nope')).toThrow();
  });
});

describe('GitHub operator App helpers', () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  const tokenAnswer = (permissions: Record<string, string> = { metadata: 'read' }) => Response.json({ token: `ghs_${crypto.randomBytes(12).toString('hex')}`, expires_at: new Date(Date.now() + 3_600_000).toISOString(), permissions }, { status: 201 });

  it('an installation token request with repository ids sends repository_ids, never repositories', async () => {
    const bodies: unknown[] = [];
    const fetchImpl = (async (_url: string, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init!.body)));
      return tokenAnswer({ contents: 'write', metadata: 'read' });
    }) as never;
    const cred = await githubInstallationToken({ appId: '1', privateKeyPem: pem, installationId: '2', permissions: { contents: 'write' }, repositories: ['ignored'], repositoryIds: [501], fetchImpl });
    expect(bodies[0]).toEqual({ repository_ids: [501], permissions: { contents: 'write' } });
    expect(cred.scope).toMatchObject({ repositoryIds: [501] });
  });

  it('records the repository ids reported by GitHub instead of silently substituting the request', async () => {
    const fetchImpl = (async () => Response.json({
      token: `ghs_${crypto.randomBytes(12).toString('hex')}`,
      expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      permissions: { contents: 'write' },
      repositories: [{ id: 501, name: 'widgets' }],
    }, { status: 201 })) as never;
    const issued = await githubInstallationToken({ appId: '1', privateKeyPem: pem, installationId: '2', permissions: { contents: 'write' }, repositoryIds: [501, 502], fetchImpl });
    expect(issued.scope.repositoryIds).toEqual([501]);
    expect(issued.scope.repositoryIdsReported).toBe(true);
  });

  it('issueFromProvider: an operator-app config needs exactly the repository ids, positive integers', async () => {
    const fetchImpl = (async () => tokenAnswer()) as never;
    const base = { provider: 'github-app' as const, config: { mode: 'operator-app', appId: '1', installationId: '2' }, secrets: { privateKeyPem: pem }, ttlSeconds: 900, subject: 'agent' };
    await expect(issueFromProvider({ ...base, scope: { repositories: ['x'] } } as never, { fetchImpl })).rejects.toThrow();
    await expect(issueFromProvider({ ...base, scope: { repositoryIds: [-1] } } as never, { fetchImpl })).rejects.toThrow();
    await expect(issueFromProvider({ ...base, scope: { repositoryIds: [1.5] } } as never, { fetchImpl })).rejects.toThrow();
    const ok = await issueFromProvider({ ...base, scope: { repositoryIds: [7] } } as never, { fetchImpl });
    expect(ok.scope).toMatchObject({ repositoryIds: [7] });
  });

  it('listInstallationRepositories pages with per_page=100, uses a metadata-only token and deletes it', async () => {
    const calls: Array<{ method: string; path: string; body: unknown }> = [];
    const page = (n: number, count: number) => Array.from({ length: count }, (_, i) => ({ id: n * 1000 + i, name: `r${n}-${i}`, full_name: `acme/r${n}-${i}`, owner: { login: 'acme' } }));
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      const u = new URL(url);
      calls.push({ method: init?.method ?? 'GET', path: `${u.pathname}${u.search}`, body: init?.body ? JSON.parse(String(init.body)) : null });
      if (u.pathname.endsWith('/access_tokens')) return tokenAnswer();
      if (init?.method === 'DELETE') return new Response(null, { status: 204 });
      const p = Number(u.searchParams.get('page'));
      return Response.json({ total_count: 130, repository_selection: 'selected', repositories: p === 1 ? page(1, 100) : page(2, 30) });
    }) as never;
    const repos = await listInstallationRepositories({ appId: '1', privateKeyPem: pem, installationId: '2', fetchImpl });
    expect(repos).toHaveLength(130);
    // GitHub said nothing about visibility here: unknown, which publication treats as public.
    expect(repos[0]).toEqual({ id: 1000, name: 'r1-0', fullName: 'acme/r1-0', ownerLogin: 'acme', visibility: 'unknown' });
    expect(calls[0]!.body).toEqual({ permissions: { metadata: 'read' } });
    expect(calls.filter((c) => c.path.startsWith('/installation/repositories')).map((c) => c.path)).toEqual(['/installation/repositories?per_page=100&page=1', '/installation/repositories?per_page=100&page=2']);
    expect(calls.at(-1)).toMatchObject({ method: 'DELETE', path: '/installation/token' });
  });

  it('listInstallationRepositories reads each repository\'s visibility: GitHub\'s visibility field, else its private flag, else unknown', async () => {
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/access_tokens')) return tokenAnswer();
      if (init?.method === 'DELETE') return new Response(null, { status: 204 });
      return Response.json({ total_count: 6, repositories: [
        { id: 1, name: 'a', full_name: 'acme/a', private: false, visibility: 'public' },
        { id: 2, name: 'b', full_name: 'acme/b', private: true, visibility: 'private' },
        { id: 3, name: 'c', full_name: 'acme/c', private: true, visibility: 'internal' },
        { id: 4, name: 'd', full_name: 'acme/d', private: true },
        { id: 5, name: 'e', full_name: 'acme/e', private: false },
        { id: 6, name: 'f', full_name: 'acme/f', visibility: 'something-new' },
      ] });
    }) as never;
    const repos = await listInstallationRepositories({ appId: '1', privateKeyPem: pem, installationId: '2', fetchImpl });
    expect(repos.map((r) => r.visibility)).toEqual(['public', 'private', 'internal', 'private', 'public', 'unknown']);
  });

  it('listInstallationRepositories deletes its token even when the list fails', async () => {
    const methods: string[] = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      methods.push(init?.method ?? 'GET');
      if (url.endsWith('/access_tokens')) return tokenAnswer();
      if (init?.method === 'DELETE') return new Response(null, { status: 204 });
      return Response.json({ message: 'Server Error' }, { status: 500 });
    }) as never;
    await expect(listInstallationRepositories({ appId: '1', privateKeyPem: pem, installationId: '2', fetchImpl })).rejects.toBeInstanceOf(ProviderError);
    expect(methods.at(-1)).toBe('DELETE');
  });

  it('the code exchange posts client_id, client_secret and code as query parameters; an error body is a failure', async () => {
    let seen = '';
    const ok = await exchangeGithubUserCode({ clientId: 'Iv1.c', clientSecret: 's', code: 'abc', fetchImpl: (async (url: string, init?: RequestInit) => { seen = `${init!.method} ${url} ${(init!.headers as Record<string, string>).accept}`; return Response.json({ access_token: 'ghu_x', token_type: 'bearer' }); }) as never });
    expect(ok).toBe('ghu_x');
    expect(seen).toBe('POST https://github.com/login/oauth/access_token?client_id=Iv1.c&client_secret=s&code=abc application/json');
    const err = await exchangeGithubUserCode({ clientId: 'Iv1.c', clientSecret: 's', code: 'bad', fetchImpl: (async () => Response.json({ error: 'bad_verification_code', error_description: 'MARKER-desc' })) as never }).then(() => null, (e: unknown) => e as Error);
    expect(err).toBeInstanceOf(ProviderError);
    expect(err!.message).not.toContain('MARKER-desc');
  });

  it('githubUserInstallation finds the installation across pages; githubUserIsAccountAdmin checks the org membership', async () => {
    const full = Array.from({ length: 100 }, (_, i) => ({ id: i + 1, app_id: 5, account: { id: 9, login: 'x', type: 'User' } }));
    const fetchImpl = (async (url: string) => {
      const u = new URL(url);
      if (u.pathname === '/user/installations') return Response.json({ total_count: 101, installations: u.searchParams.get('page') === '1' ? full : [{ id: 4242, app_id: 5, account: { id: 77, login: 'acme', type: 'Organization' }, repository_selection: 'all' }] });
      if (u.pathname === '/user/memberships/orgs/acme') return Response.json({ state: 'active', role: 'admin', organization: { id: 77 } });
      if (u.pathname === '/user/memberships/orgs/other') return Response.json({ message: 'Not Found' }, { status: 404 });
      if (u.pathname === '/user/memberships/orgs/pending') return Response.json({ state: 'pending', role: 'admin', organization: { id: 78 } });
      if (u.pathname === '/user/memberships/orgs/wrongid') return Response.json({ state: 'active', role: 'admin', organization: { id: 1 } });
      return Response.json({}, { status: 404 });
    }) as never;
    const inst = await githubUserInstallation('ghu_x', 4242, { fetchImpl });
    expect(inst).toEqual({ id: 4242, appId: 5, account: { id: 77, login: 'acme', type: 'Organization' }, repositorySelection: 'all' });
    expect(await githubUserInstallation('ghu_x', 999_999, { fetchImpl })).toBeNull();
    const user = { id: 1, login: 'octo' };
    expect(await githubUserIsAccountAdmin('ghu_x', user, inst!.account, { fetchImpl })).toBe(true);
    expect(await githubUserIsAccountAdmin('ghu_x', user, { id: 80, login: 'other', type: 'Organization' }, { fetchImpl })).toBe(false);
    expect(await githubUserIsAccountAdmin('ghu_x', user, { id: 78, login: 'pending', type: 'Organization' }, { fetchImpl })).toBe(false);
    expect(await githubUserIsAccountAdmin('ghu_x', user, { id: 79, login: 'wrongid', type: 'Organization' }, { fetchImpl })).toBe(false);
    expect(await githubUserIsAccountAdmin('ghu_x', user, { id: 1, login: 'octo', type: 'User' }, { fetchImpl })).toBe(true);
    expect(await githubUserIsAccountAdmin('ghu_x', user, { id: 2, login: 'someone', type: 'User' }, { fetchImpl })).toBe(false);
  });

  it('deleteGithubUserToken: DELETE /applications/{client_id}/token with basic auth and the token in the body', async () => {
    let seen: { url: string; method: string; auth: string; body: string } | null = null;
    const done = await deleteGithubUserToken({ clientId: 'Iv1.c', clientSecret: 's', token: 'ghu_x', fetchImpl: (async (url: string, init?: RequestInit) => { seen = { url, method: init!.method!, auth: (init!.headers as Record<string, string>).authorization!, body: String(init!.body) }; return new Response(null, { status: 204 }); }) as never });
    expect(done).toBe(true);
    expect(seen).toEqual({ url: 'https://api.github.com/applications/Iv1.c/token', method: 'DELETE', auth: `Basic ${Buffer.from('Iv1.c:s').toString('base64')}`, body: '{"access_token":"ghu_x"}' });
  });
});

/**
 * PaaS presets and Railway project tokens. The Railway stub answers as the public API does
 * (docs.railway.com/integrations/api; mutations as in the schema the official CLI vendors): HTTP 200 with `data`, or
 * HTTP 200 with an `errors` list.
 */
describe('PaaS presets and the Railway CLI', () => {
  const PROJECT = '5f8a0c4e-1111-4a2b-9c3d-0123456789ab';
  const ENV = '7d2e9b1a-2222-4c3d-8e4f-0123456789ab';
  const TOKEN_ID = '9e1c2b3a-3333-4d5e-9f60-0123456789ab';
  const MINTED = 'rw_project_token_minted_0123456789';
  const API = 'rw_workspace_token_secret_abcdef';
  const ERROR_MARKER = 'RAILWAY-ERROR-MESSAGE-MARKER';
  type Seen = { url: string; headers: Record<string, string>; query: string; variables: Record<string, unknown> };
  const railwayStub = (opts: { scopedTo?: { projectId: string; environmentId: string }; lookupFails?: boolean; createErrors?: boolean; tokens?: Array<{ id: string; name: string }> } = {}) => {
    const seen: Seen[] = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init!.body)) as { query: string; variables: Record<string, unknown> };
      seen.push({ url, headers: init!.headers as Record<string, string>, query: body.query, variables: body.variables });
      if (body.query.includes('projectTokenCreate')) {
        if (opts.createErrors) return Response.json({ data: null, errors: [{ message: ERROR_MARKER }] });
        return Response.json({ data: { projectTokenCreate: MINTED } });
      }
      if (body.query.includes('projectToken {')) {
        if (opts.lookupFails) return Response.json({ data: null, errors: [{ message: 'Not Authorized' }] });
        const scope = opts.scopedTo ?? { projectId: PROJECT, environmentId: ENV };
        return Response.json({ data: { projectToken: { id: TOKEN_ID, ...scope } } });
      }
      if (body.query.includes('projectTokens(')) return Response.json({ data: { projectTokens: { edges: (opts.tokens ?? []).map((t) => ({ node: { ...t, projectId: PROJECT, environmentId: ENV } })) } } });
      if (body.query.includes('projectTokenDelete')) return Response.json({ data: { projectTokenDelete: true } });
      return Response.json({ errors: [{ message: 'unknown' }] }, { status: 400 });
    }) as never;
    return { seen, fetchImpl };
  };

  it('the presets validate: hosts and headers as each provider documents them, inject-only, held to the preset', async () => {
    const { SOURCE_PRESETS, presetFor, presetSource, checkPresetSource } = await import('../src/index');
    expect(SOURCE_PRESETS.map((p) => [p.id, p.hosts.join(','), p.inject, p.headerName, p.delivery])).toEqual([
      ['anthropic-api', 'api.anthropic.com', 'header', 'x-api-key', 'inject-only'],
      ['openai-api', 'api.openai.com', 'authorization-bearer', null, 'inject-only'],
      ['gemini-api', 'generativelanguage.googleapis.com', 'header', 'x-goog-api-key', 'inject-only'],
      ['railway-api-project-token', 'backboard.railway.com', 'header', 'Project-Access-Token', 'inject-only'],
      ['railway-api', 'backboard.railway.com', 'authorization-bearer', null, 'inject-only'],
      ['vercel-api', 'api.vercel.com', 'authorization-bearer', null, 'inject-only'],
      ['supabase-management-api', 'api.supabase.com', 'authorization-bearer', null, 'inject-only'],
      ['fly-machines-api', 'api.machines.dev', 'authorization-bearer', null, 'inject-only'],
    ]);
    for (const p of SOURCE_PRESETS) {
      expect(p.provider).toBe('static');
      expect(p.docs.startsWith('https://')).toBe(true);
      expect(checkPresetSource({ ...presetSource(p.id, { name: p.id, token: 'x' }), headerName: p.headerName })).toEqual({ ok: true });
    }
    const base = presetSource('railway-api-project-token', { name: 'rw', token: 'x' });
    expect(checkPresetSource({ ...base, delivery: 'returned' })).toMatchObject({ ok: false, reason: expect.stringContaining('inject-only') });
    expect(checkPresetSource({ ...base, hosts: ['evil.example'] })).toMatchObject({ ok: false, reason: expect.stringContaining('serves only backboard.railway.com') });
    expect(checkPresetSource({ ...base, hosts: [] })).toMatchObject({ ok: false });
    expect(checkPresetSource({ ...base, inject: 'authorization-bearer', headerName: null })).toMatchObject({ ok: false, reason: expect.stringContaining('Project-Access-Token') });
    expect(checkPresetSource({ ...base, headerName: 'x-api-key' })).toMatchObject({ ok: false });
    expect(checkPresetSource({ ...base, headerName: 'project-access-token' })).toEqual({ ok: true });
    expect(checkPresetSource({ ...base, provider: 'oauth-exchange' })).toMatchObject({ ok: false });
    expect(checkPresetSource({ ...base, config: { preset: 'nope' } })).toMatchObject({ ok: false, reason: 'unknown source preset nope' });
    expect(checkPresetSource({ ...base, config: { preset: base.config.preset, prefix: 'Token ' } })).toMatchObject({ ok: false });
    expect(checkPresetSource({ ...base, config: {} })).toEqual({ ok: true });
    expect(presetFor('vercel-api')?.hosts).toEqual(['api.vercel.com']);
    expect(() => presetSource('nope', { name: 'x', token: 'y' })).toThrow('unknown source preset nope');
  });

  it('Railway create: projectTokenCreate with the source project and environment, the id read back with the token itself', async () => {
    const { railwayProjectToken, RAILWAY_GRAPHQL_ENDPOINT } = await import('../src/index');
    const { seen, fetchImpl } = railwayStub();
    const cred = await railwayProjectToken({ apiToken: API, projectId: PROJECT, environmentId: ENV, leaseId: 'lease-1', fetchImpl });
    expect(seen.map((s) => s.url)).toEqual([RAILWAY_GRAPHQL_ENDPOINT, RAILWAY_GRAPHQL_ENDPOINT]);
    expect(RAILWAY_GRAPHQL_ENDPOINT).toBe('https://backboard.railway.com/graphql/v2');
    expect(seen[0]!.query).toContain('projectTokenCreate(input: $input)');
    expect(seen[0]!.query).toContain('ProjectTokenCreateInput!');
    expect(seen[0]!.variables).toEqual({ input: { projectId: PROJECT, environmentId: ENV, name: 'swayantra-lease-lease-1' } });
    expect(seen[0]!.headers.authorization).toBe('Bearer ' + API);
    expect(seen[0]!.headers['project-access-token']).toBeUndefined();
    // The lookup authenticates with the minted token in Project-Access-Token, never with the workspace token.
    expect(seen[1]!.query).toContain('projectToken { id projectId environmentId }');
    expect(seen[1]!.headers['project-access-token']).toBe(MINTED);
    expect(seen[1]!.headers.authorization).toBeUndefined();
    expect(cred).toMatchObject({ provider: 'railway-project-token', secret: MINTED, expiresAt: null, scope: { projectId: PROJECT, environmentId: ENV }, cleanup: { tokenId: TOKEN_ID, name: 'swayantra-lease-lease-1', projectId: PROJECT, environmentId: ENV }, inject: { header: 'project-access-token', value: MINTED } });
    expect(cred.hint).toBe(MINTED.slice(0, 12));
  });

  it('Railway create: a token scoped elsewhere, or whose id cannot be read, is deleted and never handed out; errors keep no message', async () => {
    const { railwayProjectToken } = await import('../src/index');
    const elsewhere = railwayStub({ scopedTo: { projectId: PROJECT, environmentId: 'other-env' } });
    await expect(railwayProjectToken({ apiToken: API, projectId: PROJECT, environmentId: ENV, fetchImpl: elsewhere.fetchImpl })).rejects.toThrow('not scoped');
    expect(elsewhere.seen.at(-1)!.query).toContain('projectTokenDelete');
    expect(elsewhere.seen.at(-1)!.variables).toEqual({ id: TOKEN_ID });
    const blind = railwayStub({ lookupFails: true, tokens: [{ id: TOKEN_ID, name: 'swayantra-lease-lease-2' }, { id: 'keep-me', name: 'ci' }] });
    await expect(railwayProjectToken({ apiToken: API, projectId: PROJECT, environmentId: ENV, leaseId: 'lease-2', fetchImpl: blind.fetchImpl })).rejects.toThrow('the token was deleted');
    const deletes = blind.seen.filter((s) => s.query.includes('projectTokenDelete'));
    expect(deletes.map((d) => d.variables.id)).toEqual([TOKEN_ID]);
    const list = blind.seen.find((s) => s.query.includes('projectTokens('))!;
    expect(list.variables).toEqual({ projectId: PROJECT, first: 100 });
    const failing = railwayStub({ createErrors: true });
    const err = await railwayProjectToken({ apiToken: API, projectId: PROJECT, environmentId: ENV, fetchImpl: failing.fetchImpl }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProviderError);
    expect(String((err as Error).message)).not.toContain(ERROR_MARKER);
    await expect(railwayProjectToken({ apiToken: API, projectId: 'bad id!', environmentId: ENV, fetchImpl: failing.fetchImpl })).rejects.toThrow('ids are required');
  });

  it('Railway through the dispatch: scoped to one project (a lease cannot ask for another), deleted on release by id or by name', async () => {
    const { intersectScope, scopeCeiling, ScopeRefused } = await import('../src/index');
    const config = { projectId: PROJECT, environmentId: ENV };
    const ceiling = scopeCeiling('railway-project-token', {}, config);
    expect(ceiling).toEqual(config);
    expect(intersectScope('railway-project-token', ceiling, {})).toEqual(config);
    expect(intersectScope('railway-project-token', ceiling, { projectId: PROJECT })).toEqual(config);
    expect(() => intersectScope('railway-project-token', ceiling, { projectId: 'another-project' })).toThrow(ScopeRefused);
    expect(() => intersectScope('railway-project-token', ceiling, { environmentId: 'production-2' })).toThrow('fixed by the source');
    expect(() => intersectScope('railway-project-token', ceiling, { services: ['web'] })).toThrow(ScopeRefused);

    const { seen, fetchImpl } = railwayStub();
    const cred = await issueFromProvider({ provider: 'railway-project-token', config, secrets: { apiToken: API }, scope: ceiling, ttlSeconds: 900, subject: 'deployer', leaseId: 'lease-3' }, { fetchImpl });
    expect(cred.scope).toEqual(config);
    expect(seen[0]!.variables).toEqual({ input: { ...config, name: 'swayantra-lease-lease-3' } });
    await expect(issueFromProvider({ provider: 'railway-project-token', config, secrets: {}, scope: ceiling, ttlSeconds: 900, subject: 'deployer' }, { fetchImpl })).rejects.toThrow('apiToken is required');

    const del = railwayStub();
    expect(await cleanupCredential({ provider: 'railway-project-token', cleanup: cred.cleanup }, { apiToken: API }, { fetchImpl: del.fetchImpl })).toEqual({ status: 'confirmed', detail: 'project token deleted' });
    expect(del.seen).toHaveLength(1);
    expect(del.seen[0]!.query).toContain('projectTokenDelete(id: $id)');
    expect(del.seen[0]!.variables).toEqual({ id: TOKEN_ID });
    expect(del.seen[0]!.headers.authorization).toBe('Bearer ' + API);
    const byName = railwayStub({ tokens: [{ id: TOKEN_ID, name: 'swayantra-lease-lease-3' }] });
    expect(await cleanupCredential({ provider: 'railway-project-token', cleanup: { name: 'swayantra-lease-lease-3', projectId: PROJECT } }, { apiToken: API }, { fetchImpl: byName.fetchImpl })).toEqual({ status: 'confirmed', detail: 'project token deleted (1)' });
    expect(await cleanupCredential({ provider: 'railway-project-token', cleanup: cred.cleanup }, {}, { fetchImpl: del.fetchImpl })).toEqual({ status: 'failed', detail: 'no API token' });
    const refused = (async () => Response.json({ errors: [{ message: ERROR_MARKER }] })) as never;
    const out = await cleanupCredential({ provider: 'railway-project-token', cleanup: cred.cleanup }, { apiToken: API }, { fetchImpl: refused });
    expect(out.status).toBe('failed');
    expect(out.detail).not.toContain(ERROR_MARKER);
  });
});
