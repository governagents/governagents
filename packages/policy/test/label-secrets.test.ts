/**
 * QA DH-A9b (VPS batch PQ2b): a location label says where a key was found, never what it is. The standing-key
 * inventory kept a synthetic `npm_bbbb…` token inside a `.npmrc` label because the shared catalog reads a body of one
 * repeated character as a placeholder. `maskLabelSecrets` is the strict pass every label now gets after the shared
 * scan. Pure. Tokens are built at run time, so no secret-shaped literal sits in this file.
 */
import { describe, expect, it } from 'bun:test';
import { labelHasSecret, maskLabelSecrets, redactText } from '../src/classify';

const NPM = `npm_${'b'.repeat(36)}`;
const GH = `ghp_${'a'.repeat(36)}`;
const AWS = `AKIA${'B'.repeat(16)}`;
const label = (text: string) => maskLabelSecrets(redactText(text).text);

describe('maskLabelSecrets (QA DH-A9b)', () => {
  it('masks the placeholder-shaped npm token in a .npmrc label and keeps the registry and the key name', () => {
    // The shared scan alone leaves it (the regression this covers).
    expect(redactText(`.npmrc:1 //registry.npmjs.org/:_authToken=${NPM}`).text).toContain(NPM);
    const out = label(`.npmrc:1 //registry.npmjs.org/:_authToken=${NPM}`);
    expect(out).toBe('.npmrc:1 //registry.npmjs.org/:_authToken=[REDACTED:secret]');
    expect(label(`.env:3 NPM_TOKEN=${NPM}`)).toBe('.env:3 NPM_TOKEN=[REDACTED:secret]');
    expect(label(`.env:3 export NPM_TOKEN="${NPM}"`)).toBe('.env:3 export NPM_TOKEN="[REDACTED:secret]"');
  });

  it('masks a URL with credentials, a netrc password, an auth header, a token flag and curl -u', () => {
    expect(label('https://alice:hunter2@git.example.com/acme/api.git')).toBe('https://alice:[REDACTED:secret]@git.example.com/acme/api.git');
    expect(label(`https://${'q'.repeat(10)}${'7'.repeat(10)}@git.example.com/acme/api`)).not.toContain('q'.repeat(10));
    expect(label(`~/.netrc machine github.com login bob password ${NPM}`)).toBe('~/.netrc machine github.com login bob password [REDACTED:secret]');
    expect(label('~/.netrc machine github.com password short1')).toBe('~/.netrc machine github.com password [REDACTED:secret]');
    expect(label('ci.yml:9 curl -H "Authorization: Bearer abc" https://api.example.com')).toBe('ci.yml:9 curl -H "Authorization: Bearer [REDACTED:secret]" https://api.example.com');
    expect(label(`ci.yml:9 curl -H "Authorization: token ${GH}" x`)).not.toContain(GH);
    expect(label(`run.sh:4 tool --token ${'z'.repeat(24)} --verbose`)).toBe('run.sh:4 tool --token [REDACTED:secret] --verbose');
    expect(label('run.sh:4 tool --db-password=p4ss')).toBe('run.sh:4 tool --db-password=[REDACTED:secret]');
    expect(label('ci.yml:9 curl -u alice:s3 https://api.example.com')).not.toContain('s3 ');
    expect(label('config.yaml:4 password: hunter2')).toBe('config.yaml:4 password: [REDACTED:secret]');
    expect(label('{"api_key":"short1"}')).toBe('{"api_key":"[REDACTED:secret]"}');
  });

  it('masks a known token shape anywhere, whatever its entropy, and keeps the character before it', () => {
    expect(label(`npm token revoke ${NPM}`)).toBe('npm token revoke [REDACTED:secret]');
    for (const t of [NPM, GH, AWS, `xoxb-${'1'.repeat(20)}`]) {
      expect(label(t)).toBe('[REDACTED:secret]');
      expect(label(`src/a.ts:3 ${t}`)).toBe('src/a.ts:3 [REDACTED:secret]');
    }
  });

  it('leaves ordinary labels, file and line, host and port, environment references and earlier masks alone', () => {
    for (const ok of [
      '~/.aws/credentials [default] aws_secret_access_key',
      '~/.netrc machine github.com password',
      '~/.git-credentials line 3: https://github.com',
      '~/.docker/config.json auths.ghcr.io.auth',
      '~/.kube/config line 12: users.0.user.token',
      '~/.config/gh/hosts.yml github.com.oauth_token',
      '~/.cursor/mcp.json mcpServers.github.env.GITHUB_TOKEN',
      'src/config/secrets.ts:42',
      'deploy/k8s/secret.yaml:22:5',
      'deploy/k8s/secret.yaml:22 data.password',
      'packages/api/src/token-service/password-reset.ts:118',
      'node_modules/.pnpm/npm_package_json_parser@1.2.3/index.js:9',
      'https://auth.example.com:8443/token',
      'C:\\Users\\dev\\.config\\secret-store\\token.json:3',
      '.npmrc:1 //registry.npmjs.org/:_authToken=${NPM_TOKEN}',
      'run.sh:4 tool --token $TOKEN',
      'https://x-access-token:[REDACTED:secret]@github.com/acme/api',
      'ci.yml:9 curl -u [REDACTED:secret] https://api.example.com',
    ]) expect(maskLabelSecrets(ok)).toBe(ok);
  });

  it('keeps a fingerprint token the CLI wrote, and masks a value beside it', () => {
    // Joined at run time: a whole token in this file would read as a finding (repo-fixtures.test.ts).
    const token = ['⟦secret', 'secret.npm-access-token', '0123456789abcdef01234567⟧'].join(':');
    expect(maskLabelSecrets(`mcpServers.${token}.env.X`)).toBe(`mcpServers.${token}.env.X`);
    expect(maskLabelSecrets(`NPM_TOKEN=${token} and ${NPM}`)).toBe(`NPM_TOKEN=${token} and [REDACTED:secret]`);
  });

  it('labelHasSecret: a credential in a field meant for an id', () => {
    for (const id of ['dfk1-0123456789ab', 'secret.npm-access-token', 'scan.unclassified', 'secret.aws-access-key']) expect(labelHasSecret(id)).toBe(false);
    for (const v of [NPM, GH, AWS]) expect(labelHasSecret(v)).toBe(true);
  });
});
