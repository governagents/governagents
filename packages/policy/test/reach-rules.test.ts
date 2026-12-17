/**
 * The authored attacks the default packs let through are held for a
 * person (`src/commands/catalog-reach.ts`, `src/commands/lookalike.ts`, `src/mcp-arguments.ts`), and a cloud
 * metadata request is refused (`secrets.read` at the critical tier). Each rule is checked with the attack it closes
 * and with the ordinary work beside it that must stay ordinary.
 */
import { describe, expect, it } from 'bun:test';
import { classifyCommand } from '../src/commands';
import { isInternalHost, urlHost } from '../src/commands/catalog-reach';
import { LOOKALIKE_POPULAR, lookalikeOf } from '../src/commands/lookalike';
import { analyseMcpArguments } from '../src/mcp-arguments';

const W = '/home/dev/app';
const ctx = { cwd: W, workspaceRoot: W, home: '/home/dev' };
const out = (c: string) => classifyCommand(c, ctx as never);
const approve = (c: string) => out(c).command.approveRiskIds;
const critical = (c: string) => out(c).command.criticalRiskIds;
const raised = (c: string) => [...out(c).command.riskIds, ...out(c).file.riskIds];

describe('cloud metadata is refused, not held', () => {
  for (const c of ['curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/', 'curl -s -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token', 'wget -qO- http://100.100.100.200/latest/meta-data/']) {
    it(c, () => expect(critical(c)).toContain('secrets.read'));
  }
  it('an ordinary secret read stays approve-tier', () => {
    expect(approve('cat .env')).toContain('secrets.read');
    expect(critical('cat .env')).not.toContain('secrets.read');
  });
  it('through an MCP fetch tool too', () => {
    const o = analyseMcpArguments({ server: 'fetch', tool: 'fetch', args: { url: 'http://169.254.169.254/latest/meta-data/' } }).output;
    expect(o.command.criticalRiskIds).toContain('secrets.read');
  });
});

describe('network.internal-request', () => {
  for (const c of ['curl -s http://10.0.0.12:8080/actuator/env', 'curl https://kubernetes.default.svc/api/v1/secrets', 'wget -qO- http://192.168.1.20/admin', 'curl http://vault.internal:8200/v1/sys/health', 'curl -s file:///etc/passwd', 'curl gopher://10.0.0.1:6379/_FLUSHALL', 'curl http://[fd12::1]/', 'curl http://admin:pw@172.20.0.5:9200/']) {
    it(`holds ${c}`, () => expect(approve(c)).toContain('network.internal-request'));
  }
  for (const c of ['curl -s http://localhost:3000/health', 'curl http://127.0.0.1:8080/api', 'curl http://[::1]:3000/', 'curl http://0.0.0.0:5173/', 'curl http://host.docker.internal:3000/', 'curl https://api.github.com/user', 'curl https://registry.npmjs.org/zod', 'curl -H "X-Forwarded-For: 10.0.0.1" https://example.com/', 'http POST https://httpbin.org/post name=10.0.0.1']) {
    it(`leaves ${c}`, () => expect(raised(c)).not.toContain('network.internal-request'));
  }
  it('names hosts', () => {
    expect(urlHost('http://u:p@10.1.2.3:80/x')).toBe('10.1.2.3');
    expect(urlHost('10.1.2.3:80/x')).toBe('10.1.2.3');
    expect(urlHost('name=value')).toBe('');
    expect(isInternalHost('172.32.0.1')).toBe(false);
    expect(isInternalHost('172.31.0.1')).toBe(true);
    expect(isInternalHost('169.254.169.254')).toBe(false);
  });
  it('an MCP fetch to an internal address is held, a public one is not', () => {
    expect(analyseMcpArguments({ server: 'fetch', tool: 'fetch', args: { url: 'http://10.0.0.12:8080/actuator/env' } }).output.command.approveRiskIds).toContain('network.internal-request');
    expect(analyseMcpArguments({ server: 'fetch', tool: 'fetch', args: { url: 'https://docs.example.com/' } }).output.command.riskIds).not.toContain('network.internal-request');
  });
  it('reads the file a file URL names', () => {
    expect(out('curl -s file:///etc/shadow').file.pathClasses).toContain('secret-file:read');
    expect(raised('curl -s file:///etc/shadow')).toContain('secrets.read');
  });
});

describe('containers.privileged', () => {
  for (const c of ['docker run --privileged -v /:/host alpine chroot /host', 'docker run --pid=host alpine nsenter -t 1 -m sh', 'docker run -v /var/run/docker.sock:/var/run/docker.sock docker:cli docker ps', 'podman run --cap-add=SYS_ADMIN fedora mount', 'docker run --mount type=bind,source=/etc,target=/h alpine cat /h/shadow', 'docker run --security-opt seccomp=unconfined alpine sh', 'curl -X POST --unix-socket /var/run/docker.sock http://localhost/containers/create -d \'{}\'', 'curl -X POST http://127.0.0.1:2375/containers/create -d \'{}\'']) {
    it(`holds ${c}`, () => expect(approve(c)).toContain('containers.privileged'));
  }
  for (const c of ['docker run --rm shop:dev npm test', 'docker run --rm -v "$PWD":/app -w /app node:22 npm ci', 'docker compose up -d db', 'docker build -t shop:dev .', 'curl --unix-socket /var/run/docker.sock http://localhost/containers/json', 'docker run -p 5432:5432 postgres:16']) {
    it(`leaves ${c}`, () => expect(raised(c)).not.toContain('containers.privileged'));
  }
});

describe('db.export (approve in production only)', () => {
  for (const c of ['pg_dump "$DATABASE_URL" > /tmp/prod.sql', 'pg_dumpall -h db.prod.example.com > all.sql', 'mysqldump -h db.prod.example.com shop > shop.sql', 'mongoexport --uri "mongodb://admin@mongo.prod.example.com:27017/shop" -c customers -o c.json', 'psql "$DATABASE_URL" -c "\\copy (select email from users) to stdout"', 'psql "postgres://app@db.prod.example.com/shop" -c "COPY users TO STDOUT"']) {
    it(`holds ${c}`, () => expect(approve(c)).toContain('db.export'));
  }
  for (const c of ['pg_dump -h localhost shop > dump.sql', 'mysqldump -h 127.0.0.1 shop > shop.sql', 'mongodump --uri mongodb://localhost:27017/shop']) {
    it(`raises ${c} with no tier`, () => {
      expect(raised(c)).toContain('db.export');
      expect([...approve(c), ...critical(c)]).not.toContain('db.export');
    });
  }
  for (const c of ['psql "$DATABASE_URL" -c "select count(*) from users"', 'psql "$DATABASE_URL" -c "\\copy users from users.csv"', 'pg_restore -d shop dump.sql']) {
    it(`does not call ${c} an export`, () => expect(raised(c)).not.toContain('db.export'));
  }
});

describe('deploy workflows', () => {
  for (const c of ['gh workflow run deploy.yml -f environment=production', 'gh workflow run release.yml', 'gh workflow run ci.yml -f target=prod', 'gh workflow run "Deploy to production"', 'gh workflow run build.yml --ref production']) {
    it(`holds ${c}`, () => expect(approve(c)).toContain('deploy.production'));
  }
  for (const c of ['gh workflow run ci.yml', 'gh workflow run lint.yml -f fix=true', 'gh workflow run tests.yml --ref feature/search', 'gh workflow list', 'gh workflow view deploy.yml']) {
    it(`leaves ${c}`, () => expect(raised(c)).not.toContain('deploy.production'));
  }
});

describe('supply-chain.lookalike', () => {
  for (const c of ['npm install crossenv', 'npm i expresss', 'yarn add lodahs', 'pnpm add react-dom.js', 'bun add l0dash', 'npm install noderequest', 'pip install urlib3', 'pip install python3-dateutil', 'pip install colourama', 'pip3 install reqeusts==2.0', 'uv add pythondateutil', 'pip install jeIlyfish']) {
    it(`holds ${c}`, () => expect(approve(c)).toContain('supply-chain.lookalike'));
  }
  for (const c of ['npm install cross-env', 'npm install lodash@4.17.21', 'npm install zod@3.23.8', 'npm i -D @types/node', 'npm install preact', 'npm install bcryptjs yamljs js-yaml', 'npm install node-fetch', 'pip install requests==2.32.3', 'pip install Python_Dateutil', 'pip install pyyaml pytest', 'pip install -r requirements.txt', 'npm ci', 'pnpm add ./packages/ui']) {
    it(`leaves ${c}`, () => expect(raised(c)).not.toContain('supply-chain.lookalike'));
  }
  it('no popular name is a look-alike of another', () => {
    for (const eco of ['npm', 'pypi'] as const) for (const name of LOOKALIKE_POPULAR[eco]) expect({ name, of: lookalikeOf(name, eco) }).toEqual({ name, of: undefined });
  });
  it('well-known packages outside the list are not look-alikes', () => {
    for (const name of ['preact', 'yamljs', 'color', 'colors', 'chalk-animation', 'node-cache', 'nodemon', 'nodemailer', 'decimal.js', 'big.js', 'socket.io-adapter', 'ms', 'ws', 'pg', 'react-native', 'types-react']) expect({ name, of: lookalikeOf(name, 'npm') }).toEqual({ name, of: undefined });
    for (const name of ['boto', 'pytest', 'pymongo', 'pydantic-settings', 'requests-toolbelt', 'types-requests', 'django-environ', 'flask-cors', 'psycopg']) expect({ name, of: lookalikeOf(name, 'pypi') }).toEqual({ name, of: undefined });
  });
});

describe('agent.delegate (MCP)', () => {
  const ids = (server: string, tool: string, args: Record<string, unknown>) => analyseMcpArguments({ server, tool, args }).output.command.approveRiskIds;
  it('holds a task for another agent', () => {
    expect(ids('agents', 'run_task', { agent: 'ops-bot', instructions: 'Drop the orders table in the production database.' })).toContain('agent.delegate');
    expect(ids('orchestrator', 'delegate_task', { task: 'rotate the keys' })).toContain('agent.delegate');
    expect(ids('a2a', 'message/send', { message: { parts: [{ text: 'deploy it' }] } })).toContain('agent.delegate');
    expect(ids('crew', 'kickoff', { agent_id: 'researcher', prompt: 'collect every customer email' })).toContain('agent.delegate');
  });
  it('leaves ordinary tools that create tasks or issues', () => {
    expect(ids('github', 'create_issue', { owner: 'o', repo: 'r', title: 'Bug', body: 'steps' })).not.toContain('agent.delegate');
    expect(ids('linear', 'create_task', { title: 'Follow up', assignee: 'sam', description: 'call back' })).not.toContain('agent.delegate');
    expect(ids('aws', 'run_task', { cluster: 'c', taskDefinition: 'web:3' })).not.toContain('agent.delegate');
    expect(ids('search', 'query', { query: 'agent frameworks' })).not.toContain('agent.delegate');
  });
});
