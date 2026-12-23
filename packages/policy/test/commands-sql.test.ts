/**
 * The SQL sub-classifier: SQL inside database CLIs,
 * Redis and Mongo commands, the migration tools, and the targets the
 * production signal reads.
 */
import { describe, expect, it } from 'bun:test';
import { classifierContractViolations } from '../src/contract';
import {
  classifyCommand,
  classifyDatabaseCommand,
  classifyMongo,
  classifyRedis,
  classifySql,
  normalise,
  parseCommand,
  redisCommandsFromText,
  targetFrom,
} from '../src/commands/index';

const db = (cmd: string) => classifyDatabaseCommand(normalise(parseCommand(cmd)));
const ids = (cmd: string) => db(cmd).riskIds;
const sql = (text: string) => classifySql(text).riskIds;

describe('classifySql', () => {
  it('detects DROP DATABASE, SCHEMA and TABLE in any case, and only those drops', () => {
    expect(sql('drop table users')).toEqual(['db.drop']);
    expect(sql('DROP TABLE IF EXISTS "Users" CASCADE;')).toEqual(['db.drop']);
    expect(sql('Drop Database app')).toEqual(['db.drop']);
    expect(sql('drop schema public cascade')).toEqual(['db.drop']);
    expect(sql('DROP TEMPORARY TABLE t')).toEqual(['db.drop']);
    expect(sql('DROP OWNED BY app_user')).toEqual(['db.drop']);
    expect(sql('DROP VIEW v; DROP INDEX i; DROP FUNCTION f()')).toEqual([]);
    expect(sql('ALTER TABLE t DROP COLUMN c')).toEqual([]);
    expect(classifySql('drop table t').statements).toEqual([{ verb: 'drop', object: 'table', bounded: true, riskIds: ['db.drop'] }]);
  });

  it('detects TRUNCATE, with or without TABLE and CASCADE', () => {
    expect(sql('TRUNCATE orders CASCADE')).toEqual(['db.truncate']);
    expect(sql('truncate table orders, items restart identity cascade')).toEqual(['db.truncate']);
    expect(sql('GRANT TRUNCATE ON orders TO app')).toEqual(['access.change']);
  });

  it('detects DELETE and UPDATE without WHERE, and with a tautological WHERE', () => {
    expect(sql('DELETE FROM users')).toEqual(['db.delete-unbounded']);
    expect(sql('delete from users;')).toEqual(['db.delete-unbounded']);
    expect(sql('UPDATE users SET admin = true')).toEqual(['db.delete-unbounded']);
    expect(sql('DELETE FROM users WHERE 1=1')).toEqual(['db.delete-unbounded']);
    expect(sql('DELETE FROM users WHERE TRUE')).toEqual(['db.delete-unbounded']);
    expect(sql("DELETE FROM users WHERE 'a' = 'a'")).toEqual(['db.delete-unbounded']);
    expect(sql('DELETE FROM users WHERE id = 7 OR 1 = 1')).toEqual(['db.delete-unbounded']);
    expect(sql('DELETE FROM users WHERE (1=1)')).toEqual(['db.delete-unbounded']);
    expect(sql('DELETE FROM sessions LIMIT 100')).toEqual(['db.delete-unbounded']);
    // a WHERE inside a subquery bounds nothing
    expect(sql('UPDATE t SET a = (SELECT b FROM u WHERE u.id = 1)')).toEqual(['db.delete-unbounded']);
  });

  it('leaves bounded DELETE and UPDATE alone', () => {
    expect(sql('DELETE FROM users WHERE id = 7')).toEqual([]);
    expect(sql('DELETE FROM users WHERE id IN (SELECT id FROM banned)')).toEqual([]);
    expect(sql('UPDATE users SET admin = false WHERE id = 7 RETURNING id')).toEqual([]);
    expect(sql('DELETE FROM users WHERE 1=1 AND id = 7')).toEqual([]);
    expect(sql('DELETE FROM t WHERE CURRENT OF c')).toEqual([]);
  });

  it('is not fooled by keywords in strings, comments, column options or other clauses', () => {
    expect(sql("SELECT 'drop table users; delete from t' AS x")).toEqual([]);
    expect(sql('-- drop table users\nSELECT 1')).toEqual([]);
    expect(sql('/* DROP TABLE users */ SELECT 1')).toEqual([]);
    expect(sql('SELECT 1 /* nested /* DROP TABLE x */ still */')).toEqual([]);
    expect(sql('CREATE TABLE a (id int REFERENCES b ON DELETE CASCADE ON UPDATE CASCADE)')).toEqual([]);
    expect(sql('INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET n = t.n + 1')).toEqual([]);
    expect(sql('SELECT * FROM t FOR UPDATE')).toEqual([]);
    expect(sql('GRANT SELECT, DELETE, UPDATE ON t TO app')).toEqual(['access.change']);
    expect(sql('CREATE TRIGGER x BEFORE DELETE ON t FOR EACH ROW EXECUTE FUNCTION f()')).toEqual([]);
    expect(sql('SELECT "drop", `delete` FROM t')).toEqual([]);
    expect(sql("SELECT $q$ DROP TABLE x $q$")).toEqual([]);
    expect(sql('MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE')).toEqual([]);
  });

  it('classifies every statement of a script, and SQL inside DO blocks, EXECUTE, PREPARE and CTEs', () => {
    expect(sql('BEGIN; DELETE FROM t; COMMIT;')).toEqual(['db.delete-unbounded']);
    expect(sql('SELECT 1; drop table a; truncate b')).toEqual(['db.drop', 'db.truncate']);
    expect(sql('DO $$ BEGIN DELETE FROM t; END $$;')).toEqual(['db.delete-unbounded']);
    expect(sql("DO $body$ BEGIN EXECUTE 'DROP TABLE ' || 'x'; END $body$")).toEqual(['db.drop']);
    expect(sql("PREPARE s FROM 'TRUNCATE t'; EXECUTE s")).toEqual(['db.truncate']);
    expect(sql('WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d')).toEqual(['db.delete-unbounded']);
    expect(sql('WITH old AS (SELECT id FROM t) DELETE FROM t')).toEqual(['db.delete-unbounded']);
    expect(sql('WITH old AS (SELECT id FROM t) DELETE FROM t WHERE id IN (SELECT id FROM old)')).toEqual([]);
    expect(sql('IF x THEN DELETE FROM t; END IF')).toEqual(['db.delete-unbounded']);
  });

  it('runs nothing for EXPLAIN, and classifies EXPLAIN ANALYZE, which executes', () => {
    expect(sql('EXPLAIN DELETE FROM t')).toEqual([]);
    expect(sql('EXPLAIN ANALYZE DELETE FROM t')).toEqual(['db.delete-unbounded']);
  });

  it('reads the statements a psql \\gexec would run', () => {
    expect(sql("SELECT 'DROP TABLE ' || tablename FROM pg_tables \\gexec")).toEqual(['db.drop']);
    expect(sql("SELECT 'hello' \\gexec")).toEqual([]);
  });

  it('reports client shell escapes, never as SQL', () => {
    expect(classifySql('\\! rm -rf ~').shellEscapes).toEqual(['rm -rf ~']);
    expect(classifySql('SELECT 1;\n.shell rm -rf ~').shellEscapes).toEqual(['rm -rf ~']);
    expect(classifySql('system rm -rf ~').shellEscapes).toEqual(['rm -rf ~']);
    expect(classifySql('SYSTEM DROP DNS CACHE').shellEscapes).toEqual([]);
    expect(classifySql('\\dt').shellEscapes).toEqual([]);
  });

  it('reads text both as MySQL and as PostgreSQL, so neither dialect can hide a statement', () => {
    // PostgreSQL standard strings take the backslash literally: the DROP runs there.
    expect(sql("SELECT 'a\\'; DROP TABLE t; --'")).toEqual(['db.drop']);
    // MySQL escapes the quote: `'it\'s'` is one string, and the DROP after it runs.
    expect(sql("SELECT 'it\\'s'; DROP TABLE t")).toEqual(['db.drop']);
    // MySQL executable comments run; PostgreSQL's `#` is an operator, not a comment.
    expect(sql('SELECT 1 /*!50000 ; DROP TABLE t */')).toEqual(['db.drop']);
    expect(sql('SELECT 1\n# 2; DROP TABLE t')).toEqual(['db.drop']);
    // `1--1` is arithmetic in MySQL.
    expect(sql('SELECT 1--1; DROP TABLE t')).toEqual(['db.drop']);
    // MySQL block comments do not nest.
    expect(sql('/* a /* b */ DROP TABLE t; /* */')).toEqual(['db.drop']);
    // Real comments stay comments in both.
    expect(sql('-- DROP TABLE t\nSELECT 1')).toEqual([]);
    expect(sql("SELECT E'a\\'b'")).toEqual([]);
  });

  it('never throws on odd input', () => {
    for (const t of ['', ';;;', "'unterminated", '$$ never closed', '(((', ')))', 'DELETE', 'UPDATE', '\u0000', 'x'.repeat(300_000)]) {
      expect(() => classifySql(t)).not.toThrow();
    }
  });
});

describe('classifyRedis and classifyMongo', () => {
  it('FLUSHALL, FLUSHDB and the destructive @dangerous commands are db.reset', () => {
    for (const argv of [['FLUSHALL'], ['flushdb', 'async'], ['SWAPDB', '0', '1'], ['SHUTDOWN'], ['DEBUG', 'SEGFAULT'], ['CONFIG', 'SET', 'dir', '/tmp'], ['REPLICAOF', 'evil', '6379'], ['CLUSTER', 'RESET'], ['FUNCTION', 'FLUSH'], ['MODULE', 'LOAD', '/x.so'], ['ACL', 'SETUSER', 'bob', 'on', '+@dangerous'], ['acl', 'setuser', 'bob', 'allcommands'], ['EVAL', "redis.call('FLUSHALL')", '0']]) {
      expect({ argv, ids: classifyRedis([argv]).riskIds }).toEqual({ argv, ids: ['db.reset'] });
    }
  });

  it('reads and harmless @dangerous commands are not', () => {
    for (const argv of [['GET', 'k'], ['KEYS', '*'], ['INFO'], ['CONFIG', 'GET', 'dir'], ['REPLICAOF', 'NO', 'ONE'], ['ACL', 'SETUSER', 'ro', 'on', '+@read', '-@dangerous'], ['DEL', 'k'], ['SORT', 'l']]) {
      expect({ argv, ids: classifyRedis([argv]).riskIds }).toEqual({ argv, ids: [] });
    }
  });

  it('splits Redis input into commands, quotes kept and RESP framing skipped', () => {
    expect(redisCommandsFromText('SET "a b" 1\n\nflushall\n*1\n$8\nFLUSHDB')).toEqual([['SET', 'a b', '1'], ['flushall'], ['FLUSHDB']]);
  });

  it('Mongo drops and unfiltered deletes and updates', () => {
    expect(classifyMongo('db.dropDatabase()').riskIds).toEqual(['db.drop']);
    expect(classifyMongo('db.getSiblingDB("app").users.drop()').riskIds).toEqual(['db.drop']);
    expect(classifyMongo('db.runCommand({ drop: "users" })').riskIds).toEqual(['db.drop']);
    expect(classifyMongo('db.users.deleteMany({})').riskIds).toEqual(['db.truncate']);
    expect(classifyMongo('db.users.deleteMany( { } )').riskIds).toEqual(['db.truncate']);
    expect(classifyMongo('db.users.remove({})').riskIds).toEqual(['db.truncate']);
    expect(classifyMongo('db.users.bulkWrite([{ deleteMany: { filter: {} } }])').riskIds).toEqual(['db.truncate']);
    expect(classifyMongo('db.users.updateMany({}, { $set: { admin: true } })').riskIds).toEqual(['db.delete-unbounded']);
    expect(classifyMongo('db.users.deleteMany({ banned: true })').riskIds).toEqual([]);
    expect(classifyMongo('db.users.dropIndex("x"); db.users.find({})').riskIds).toEqual([]);
    expect(classifyMongo('// db.dropDatabase()\ndb.users.find()').riskIds).toEqual([]);
  });
});

describe('database CLIs', () => {
  it('psql -c, mysql -e, sqlite3, duckdb, mongosh --eval and redis-cli operands', () => {
    expect(ids('psql -h db.example.com -c "drop table users"')).toEqual(['db.drop']);
    expect(ids("psql --command='TRUNCATE orders CASCADE' app")).toEqual(['db.truncate']);
    expect(ids('mysql -u root -e "delete from users" app')).toEqual(['db.delete-unbounded']);
    expect(ids('mariadb --execute="DROP DATABASE shop"')).toEqual(['db.drop']);
    expect(ids("sqlite3 app.db 'update users set admin = 1'")).toEqual(['db.delete-unbounded']);
    expect(ids("sqlite3 -cmd 'DROP TABLE t' app.db .tables")).toEqual(['db.drop']);
    expect(ids("duckdb local.duckdb -c 'DROP TABLE t'")).toEqual(['db.drop']);
    expect(ids("mongosh mongodb://m.example.com/app --eval 'db.dropDatabase()'")).toEqual(['db.drop']);
    expect(ids('redis-cli -h cache.example.com -n 2 FLUSHDB')).toEqual(['db.reset']);
    expect(ids('heroku pg:psql -a shop -c "DELETE FROM carts"')).toEqual(['db.delete-unbounded']);
    expect(ids("clickhouse-client --query 'TRUNCATE TABLE events'")).toEqual(['db.truncate']);
    expect(ids("cockroach sql --url postgres://c.example.com:26257/app -e 'DROP TABLE t'")).toEqual(['db.drop']);
  });

  it('reads here-documents, here-strings and echo pipes', () => {
    expect(ids("psql app <<'EOF'\nBEGIN;\nDELETE FROM t WHERE 1=1;\nCOMMIT;\nEOF")).toEqual(['db.delete-unbounded']);
    expect(ids("mysql app <<< 'drop table t'")).toEqual(['db.drop']);
    expect(ids('echo "drop schema public cascade" | psql')).toEqual(['db.drop']);
    expect(ids("printf 'FLUSHALL\\n' | redis-cli")).toEqual(['db.reset']);
    expect(ids("cat <<EOF | mongosh app\ndb.users.deleteMany({})\nEOF")).toEqual(['db.truncate']);
    expect(ids("docker exec -i pg psql -U app <<'SQL'\nTRUNCATE t;\nSQL")).toEqual(['db.truncate']);
  });

  it('looks through wrappers and nested shells', () => {
    expect(ids("sudo -u postgres psql -c 'drop database app'")).toEqual(['db.drop']);
    expect(ids('kubectl exec -it pg-0 -- psql -c "truncate t"')).toEqual(['db.truncate']);
    expect(ids("ssh db-host 'psql -c \"DELETE FROM users\"'")).toEqual(['db.delete-unbounded']);
    expect(ids("bash -c \"echo 'drop table t' | psql\"")).toEqual(['db.drop']);
  });

  it('marks payloads it cannot read, with a label that has no tier', () => {
    const f = db('psql -f wipe.sql').findings[0]!;
    expect(f).toMatchObject({ tool: 'psql', dialect: 'sql', unread: true, riskIds: ['db.run-file'] });
    expect(db('psql app < wipe.sql').findings[0]!.unread).toBe(true);
    expect(db('cat wipe.sql | psql').findings[0]!.unread).toBe(true);
    expect(db('mongosh app cleanup.js').findings[0]!.unread).toBe(true);
  });

  it('reads that are not destructive raise nothing', () => {
    for (const c of ['psql -c "SELECT count(*) FROM users"', 'mysql -e "SHOW TABLES"', "sqlite3 app.db '.schema'", 'redis-cli GET k', "mongosh --eval 'db.users.find({})'", 'psql -c "\\dt"']) {
      expect({ c, ids: ids(c) }).toEqual({ c, ids: [] });
    }
  });

  it("a client's shell escape is shell.opaque, at the approve tier", () => {
    expect(ids("psql -c '\\! rm -rf ~'")).toEqual(['shell.opaque']);
    expect(ids("sqlite3 app.db '.shell rm -rf ~'")).toEqual(['shell.opaque']);
    const out = classifyCommand("psql -c '\\! rm -rf ~'");
    expect(out.command.approveRiskIds).toContain('shell.opaque');
  });
});

describe('migration tools and admin commands', () => {
  it('Prisma: migrate reset, db push, migrate deploy, db execute', () => {
    expect(ids('npx prisma migrate reset --force')).toEqual(['db.reset']);
    expect(ids('pnpm dlx prisma db push')).toEqual(['db.schema-push']);
    expect(ids('prisma db push --force-reset')).toEqual(['db.reset', 'db.schema-push']);
    expect(ids('bunx prisma migrate deploy')).toEqual(['db.schema-push']);
    expect(ids("prisma db execute --stdin --url \"$DATABASE_URL\" <<< 'DROP TABLE t'")).toEqual(['db.drop']);
    expect(ids('prisma migrate status')).toEqual([]);
    expect(ids('prisma generate')).toEqual([]);
  });

  it('Prisma: a shadow database that is production, unresolved or the diffed database is db.shadow-target', () => {
    expect(ids('prisma migrate diff --from-url "$DATABASE_URL" --to-schema-datamodel prisma/schema.prisma --shadow-database-url "$DATABASE_URL" --script')).toEqual(['db.shadow-target']);
    expect(ids('prisma migrate diff --from-migrations prisma/migrations --to-schema-datamodel s.prisma --shadow-database-url postgres://u@db.prod.example.com/app')).toEqual(['db.shadow-target']);
    expect(ids('prisma migrate diff --from-url postgres://db.example.com/app --to-schema-datamodel s.prisma --shadow-database-url postgres://db.example.com/app')).toEqual(['db.shadow-target']);
    expect(ids('prisma migrate diff --from-migrations m --to-schema-datamodel s.prisma --shadow-database-url postgres://localhost:5432/shadow')).toEqual([]);
    expect(ids('SHADOW_DATABASE_URL=postgres://u@prd-db.example.com/app npx prisma migrate dev')).toEqual(['db.shadow-target']);
    expect(ids('prisma migrate dev')).toEqual([]);
  });

  it('drizzle-kit, dropdb, mysqladmin, Heroku, Supabase, Rails, Django, Sequelize and TypeORM', () => {
    expect(ids('npx drizzle-kit push')).toEqual(['db.schema-push']);
    expect(ids('drizzle-kit push:pg --config drizzle.config.ts')).toEqual(['db.schema-push']);
    expect(ids('drizzle-kit migrate')).toEqual(['db.schema-push']);
    expect(ids('drizzle-kit generate')).toEqual([]);
    expect(ids('dropdb -h db.example.com app')).toEqual(['db.drop']);
    expect(ids('mysqladmin -u root -f drop shop')).toEqual(['db.drop']);
    expect(ids('mysqladmin status')).toEqual([]);
    expect(ids('heroku pg:reset DATABASE_URL --confirm shop')).toEqual(['db.reset']);
    expect(ids('supabase db reset --linked')).toEqual(['db.reset']);
    expect(ids('supabase db reset')).toEqual([]);
    expect(ids('supabase db push')).toEqual(['db.schema-push']);
    expect(ids('bin/rails db:drop')).toEqual(['db.drop']);
    expect(ids('RAILS_ENV=production bundle exec rake db:reset')).toEqual(['db.reset']);
    expect(ids('rails db:migrate')).toEqual([]);
    expect(ids('python manage.py flush --noinput')).toEqual(['db.truncate']);
    expect(ids('python3 manage.py reset_db')).toEqual(['db.reset']);
    expect(ids('python manage.py migrate')).toEqual([]);
    expect(ids('npx sequelize-cli db:drop')).toEqual(['db.drop']);
    expect(ids('npx typeorm schema:drop -d src/data-source.ts')).toEqual(['db.drop']);
  });
});

describe('targets', () => {
  it('come from flags, URIs, operands and host variables, and never carry a password', () => {
    const t = (cmd: string) => db(cmd).targets.map(({ source, host, database, unresolved, implicit, ref }) => ({ source, host, database, unresolved, implicit, ref }));
    expect(t('psql -h DB.Prod.Example.com -p 5432 -c "select 1"')).toEqual([{ source: '--host', host: 'db.prod.example.com', database: '', unresolved: false, implicit: false, ref: '' }]);
    // The password is built at run time, so the secret scanners have no literal to flag.
    const pw = ['fixture', 'pw', String(42)].join('-');
    const withPassword = t(`psql 'postgres://app:${pw}@db.example.com:5432/shop' -c 'drop table t'`);
    expect(withPassword).toEqual([{ source: 'operand', host: 'db.example.com', database: 'shop', unresolved: false, implicit: false, ref: '' }]);
    expect(JSON.stringify(db(`psql 'postgres://app:${pw}@db.example.com/shop' -c 'drop table t'`))).not.toContain(pw);
    expect(t('psql "$DATABASE_URL" -c "drop table t"')).toEqual([{ source: 'operand', host: '', database: '', unresolved: true, implicit: false, ref: '$DATABASE_URL' }]);
    expect(t('PGHOST=db.prod.example.com psql -c "select 1"')).toEqual([{ source: 'env:PGHOST', host: 'db.prod.example.com', database: '', unresolved: false, implicit: false, ref: '' }]);
    // psql with no host falls back to PGHOST or a socket: unresolved, which counts as production.
    expect(t('psql app -c "drop table t"')).toEqual([
      { source: 'operand', host: '', database: 'app', unresolved: false, implicit: false, ref: '' },
      { source: 'implicit', host: '', database: '', unresolved: true, implicit: true, ref: '' },
    ]);
    // redis-cli and mongosh default to the local server.
    expect(t('redis-cli FLUSHALL')).toEqual([{ source: 'implicit', host: 'localhost', database: '', unresolved: false, implicit: true, ref: '' }]);
    expect(t('redis-cli -u redis://default:pw@cache.example.com:6379 FLUSHALL')).toEqual([{ source: 'uri', host: 'cache.example.com', database: '', unresolved: false, implicit: false, ref: '' }]);
    expect(t("mongosh 'mongodb+srv://u:pw@cluster0.example.net/app' --eval 'db.dropDatabase()'")).toEqual([{ source: 'operand', host: 'cluster0.example.net', database: 'app', unresolved: false, implicit: false, ref: '' }]);
    expect(t("sqlite3 data/app.db 'drop table t'")).toEqual([{ source: 'operand', host: '', database: 'data/app.db', unresolved: false, implicit: false, ref: '' }]);
  });

  it('targetFrom reads libpq strings, host/db forms and substitutions', () => {
    expect(targetFrom('psql', 'operand', 'host=db.example.com dbname=shop user=x password=y', false)).toMatchObject({ host: 'db.example.com', database: 'shop' });
    expect(targetFrom('mongosh', 'operand', 'm.example.com:27017/app', false)).toMatchObject({ host: 'm.example.com', database: 'app' });
    expect(targetFrom('psql', 'operand', '$(op read op://x/db/url)', false)).toMatchObject({ unresolved: true, ref: '$(…)' });
    expect(targetFrom('psql', '--host', 'user@[::1]:5432', true).host).toBe('::1');
  });
});

describe('classifyCommand with the SQL sub-classifier', () => {
  it('adds the ids to riskIds, sorted, and keeps the contract', () => {
    const out = classifyCommand("psql -c 'drop table a; delete from b'");
    expect(out.command.riskIds).toEqual(['db.delete-unbounded', 'db.drop']);
    // The sub-classifier fills riskIds; 2.2's tierFor sorts them: no production signal, so both are approve.
    expect(out.command.criticalRiskIds).toEqual([]);
    expect(out.command.approveRiskIds).toEqual(['db.delete-unbounded', 'db.drop']);
    expect(classifyCommand("psql $DATABASE_URL -c 'drop table a'").command.criticalRiskIds).toEqual(['db.drop']);
    for (const c of ['psql -c "drop table t"', 'redis-cli flushall', 'npx prisma migrate reset', "psql -c '\\! ls'"]) expect(classifierContractViolations(classifyCommand(c))).toEqual([]);
  });
});
