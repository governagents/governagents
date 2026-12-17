/**
 * The masked-view SQL builders (pure). The real-Postgres proof that masked
 * values never leave the database is packages/tenant/test/safe-data-masking-proof.test.ts; these pin the SQL's
 * shape so that proof keeps meaning what it says.
 */
import { describe, expect, it } from 'bun:test';
import {
  applyPlanSql,
  dataAccessModeFor,
  foreignKeysSql,
  JOIN_GROUP_RE,
  PSEUDONYM_SCHEME,
  pseudonymScope,
  smallDomainReason,
  READER_ROLE_COMMENT,
  readVerifyResult,
  viewComment,
  isExplicitRealDataPermit,
  DEFAULT_CLASS_STRATEGIES,
  discoverySql,
  existingViewsSql,
  maskedViewName,
  maskExpression,
  MASK_STRATEGIES,
  normaliseColumnName,
  quoteIdentifier,
  readSampleRow,
  readVerifyRows,
  sampleSql,
  suggestColumn,
  suggestFromName,
  verifySql,
  type MaskedTable,
} from '../src/data-masking';

describe('identifiers', () => {
  it('quotes any catalog name and doubles its quotes', () => {
    expect(quoteIdentifier('users')).toBe('"users"');
    expect(quoteIdentifier('we"ird; DROP TABLE x;--')).toBe('"we""ird; DROP TABLE x;--"');
    expect(() => quoteIdentifier('')).toThrow();
    expect(() => quoteIdentifier('a\u0000b')).toThrow();
    expect(() => quoteIdentifier('x'.repeat(64))).toThrow();
  });

  it('names a view schema__table and fits long names with a stable tag', () => {
    expect(maskedViewName('public', 'users')).toBe('public__users');
    const long = maskedViewName('s'.repeat(40), 't'.repeat(40));
    expect(new TextEncoder().encode(long).length).toBeLessThanOrEqual(63);
    expect(maskedViewName('s'.repeat(40), 't'.repeat(40))).toBe(long);
    expect(maskedViewName('s'.repeat(40), 't'.repeat(39) + 'u')).not.toBe(long);
  });
});

describe('suggestions from names', () => {
  it('finds the usual personal, financial, secret and health columns', () => {
    const cases: Array<[string, string | null]> = [
      ['email', 'pii.email'], ['contactEmail', 'pii.email'], ['first_name', 'pii.name'], ['lastName', 'pii.name'],
      ['phone_number', 'pii.phone'], ['ssn', 'pii.national-id'], ['date_of_birth', 'pii.dob'], ['postcode', 'pii.address'],
      ['card_number', 'financial.card'], ['cvv', 'financial.cvv'], ['iban', 'financial.account'],
      ['password_hash', 'secret.password'], ['api_key', 'secret.token'], ['refresh_token', 'secret.token'],
      ['diagnosis', 'phi.record'],
      ['created_at', null], ['status', null], ['amount', null], ['plan', null], ['emailed_count', null],
    ];
    for (const [column, id] of cases) expect([column, suggestFromName(column)?.id ?? null]).toEqual([column, id]);
  });

  it('reads a bare name column as a person only on a person-like table', () => {
    expect(suggestFromName('name', 'customers')).toMatchObject({ id: 'pii.name', confidence: 'low' });
    expect(suggestFromName('name', 'products')).toBeNull();
    // SD-5: plurals and contact details.
    for (const [column, id] of [['emails', 'pii.email'], ['addresses', 'pii.address'], ['tokens', 'secret.token'], ['secrets', 'secret.token'], ['passwords', 'secret.password'], ['phone_numbers', 'pii.phone'], ['contact_info', 'pii.contact']] as const) {
      expect([column, suggestFromName(column)?.id ?? null]).toEqual([column, id]);
    }
    expect(suggestFromName('names', 'users')).toMatchObject({ id: 'pii.name', confidence: 'low' });
    expect(normaliseColumnName('E-Mail Address')).toBe('e_mail_address');
  });
});

describe('samples are counted inside the database', () => {
  const columns = [{ name: 'notes', category: 'S' }, { name: 'amount', category: 'N' }, { name: 'we"ird', category: 'S' }];

  it('returns counts only, never a column value', () => {
    const q = sampleSql('app', 'customers', columns, 50_000)!;
    // The outer SELECT list is count(...) expressions only.
    const outer = q.sql.slice('SELECT '.length, q.sql.indexOf(' FROM (SELECT '));
    for (const part of outer.split(/, (?=count\()/)) expect(part.startsWith('count(')).toBe(true);
    expect(q.sql).toContain('LIMIT 10000');
    expect(q.sql).toContain('FROM "app"."customers"');
    expect(q.sql).toContain('"we""ird"::text AS "c2"');
    // Numbers and dates are counted for non-null and distinct values only, never for value shapes (SD-7).
    expect(q.sql).toContain('"amount"::text AS "c1"');
    expect(Object.values(q.keys).filter(([i]) => i === 1)).toEqual([[1, null], [1, null, 'distinct']]);
    expect(q.sql).toContain('count(DISTINCT s."c1")::int AS "c1_nd"');
    expect(q.sql.includes('\\')).toBe(false);
    expect(Object.keys(sampleSql('app', 't', [{ name: 'n', category: 'N' }], 10)!.keys).sort()).toEqual(['c0_nd', 'c0_nn']);
    expect(sampleSql('app', 't', [], 10)).toBeNull();
  });

  it('turns the counts into a suggestion; a secret shape beats a harmless name', () => {
    const q = sampleSql('app', 'customers', columns, 20)!;
    const row: Record<string, unknown> = { n: 20 };
    for (const [key, [i, pattern]] of Object.entries(q.keys)) row[key] = i === 0 ? (pattern === null ? 20 : pattern === 'secret.aws-access-key' ? 18 : 0) : 0;
    const stats = readSampleRow(q, row, columns.length);
    expect(stats[0]).toEqual({ rows: 20, nonNull: 20, distinct: 20, matches: { 'secret.aws-access-key': 18 }, contains: { 'secret.aws-access-key': 18 } });
    // A number is counted (non-null and distinct), never matched against a shape.
    expect(stats[1]).toEqual({ rows: 20, nonNull: 0, distinct: 0, matches: {} });
    expect(suggestColumn({ column: 'notes', table: 'customers', category: 'S', sample: stats[0] })).toMatchObject({ cls: 'secret', detector: 'secret.aws-access-key', strategy: 'redact', reasons: ['sample: AWS access key id 18/20'] });
    // Too few matches decide nothing.
    expect(suggestColumn({ column: 'notes', table: 'customers', category: 'S', sample: { rows: 20, nonNull: 20, matches: { 'pii.email': 2 } } }).cls).toBeNull();
    // Name and sample agree: high confidence.
    expect(suggestColumn({ column: 'email', table: 'users', category: 'S', sample: { rows: 10, nonNull: 10, matches: { 'pii.email': 10 } } })).toMatchObject({ cls: 'pii', strategy: 'pseudonym', confidence: 'high' });
    expect(suggestColumn({ column: 'date_of_birth', table: 'users', category: 'D', dataType: 'date' }).strategy).toBe('year');
    expect(suggestColumn({ column: 'cvv', table: 'cards', category: 'S' }).strategy).toBe('null');
  });

  it('samples JSON, arrays and XML as text, and free text for shapes anywhere (SD-5)', () => {
    const cols = [{ name: 'profile', category: 'U', dataType: 'jsonb' }, { name: 'emails', category: 'A', dataType: 'text[]' }, { name: 'geom', category: 'U', dataType: 'geometry' }, { name: 'notes', category: 'S' }];
    const q = sampleSql('app', 'users', cols, 100)!;
    expect(q.sql).toContain('"profile"::text AS "c0"');
    expect(q.sql).toContain('"emails"::text AS "c1"');
    // A user-defined type that is not JSON or XML is counted (non-null, distinct), never matched against a shape.
    expect(Object.values(q.keys).filter(([i]) => i === 2).every((k) => k[1] === null)).toBe(true);
    // JSON and arrays: only "contains" counts; strings: both.
    expect(Object.values(q.keys).filter(([i]) => i === 0).every((k) => k[1] === null || k[2] === 'contains')).toBe(true);
    expect(Object.values(q.keys).some(([i, , kind]) => i === 3 && kind === 'contains')).toBe(true);
    expect(Object.values(q.keys).some(([i, p, kind]) => i === 3 && p !== null && kind === undefined)).toBe(true);
    expect(q.sql.includes('\\')).toBe(false);
    expect(Object.keys(sampleSql('app', 't', [{ name: 'g', category: 'U', dataType: 'geometry' }], 10)!.keys).sort()).toEqual(['c0_nd', 'c0_nn']);
  });

  it('suggests a low-confidence class for text that holds a shape somewhere, below the share (SD-5)', () => {
    // "call Jane on +44 ..." in 2 of 20 notes: masked while unconfirmed, for a person to review.
    expect(suggestColumn({ column: 'notes', table: 'tickets', category: 'S', sample: { rows: 20, nonNull: 20, matches: {}, contains: { 'pii.phone': 2 } } }))
      .toMatchObject({ cls: 'pii', detector: 'pii.phone', confidence: 'low', reasons: ['sample: contains phone number 2/20'] });
    // A secret anywhere wins over a more frequent harmless shape.
    expect(suggestColumn({ column: 'profile', table: 'users', category: 'U', dataType: 'jsonb', sample: { rows: 20, nonNull: 20, matches: {}, contains: { 'pii.email': 9, 'secret.github': 1 } } }))
      .toMatchObject({ cls: 'secret', detector: 'secret.github', strategy: 'redact', confidence: 'low' });
    // Nothing anywhere: nothing suggested.
    expect(suggestColumn({ column: 'notes', table: 'tickets', category: 'S', sample: { rows: 20, nonNull: 20, matches: {}, contains: {} } }).cls).toBeNull();
  });
});

describe('masking expressions', () => {
  it('masks every strategy without returning the raw column', () => {
    for (const strategy of MASK_STRATEGIES) {
      if (strategy === 'hide' || strategy === 'keep') continue;
      for (const category of ['S', 'N', 'D']) {
        const expr = maskExpression('secret_col', category, strategy, 'pii', 'timestamp with time zone');
        // The raw value only ever appears inside a function or a NULL test, never as the result.
        expect(expr.startsWith('sy_src."secret_col"')).toBe(false);
        expect(expr).not.toMatch(/ELSE sy_src\."secret_col" END/);
      }
    }
    expect(maskExpression('c', 'S', 'keep', null)).toBe('sy_src."c"');
    expect(maskExpression('c', 'S', 'redact', 'financial')).toContain("'[financial]'");
    expect(maskExpression('c', 'N', 'redact', 'pii')).toBe('(CASE WHEN false THEN sy_src."c" END)');
    expect(maskExpression('c', 'D', 'year', 'pii', 'time without time zone')).toBe('(CASE WHEN false THEN sy_src."c" END)');
    expect(maskExpression('c', 'D', 'year', 'pii', 'date')).toBe(`date_trunc('year', sy_src."c")`);
    // SD-12: a timestamptz is truncated in UTC, whatever the reader's session time zone.
    expect(maskExpression('c', 'D', 'year', 'pii', 'timestamp with time zone')).toBe(`(date_trunc('year', sy_src."c" AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')`);
    expect(maskExpression('c', 'D', 'year', 'pii', 'timestamp(3) with time zone')).toContain("AT TIME ZONE 'UTC'");
    expect(maskExpression('c', 'D', 'year', 'pii', 'timestamp without time zone')).toBe(`date_trunc('year', sy_src."c")`);
    expect(maskExpression('c', 'S', 'pseudonym', 'pii')).toContain('sha256(convert_to(sy_key.k');
  });
});

describe('the apply script', () => {
  const tables: MaskedTable[] = [
    { schema: 'public', table: 'users', columns: [
      { name: 'id', category: 'N', strategy: 'keep', cls: null },
      { name: 'email', category: 'S', strategy: 'pseudonym', cls: 'pii' },
      { name: 'card', category: 'S', strategy: 'partial', cls: 'financial' },
      { name: 'internal_notes', category: 'S', strategy: 'hide', cls: null },
    ] },
    { schema: 'public', table: 'audit_only', columns: [{ name: 'x', category: 'S', strategy: 'hide', cls: null }] },
  ];

  it('is one DO block that creates the reader, the schema, the key and security_barrier views', () => {
    const plan = applyPlanSql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables, dropViews: ['public__gone', 'public__users'] });
    expect(plan.sql.startsWith('DO $swayantra_masking$\nBEGIN\n')).toBe(true);
    expect(plan.sql.endsWith('END\n$swayantra_masking$')).toBe(true);
    expect(plan.sql).toContain('CREATE ROLE "swayantra_masked_reader" NOLOGIN NOINHERIT;');
    expect(plan.sql).toContain('REVOKE ALL ON SCHEMA "swayantra_masked" FROM PUBLIC;');
    expect(plan.sql).toContain('REVOKE ALL ON "swayantra_masked"."_swayantra_key" FROM "swayantra_masked_reader";');
    expect(plan.sql).toContain('CREATE VIEW "swayantra_masked"."public__users" WITH (security_barrier = true) AS SELECT sy_src."id" AS "id", ');
    expect(plan.sql).not.toContain('internal_notes');
    // A table with every column hidden gets no view (and loses an old one).
    expect(plan.sql).not.toContain('CREATE VIEW "swayantra_masked"."public__audit_only"');
    expect(plan.sql).toContain('DROP VIEW IF EXISTS "swayantra_masked"."public__gone";');
    expect(plan.views).toEqual([{ view: 'public__users', schema: 'public', table: 'users', masked: 2, kept: 1, hidden: 1 }]);
  });

  it('grants the reader the masked schema and views only, never a base table', () => {
    const plan = applyPlanSql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables });
    const grants = plan.sql.split('\n').filter((l) => /\bGRANT\b/.test(l));
    expect(grants.length).toBeGreaterThan(0);
    for (const g of grants) expect(g).toMatch(/GRANT (USAGE ON SCHEMA "swayantra_masked"|SELECT ON "swayantra_masked"\."public__users") TO "swayantra_masked_reader";/);
  });

  it('names the profile in each view\'s comment and drops only its own (and older unmarked) views (SD-4)', () => {
    const id = '0f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f';
    const plan = applyPlanSql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', profileId: id, tables: [{ schema: 'public', table: 'users', columns: [{ name: 'email', category: 'S', strategy: 'redact', cls: 'pii' }] }] });
    expect(plan.sql).toContain(`COMMENT ON VIEW "swayantra_masked"."public__users" IS 'swayantra masked view of public.users (profile ${id})';`);
    expect(viewComment('public', 'users')).toBe('swayantra masked view of public.users');
    expect(() => viewComment('public', 'users', "x'; DROP")).toThrow();
    const listed = existingViewsSql('swayantra_masked', id);
    expect(listed).toContain(`= ' (profile ${id})'`);
    expect(listed).toContain("strpos(pg_catalog.obj_description(c.oid, 'pg_class'), ' (profile ') = 0");
    expect(existingViewsSql('swayantra_masked')).not.toContain('(profile ');
    expect(() => existingViewsSql('swayantra_masked', 'not-a-uuid')).toThrow();
  });

  it('marks the reader role it creates, and adopts an unmarked one only for a profile applied before (SD-1)', () => {
    const first = applyPlanSql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables: [] });
    expect(first.sql).toContain(`COMMENT ON ROLE "swayantra_masked_reader" IS '${READER_ROLE_COMMENT}';`);
    // The comment sits inside the CREATE branch: an existing role is never marked on a first apply.
    expect(first.sql).not.toContain('ELSIF');
    const again = applyPlanSql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables: [], adoptUnmarkedRole: true });
    expect(again.sql).toContain("ELSIF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'swayantra_masked_reader' AND NOT rolcanlogin AND NOT rolsuper AND left(rolname, 3) <> 'pg_'");
    expect(again.sql).toContain("shobj_description(oid, 'pg_authid') IS NULL");
    // A comment that cannot be written never fails the apply.
    expect(again.sql).toContain('EXCEPTION WHEN insufficient_privilege THEN NULL;');
  });

  it('gives tables whose names would collide different views, so neither fails the apply (SD-11)', () => {
    const a = maskedViewName('a__b', 'c');
    const b = maskedViewName('a', 'b__c');
    expect(a).not.toBe(b);
    expect(maskedViewName('a_', '_b')).not.toBe(maskedViewName('a', '__b'));
    // Unambiguous names keep their readable form.
    expect(maskedViewName('public', 'users')).toBe('public__users');
    const plan = applyPlanSql({ maskedSchema: 'm', readerRole: 'r', tables: [
      { schema: 'a__b', table: 'c', columns: [{ name: 'x', category: 'S', strategy: 'keep', cls: null }] },
      { schema: 'a', table: 'b__c', columns: [{ name: 'x', category: 'S', strategy: 'keep', cls: null }] },
    ] });
    expect(plan.views).toHaveLength(2);
  });

  it('refuses names it would have to trust', () => {
    expect(() => applyPlanSql({ maskedSchema: 'Masked', readerRole: 'r', tables: [] })).toThrow();
    expect(() => applyPlanSql({ maskedSchema: 'm', readerRole: 'r; DROP', tables: [] })).toThrow();
    const hostile = applyPlanSql({ maskedSchema: 'm', readerRole: 'r', tables: [{ schema: 'a"b', table: '$swayantra_x', columns: [{ name: 'c"; DROP TABLE t; --', category: 'S', strategy: 'redact', cls: 'pii' }] }] });
    expect(hostile.sql).toContain('sy_src."c""; DROP TABLE t; --"');
    expect(hostile.sql).toContain('FROM "a""b"."$swayantra_x" AS sy_src');
    expect(() => applyPlanSql({ maskedSchema: 'm', readerRole: 'r', tables: [{ schema: 's', table: '$swayantra_masking$', columns: [{ name: 'c', category: 'S', strategy: 'keep', cls: null }] }] })).toThrow();
  });
});

describe('read-only catalog queries', () => {
  it('discovery reads the named schemas and never the masked one', () => {
    const sql = discoverySql(['public', "o'brien"], 'swayantra_masked');
    expect(sql).toContain("n.nspname IN ('public', 'o''brien')");
    expect(sql).toContain("n.nspname <> 'swayantra_masked'");
    expect(() => discoverySql([], 'm')).toThrow();
    expect(existingViewsSql('swayantra_masked')).toContain("LIKE 'swayantra masked view of %'");
  });

  it('verification looks for every route to real data', () => {
    const sql = verifySql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables: [{ schema: 'public', table: 'users' }] });
    for (const problem of ['missing-role', 'attribute', 'membership', 'base-table', 'key-table', 'view-option', 'reused-role', 'predefined-role']) expect(sql).toContain(`'${problem}'`);
    // SD-3: a view whose owner bypasses a table's row-level security is reported (a warning, not a failed check).
    expect(sql).toContain("'rls-bypassed'");
    expect(sql).toContain('o.rolsuper OR o.rolbypassrls OR (o.oid = c.relowner AND NOT c.relforcerowsecurity)');
    expect(readVerifyResult([{ problem: 'rls-bypassed', object: 'public.orders' }, { problem: 'base-table', object: 'public.users' }])).toEqual({
      problems: [{ problem: 'base-table', object: 'public.users' }],
      warnings: [{ warning: 'rls-bypassed', object: 'public.orders' }],
    });
    // SD-6: CREATE on a schema and any other readable relation are problems; SECURITY DEFINER functions a warning.
    for (const problem of ['schema-create', 'other-relation', 'definer-function']) expect(sql).toContain(`'${problem}'`);
    expect(sql).toContain("has_schema_privilege('swayantra_masked_reader', n.oid, 'CREATE')");
    expect(sql).toContain("c.relkind IN ('r', 'p', 'v', 'm', 'f')");
    expect(sql).toContain("d.deptype = 'e'");
    expect(sql).toContain("has_function_privilege('swayantra_masked_reader', p.oid, 'EXECUTE')");
    expect(readVerifyResult([{ problem: 'schema-create', object: 'public' }, { problem: 'other-relation', object: 'billing.invoices' }, { problem: 'definer-function', object: 'public.export_all' }])).toEqual({
      problems: [{ problem: 'schema-create', object: 'public' }, { problem: 'other-relation', object: 'billing.invoices' }],
      warnings: [{ warning: 'definer-function', object: 'public.export_all' }],
    });
    // SD-1: a reader Govern Agents did not create (no marker comment) and a built-in pg_ role are problems.
    expect(sql).toContain(`shobj_description(r.oid, 'pg_authid'), '') <> '${READER_ROLE_COMMENT}'`);
    expect(sql).toContain("left('swayantra_masked_reader', 3) = 'pg_'");
    expect(sql).toContain("has_any_column_privilege('swayantra_masked_reader', c.oid, 'SELECT')");
    expect(readVerifyRows([{ problem: 'base-table', object: 'public.users' }, { problem: 'odd', object: 'x' }])).toEqual([{ problem: 'base-table', object: 'public.users' }, { problem: 'base-table', object: 'x' }]);
    expect(readVerifyRows(undefined)).toEqual([]);
  });
});

describe('the Cedar attribute', () => {
  const config = { dataAccess: 'masked', dataProfileId: 'p1', baseRole: 'swayantra_masked_reader' };
  const clean = { id: 'p1', readerRole: 'swayantra_masked_reader', status: 'applied', lastVerify: { ok: true, problems: [] } };

  it('says masked only for a source whose profile still stands behind it, real for any other Postgres source', () => {
    expect(dataAccessModeFor({ provider: 'postgres-role', config }, clean)).toBe('masked');
    expect(dataAccessModeFor({ provider: 'postgres-role', config }, { ...clean, status: 'stale' })).toBe('masked');
    expect(dataAccessModeFor({ provider: 'postgres-role', config: { dataAccess: 'masked' } }, clean)).toBe('real');
    expect(dataAccessModeFor({ provider: 'postgres-role', config: {} }, clean)).toBe('real');
    expect(dataAccessModeFor({ provider: 'postgres-role', config: null })).toBe('real');
    expect(dataAccessModeFor({ provider: 'github-app', config }, clean)).toBe('none');
    expect(DEFAULT_CLASS_STRATEGIES.pii).toBe('pseudonym');
  });

  it('never takes the masked label from config alone (SD-1, SD-9)', () => {
    // No profile behind it (deleted, or never applied): real.
    expect(dataAccessModeFor({ provider: 'postgres-role', config })).toBe('real');
    expect(dataAccessModeFor({ provider: 'postgres-role', config }, null)).toBe('real');
    // The admin changed the source's base role to fix a permission error: real.
    expect(dataAccessModeFor({ provider: 'postgres-role', config: { ...config, baseRole: 'app_readonly' } }, clean)).toBe('real');
    // Another profile's facts: real.
    expect(dataAccessModeFor({ provider: 'postgres-role', config }, { ...clean, id: 'p2' })).toBe('real');
    // Not applied, or the last apply failed: real.
    for (const status of ['draft', 'failed']) expect(dataAccessModeFor({ provider: 'postgres-role', config }, { ...clean, status })).toBe('real');
    // The last verification found a route to real data (a reused role, pg_read_all_data, a grant), or could not run: real.
    expect(dataAccessModeFor({ provider: 'postgres-role', config }, { ...clean, lastVerify: { ok: false, problems: [{ problem: 'reused-role', object: 'app_readonly' }] } })).toBe('real');
    expect(dataAccessModeFor({ provider: 'postgres-role', config }, { ...clean, lastVerify: null })).toBe('real');
  });
});

describe('an explicit real-data permit', () => {
  it('is a permit that names dataAccess and "real", outside comments', () => {
    expect(isExplicitRealDataPermit('permit(principal == SwaYantra::Agent::"a", action, resource) when { resource.dataAccess == "real" };')).toBe(true);
    expect(isExplicitRealDataPermit('// grant\n@id("dba")\npermit(principal, action, resource) when { resource has dataAccess && resource.dataAccess == "real" };')).toBe(true);
    expect(isExplicitRealDataPermit('permit(principal, action, resource);')).toBe(false);
    expect(isExplicitRealDataPermit('forbid(principal, action, resource) when { resource.dataAccess == "real" };')).toBe(false);
    expect(isExplicitRealDataPermit('permit(principal, action, resource) when { resource.dataAccess == "masked" };')).toBe(false);
    expect(isExplicitRealDataPermit('permit(principal, action, resource) /* when { resource.dataAccess == "real" } */;')).toBe(false);
    // SD-10: a rule written to exclude real data never grants it.
    expect(isExplicitRealDataPermit('permit(principal, action, resource) when { resource.dataAccess != "real" || principal.riskTier == "low" };')).toBe(false);
    expect(isExplicitRealDataPermit('permit(principal, action, resource) when { !(resource.dataAccess == "real") };')).toBe(false);
    expect(isExplicitRealDataPermit('permit(principal, action, resource) when { principal.riskTier == "low" } unless { resource.dataAccess == "real" };')).toBe(false);
    expect(isExplicitRealDataPermit('permit(principal, action, resource) when { principal.note == "real" && resource has dataAccess };')).toBe(false);
    // A positive grant, with other conditions, or an explicit annotation, does.
    expect(isExplicitRealDataPermit('permit(principal, action, resource) when { resource.dataAccess == "real" && !principal.suspended };')).toBe(true);
    expect(isExplicitRealDataPermit('@grants("real-data")\npermit(principal in SwaYantra::Group::"dba", action, resource);')).toBe(true);
  });
});

describe('stable codes: per-column keys, join groups and small value sets (SD-7)', () => {
  const coded = (column: string, joinGroup: string | null, schema = 'public', table = 'orders') =>
    applyPlanSql({ maskedSchema: 'm', readerRole: 'r', tables: [{ schema, table, columns: [{ name: column, category: 'S', strategy: 'pseudonym', cls: 'pii', joinGroup }] }] }).sql;
  const scopeOf = (sql: string) => /convert_to\(sy_key\.k \|\| ':' \|\| '([^']+)'/.exec(sql)?.[1];

  it('keys each column by its own scope, and a join group by the group', () => {
    expect(PSEUDONYM_SCHEME).toBe(2);
    expect(pseudonymScope({ schema: 'public', table: 'orders', column: 'email' })).toBe('col:public.orders.email');
    expect(pseudonymScope({ schema: 'public', table: 'orders', column: 'email', joinGroup: 'customer_email' })).toBe('join:customer_email');
    expect(() => pseudonymScope({ schema: 'p', table: 't', column: 'c', joinGroup: "x'; DROP" })).toThrow();
    expect(JOIN_GROUP_RE.test('customer_email')).toBe(true);
    expect(JOIN_GROUP_RE.test('Customer')).toBe(false);
  });

  it('columns in the same join group get the same key, so their codes match', () => {
    const a = coded('email', 'customer_email', 'public', 'users');
    const b = coded('customer_email', 'customer_email', 'billing', 'invoices');
    expect(scopeOf(a)).toBe('join:customer_email');
    expect(scopeOf(b)).toBe(scopeOf(a));
    // The same expression over the same value: the same code.
    expect(a.slice(a.indexOf("'p_'"), a.indexOf(' END)'))).toBe(b.slice(b.indexOf("'p_'"), b.indexOf(' END)')).replace('"customer_email"', '"email"'));
  });

  it('columns in different groups, or in none, get different keys, so their codes never match', () => {
    expect(scopeOf(coded('email', 'customer_email'))).not.toBe(scopeOf(coded('email', 'billing_email')));
    expect(scopeOf(coded('email', null, 'public', 'users'))).toBe('col:public.users.email');
    expect(scopeOf(coded('email', null, 'public', 'users'))).not.toBe(scopeOf(coded('email', null, 'public', 'orders')));
    // The key is derived from the profile's secret key inside Postgres: no key or code is ever computed here.
    expect(coded('email', null)).toContain("encode(sha256(convert_to(sy_key.k || ':' || 'col:public.orders.email', 'UTF8')), 'hex')");
  });

  it('labels small value sets instead of coding them', () => {
    const t = 100;
    expect(smallDomainReason({ column: 'status', category: 'E' }, t)).toBe('an enum');
    expect(smallDomainReason({ column: 'active', category: 'B' }, t)).toBe('a boolean');
    for (const column of ['ssn_last4', 'card_last_four', 'last4']) expect(smallDomainReason({ column, category: 'S' }, t)).toBe('last four digits');
    for (const column of ['birth_year', 'year', 'yob']) expect(smallDomainReason({ column, category: 'N' }, t)).toBe('a year');
    expect(smallDomainReason({ column: 'gender', category: 'S' }, t)).toBe('gender');
    // From the sample: few distinct values that repeat.
    expect(smallDomainReason({ column: 'plan', category: 'S', sampleDistinct: 4, sampleNonNull: 200 }, t)).toBe('4 distinct values sampled');
    // A small table of unique ids is not a small value set; a high-cardinality column is not either.
    expect(smallDomainReason({ column: 'customer_ref', category: 'S', sampleDistinct: 30, sampleNonNull: 30 }, t)).toBeNull();
    expect(smallDomainReason({ column: 'email', category: 'S', sampleDistinct: 198, sampleNonNull: 200 }, t)).toBeNull();
    // The threshold is a setting: 0 turns the sample rule off, the shape rules stay.
    expect(smallDomainReason({ column: 'plan', category: 'S', sampleDistinct: 4, sampleNonNull: 200 }, 0)).toBeNull();
    expect(smallDomainReason({ column: 'gender', category: 'S' }, 0)).toBe('gender');
  });

  it('reads foreign keys for join-group suggestions, read only', () => {
    const sql = foreignKeysSql(['public', "o'brien"]);
    expect(sql).toContain("co.contype = 'f'");
    expect(sql).toContain('unnest(co.conkey, co.confkey)');
    expect(sql).toContain("ns.nspname IN ('public', 'o''brien')");
    expect(sql).not.toMatch(/\b(INSERT|UPDATE|DELETE|CREATE|DROP|GRANT)\b/);
    expect(() => foreignKeysSql([])).toThrow();
  });
});

describe('every generated statement is well formed (release candidate 1, CI run 44836446203)', () => {
  /** Parenthesis depth outside string literals ('' escapes) and dollar-quote tags: [end depth, lowest depth]. */
  const depth = (sql: string): [number, number] => {
    const code = sql.replace(/'(?:[^']|'')*'/g, "''").replace(/\$[a-z_]*\$/g, '');
    let d = 0, low = 0;
    for (const ch of code) {
      if (ch === '(') d++;
      else if (ch === ')') low = Math.min(low, --d);
    }
    return [d, low];
  };
  const id = '0f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f';
  const tables = [{ schema: 'public', table: 'users', columns: [
    { name: 'email', category: 'S', strategy: 'pseudonym' as const, cls: 'pii' as const, joinGroup: 'customer_email' },
    { name: 'note', category: 'S', strategy: 'redact' as const, cls: 'pii' as const },
    { name: 'born', category: 'D', dataType: 'timestamp with time zone', strategy: 'year' as const, cls: 'pii' as const },
  ] }];

  it('balances its parentheses in every query safe data sends (the verify query had one closing too many)', () => {
    const statements: Record<string, string> = {
      verify: verifySql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables: [{ schema: 'public', table: 'users' }, { schema: "o'brien", table: 'a(b' }] }),
      verifyNoTables: verifySql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables: [] }),
      existingViews: existingViewsSql('swayantra_masked'),
      existingViewsOfProfile: existingViewsSql('swayantra_masked', id),
      apply: applyPlanSql({ maskedSchema: 'swayantra_masked', readerRole: 'swayantra_masked_reader', tables, profileId: id, adoptUnmarkedRole: true, dropViews: ['public__old'] }).sql,
      discovery: discoverySql(['public', 'a(b'], 'swayantra_masked'),
      sample: sampleSql('public', 'users', [{ name: 'email', category: 'S' }, { name: 'n', category: 'N' }, { name: 'doc', category: 'U', dataType: 'jsonb' }], 100)!.sql,
      foreignKeys: foreignKeysSql(['public']),
    };
    for (const [name, sql] of Object.entries(statements)) expect([name, depth(sql)]).toEqual([name, [0, 0]]);
  });
});
