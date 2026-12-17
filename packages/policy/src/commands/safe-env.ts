/**
 * Harmless environment reads: `printenv NODE_ENV` prints a name every developer
 * tool reads, not a secret, so it is not `secrets.read` and does not taint the session.
 *
 * `printenv` with at least one name, every one of them on the allowlist, is ordinary work. Bare `printenv`, `env`,
 * `export -p`, and `printenv` of any other name stay `secrets.read` (held for a person). The allowlist is the
 * tenant's setting (`tenants.settings.safe_env_names`), else the operator catalog's default (`safeEnvNames`), else
 * `DEFAULT_SAFE_ENV_NAMES` (offline replays and the hook). A name that looks like a secret
 * (`secretLookingEnvName`: TOKEN, SECRET, PASSWORD, API_KEY, DATABASE_URL, …) is never treated as harmless, whoever
 * lists it: the setting can widen ordinary work, not switch the secret-name rule off.
 *
 * Pure: imports only this directory's types.
 */
import type { NormalisedSegment } from './normalise';

/** The names `printenv` may read without a hold when no tenant or catalog list is given. */
export const DEFAULT_SAFE_ENV_NAMES: readonly string[] = Object.freeze([
  'NODE_ENV', 'CI', 'TERM', 'SHELL', 'PATH', 'PWD', 'OLDPWD', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LANGUAGE', 'LC_ALL', 'LC_CTYPE', 'TZ',
  'TMPDIR', 'HOSTNAME', 'SHLVL', 'EDITOR', 'VISUAL', 'PAGER', 'COLORTERM', 'TERM_PROGRAM', 'RAILS_ENV', 'RACK_ENV', 'APP_ENV', 'FLASK_ENV',
  'GOPATH', 'GOROOT', 'GOOS', 'GOARCH', 'JAVA_HOME', 'VIRTUAL_ENV', 'CONDA_DEFAULT_ENV', 'NVM_DIR',
]);

/** A valid environment variable name for the list. */
export const SAFE_ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

/**
 * The secret-name rule (`hasSecretVariable` in ./http.ts reads the same). Added the short and
 * vendor spellings a tenant list could otherwise make ordinary `printenv` reads: `MYSQL_PWD` (but not `PWD` or
 * `OLDPWD`), `DB_PASS`, datastore URLs and URIs (`REDIS_URL`, `MONGO_URI`), `STRIPE_SK`, `GH_PAT`, signing and
 * encryption keys, and any `…_KEY`.
 */
export const SECRET_ENV_NAME = /TOKEN|SECRET|PASSW(?:OR)?D|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH|SESSION|DATABASE_URL|_DSN$|^DSN$|CONN(?:ECTION)?_?STR|_PWD(?:_|$)|(?:^|_)PASS(?:_|$)|(?:^|_)(?:REDIS|MONGO(?:DB)?|POSTGRES(?:QL)?|PG|MYSQL|MARIADB|AMQP|RABBITMQ|DB|ELASTIC(?:SEARCH)?|KAFKA|SMTP|SENTRY|CONNECTION)_?(?:URL|URI|DSN)(?:_|$)|(?:^|_)(?:SK|PAT|SALT|PEPPER)(?:_|$)|(?:^|_)KEY(?:_|$)|SIGNING_?KEY|ENCRYPTION_?KEY/i;

export function secretLookingEnvName(name: string): boolean {
  return SECRET_ENV_NAME.test(name);
}

/** The names of a list the classifier honours: valid names that do not look like secrets. */
export function safeEnvNameSet(names: readonly string[] = DEFAULT_SAFE_ENV_NAMES): ReadonlySet<string> {
  return new Set(names.filter((n) => SAFE_ENV_NAME_PATTERN.test(n) && !secretLookingEnvName(n)));
}

const DEFAULT_SET = safeEnvNameSet();

/** `printenv NAME…` whose every name is harmless (at least one name, none added at run time). */
export function isSafeEnvRead(seg: NormalisedSegment, safe: ReadonlySet<string> = DEFAULT_SET): boolean {
  if (seg.program !== 'printenv' || seg.runtimeArgs || !seg.operands.length) return false;
  return seg.operands.every((name) => safe.has(name));
}

/** The set a classify context asks for (`ctx.safeEnvNames`), or the default. */
export function safeEnvSetFor(names: readonly string[] | undefined): ReadonlySet<string> {
  return names ? safeEnvNameSet(names) : DEFAULT_SET;
}
