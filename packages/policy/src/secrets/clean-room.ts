/**
 * Clean-room secret rules ("clean-room rules
 * for the gaps").
 *
 * Written from vendor documentation only; nothing here is copied from
 * Gitleaks, Betterleaks, secretlint or any other rule set. Patterns are RE2, the
 * dialect the build pipeline translates (`port-secret-rules.ts`), and every
 * rule has a true-positive and a placeholder-negative fixture under
 * `packages/policy/test/secrets/fixtures/`.
 *
 * Several vendors document only a token's prefix. For those rules the body's
 * length and alphabet are tolerant on purpose and `formatVerified` is false
 * until a live token confirms the shape (live runs come at the end of the
 * build). Each rule's confidence, secret class and provider hosts are its row
 * in `SECRET_CLASS_TABLE` (`./classes`).
 *
 * Placeholders: since then, the catalog-wide rules (`isPlaceholder` in
 * `./placeholders`) apply to every rule. Each keyword-anchored rule also keeps
 * the allow patterns below, so a value such as
 * `${OPENAI_API_KEY}`, `<token>`, `your-api-key` or `xxxx` is not a finding,
 * and prefixed rules carry an entropy floor and `not-identifier`, so
 * `vcp_build_cache_settings` is not a token.
 */
import type { SecretRuleFile, SecretRuleSpec } from './rule';
import { SWAYANTRA_TOKEN_RULES } from './swayantra-tokens';

/** Exact placeholder words and repeated-character bodies. */
const PLACEHOLDER_VALUES = String.raw`^(?i)(?:x+|\*+|\.+|#+|-+|changeme|change[-_.]me|replaceme|replace[-_.]me|placeholder|redacted|dummy|sample|password|passwd|secret|token|apikey|api[-_]key|none|null|nil|undefined|todo|tbd)$`;
/**
 * Instructions in place of a value: `your-api-key`, `insert_token_here`. The
 * separator and the lower-case tail keep a random token that happens to start
 * with `Add` or `put` a finding.
 */
const PLACEHOLDER_PROMPTS = String.raw`^(?i:your|insert|enter|put|paste|add)[-_.][a-z0-9_.-]*$`;
/**
 * A prefix or a few characters around an ellipsis (three dots or U+2026), as
 * documentation truncates keys: `sk_live_...`. Patterns stay ASCII: Bun's
 * transpiler rewrites non-ASCII characters in a template to `\u` escapes,
 * which String.raw then keeps as text.
 */
const TRUNCATED = String.raw`^[A-Za-z0-9_-]{0,32}(?:\.\.\.|\x{2026})[A-Za-z0-9_-]{0,8}$`;
const ANGLE_OR_BRACE = String.raw`^(?:<[^>]*>|\{\{.*\}\}|\$\{[^}]*\}|%[A-Za-z_][A-Za-z0-9_]*%)$`;
/** Shell variables (`$TOKEN`) and code references (`process.env.TOKEN`, `self.token`). */
const REFERENCES = String.raw`^(?:\$[A-Za-z_][A-Za-z0-9_]*|(?:process\.env|import\.meta\.env|os\.environ|env|ENV|secrets|vars|inputs|self|this|config|settings)\.[A-Za-z_][A-Za-z0-9_.]*)$`;
/**
 * Stopwords for prefixed rules. No x run: a random key body holds `xxxxx` (any case) about once in
 * 10^5 to 10^6 keys, and the catalog-wide placeholder rules already catch x bodies.
 */
export const STOPWORDS = ['example', 'placeholder', 'changeme', 'redacted', 'your_', 'your-'];
/** Stopwords for value rules (a value after a name, flag or scheme), where `xxxxx` inside a value marks a sample. */
export const VALUE_STOPWORDS = [...STOPWORDS, 'xxxxx'];
const VALUE_ALLOW = [PLACEHOLDER_VALUES, PLACEHOLDER_PROMPTS, TRUNCATED, ANGLE_OR_BRACE, REFERENCES];
/** A lower-case dotted code reference (`user.password`, `response.data.access_token`): a variable, not a value. */
const CODE_REF = String.raw`^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+$`;
/**
 * What may precede a provider prefix: the start, any character but a letter or digit (`_` included,
 * so `MY_TOKEN_ghp_…` is found), a literal `\n`, `\r`, `\t` or `\v` escape (`printf 'a\nsk_live_…'`)
 * or a percent-encoded byte (`%3Dsk_live_…`). RE2 has no lookbehind, so the character is consumed
 * and every rule that uses it captures the key in its secret group.
 */
export const PRE = String.raw`(?:^|[^0-9A-Za-z]|\\[nrtv]|%[0-9A-Fa-f]{2})`;
/** Schemes whose URLs carry userinfo credentials (git remotes, package indexes, mail and directory servers, websockets). */
const USERINFO_SCHEMES = String.raw`(?:https?|ftps?|sftp|ssh|git|smtps?|imaps?|ldaps?|wss?)`;
/**
 * One value after a name or header: not a reference or a placeholder start, 8 to 1,001 characters
 * plus base64 padding, ending at a delimiter, a `:` or an `=`. Neither `:` nor `=` is part of the
 * value, so a failed attempt backtracks at most to the next one: keyword-dense input such as
 * `_password=_password=…` stays linear (it took about 100 ms per MiB).
 */
const VALUE = String.raw`([^\s"'\x60;,$<{(\[*%#=:][^\s"'\x60;,()\[\]{}<>=:]{7,1000}={0,2})(?:[\s"'\x60;,:=]|$)`;

const VERCEL_DOCS = ['https://vercel.com/changelog/new-token-formats-and-secret-scanning', 'https://vercel.com/docs/accounts/access-tokens'];

function vercel(prefix: string, id: string, what: string): SecretRuleSpec {
  return {
    id,
    description: `Vercel ${what} (\`${prefix}_\` prefix).`,
    regex: String.raw`${PRE}${prefix}_([0-9A-Za-z_-]{20,128})`,
    secretGroup: 1,
    keywords: [`${prefix}_`],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: VERCEL_DOCS,
    formatVerified: false,
  };
}

/**
 * Clean-room rules for the providers names as missing. When this is recorded as yes, the
 * ported rules join the catalog beside these.
 *
 * The rules the plan's gap list already asked for (github_pat_, Vercel,
 * Heroku, Fly, Railway, Supabase, DB URLs) are above; these add OpenAI,
 * Anthropic, Hugging Face, npm, PyPI, GitLab, Netlify, Azure and AWS secret
 * keys.
 */
const PROVIDER_RULES: SecretRuleSpec[] = [
  {
    id: 'secret.openai-api-key',
    description: 'OpenAI API key: sk-proj- (project), sk-svcacct- (service account), sk-admin- (Admin API) or sk-None- (user) keys, and legacy sk- keys of 40 to 64 letters and digits.',
    regex: String.raw`${PRE}sk-((?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{20,300}|[A-Za-z0-9]{40,64}\b)`,
    secretGroup: 1,
    keywords: ['sk-'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://platform.openai.com/docs/api-reference/authentication', 'https://developers.openai.com/api/reference/resources/organization/subresources/admin_api_keys'],
    formatVerified: false,
  },
  {
    id: 'secret.anthropic-api-key',
    description: 'Anthropic API key, Admin API key or OAuth token: sk-ant- followed by a kind and version (api03, admin01) and the key body. Admin keys (sk-ant-admin...) match too; sets their class.',
    regex: String.raw`${PRE}sk-ant-([a-z]{2,8}[0-9]{2}-[A-Za-z0-9_-]{32,300})`,
    secretGroup: 1,
    keywords: ['sk-ant-'],
    entropy: 3,
    stopwords: STOPWORDS,
    references: ['https://platform.claude.com/docs/en/api/administration-api', 'https://platform.claude.com/docs/en/api/overview'],
    formatVerified: false,
  },
  {
    id: 'secret.huggingface-access-token',
    description: 'Hugging Face user access token (hf_ prefix; read, write and fine-grained tokens).',
    regex: String.raw`${PRE}hf_([A-Za-z0-9]{30,64})\b`,
    secretGroup: 1,
    keywords: ['hf_'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://huggingface.co/docs/hub/security-tokens'],
    formatVerified: false,
  },
  {
    id: 'secret.npm-access-token',
    description: 'npm access token (npm_ prefix; granular and classic tokens since September 2021; the last six characters are a base62 CRC32 checksum).',
    regex: String.raw`${PRE}npm_([A-Za-z0-9]{30,64})\b`,
    secretGroup: 1,
    keywords: ['npm_'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://github.blog/changelog/2021-09-23-npm-has-a-new-access-token-format/', 'https://docs.npmjs.com/about-access-tokens'],
    formatVerified: false,
  },
  {
    id: 'secret.npmrc-auth',
    description: 'A literal registry credential in .npmrc: _authToken, _auth (base64 user:password) or _password, for the default registry or a scoped //host/:_authToken entry.',
    regex: String.raw`(?i)(?:^|[\s:])_(?:authtoken|auth|password)[ \t]*=[ \t]*["']?([^\s"'\x60;$<{(\[*%#][^\s"'\x60]{7,1000})`,
    secretGroup: 1,
    keywords: ['_auth', '_password'],
    entropy: 2,
    allow: VALUE_ALLOW,
    stopwords: VALUE_STOPWORDS,
    references: ['https://docs.npmjs.com/cli/v10/configuring-npm/npmrc'],
    formatVerified: true,
  },
  {
    id: 'secret.pypi-api-token',
    description: 'PyPI or TestPyPI API token (pypi- prefix followed by a base64 body; used as the password with the username __token__).',
    regex: String.raw`${PRE}pypi-([A-Za-z0-9_-]{50,1000})`,
    secretGroup: 1,
    keywords: ['pypi-'],
    entropy: 3.5,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://pypi.org/help/#apitoken'],
    formatVerified: false,
  },
  {
    id: 'secret.gitlab-token',
    description: 'GitLab token with a documented prefix: glpat- (personal, project, group and impersonation), gloas- (OAuth application secret), gldt- (deploy), glrt- and glrtr- (runner), glcbt- (CI/CD job), glptt- (trigger), glft- (feed), glimt- (incoming mail), glagent- (agent for Kubernetes), glwt- (workspace), glsoat- (SCIM) and glffct- (feature flags client).',
    regex: String.raw`${PRE}(?:glpat|gloas|gldt|glrtr|glrt|glcbt|glptt|glft|glimt|glagent|glwt|glsoat|glffct)-([0-9A-Za-z_-]{20,300}(?:\.[0-9A-Za-z_-]{1,300}){0,4})`,
    secretGroup: 1,
    keywords: ['glpat-', 'gloas-', 'gldt-', 'glrt-', 'glrtr-', 'glcbt-', 'glptt-', 'glft-', 'glimt-', 'glagent-', 'glwt-', 'glsoat-', 'glffct-'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://docs.gitlab.com/security/tokens/'],
    formatVerified: false,
  },
  {
    id: 'secret.gitlab-session-cookie',
    description: 'GitLab session cookie (_gitlab_session=, listed with the token prefixes).',
    regex: String.raw`${PRE}_gitlab_session=([0-9A-Za-z%_-]{20,512})`,
    secretGroup: 1,
    keywords: ['_gitlab_session='],
    entropy: 2.5,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://docs.gitlab.com/security/tokens/'],
    formatVerified: false,
  },
  {
    id: 'secret.netlify-token',
    description: 'Netlify token in the prefixed format: nf plus a type letter (p personal access, c CLI, o OAuth, u app.netlify.com, b build) and an underscore.',
    regex: String.raw`${PRE}nf[pcoub]_([A-Za-z0-9_-]{30,64})`,
    secretGroup: 1,
    keywords: ['nfp_', 'nfc_', 'nfo_', 'nfu_', 'nfb_'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://answers.netlify.com/t/change-to-the-netlify-authentication-token-format/106146', 'https://docs.netlify.com/api/get-started/#authentication'],
    formatVerified: false,
  },
  {
    id: 'secret.netlify-auth-token',
    description: 'A literal Netlify token, in any format (unprefixed tokens issued before the prefixed format stay valid), in NETLIFY_AUTH_TOKEN or the netlify CLI --auth flag.',
    regex: String.raw`(?i)(?:\bnetlify_auth_token["']?[ \t]*[:=][ \t]*["']?|\bnetlify\b[^\n|;&]{0,256}?[ \t]--auth(?:=|[ \t]+)["']?)([A-Za-z0-9_-]{20,128})`,
    secretGroup: 1,
    keywords: ['netlify'],
    entropy: 3,
    allow: VALUE_ALLOW,
    stopwords: VALUE_STOPWORDS,
    validate: 'not-identifier',
    references: ['https://docs.netlify.com/cli/get-started/#obtain-a-token-in-the-netlify-ui', 'https://cli.netlify.com/commands/deploy/'],
    formatVerified: false,
  },
  {
    id: 'secret.azure-account-key',
    description: 'Azure Storage or Cosmos DB account key (AccountKey= in a connection string, or an accountKey property): base64, 512-bit for storage accounts.',
    regex: String.raw`(?i)\baccountkey["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/]{40,128}={0,2})`,
    secretGroup: 1,
    keywords: ['accountkey'],
    entropy: 3.5,
    stopwords: STOPWORDS,
    references: ['https://learn.microsoft.com/en-us/azure/storage/common/storage-configure-connection-string', 'https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage'],
    formatVerified: true,
  },
  {
    id: 'secret.azure-shared-access-key',
    description: 'Azure Service Bus, Event Hubs or IoT Hub shared access key (SharedAccessKey= in a connection string).',
    regex: String.raw`(?i)\bsharedaccesskey["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/]{40,64}={0,2})`,
    secretGroup: 1,
    keywords: ['sharedaccesskey'],
    entropy: 3.5,
    stopwords: STOPWORDS,
    references: ['https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-sas', 'https://learn.microsoft.com/en-us/azure/event-hubs/event-hubs-get-connection-string'],
    formatVerified: true,
  },
  {
    id: 'secret.azure-sas-signature',
    description: 'Azure Storage shared access signature: the sig= parameter of a SAS token (sv=<date> first), in a URL or a SharedAccessSignature= connection string.',
    regex: String.raw`(?i)\bsv=[0-9]{4}-[0-9]{2}-[0-9]{2}&[^\s"'\x60<>]{0,1000}?\bsig=([A-Za-z0-9%+/]{20,128}={0,2})`,
    secretGroup: 1,
    keywords: ['sv='],
    entropy: 3,
    stopwords: STOPWORDS,
    references: ['https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview', 'https://learn.microsoft.com/en-us/azure/storage/common/storage-configure-connection-string'],
    formatVerified: true,
  },
  {
    id: 'secret.aws-secret-access-key',
    description: 'AWS secret access key (40 characters) next to aws_secret_access_key, AWS_SECRET_ACCESS_KEY, secret_access_key or SecretAccessKey.',
    regex: String.raw`(?i)\b(?:aws[_-]?)?secret[_-]?access[_-]?key["']?[ \t]*(?::=|=>|:|=)[ \t]*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)`,
    secretGroup: 1,
    keywords: ['secret_access_key', 'secret-access-key', 'secretaccesskey'],
    entropy: 3,
    stopwords: STOPWORDS,
    references: ['https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html', 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html'],
    formatVerified: false,
  },
  {
    id: 'secret.aws-session-token',
    description: 'AWS temporary session token next to aws_session_token, AWS_SESSION_TOKEN or SessionToken (STS output).',
    regex: String.raw`(?i)\b(?:aws[_-]?session[_-]?token|sessiontoken)["']?[ \t]*(?::=|=>|:|=)[ \t]*["']?([A-Za-z0-9/+=]{100,1000}[A-Za-z0-9/+=]{0,1000})`,
    secretGroup: 1,
    keywords: ['session_token', 'session-token', 'sessiontoken'],
    entropy: 3.5,
    stopwords: STOPWORDS,
    references: ['https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html', 'https://docs.aws.amazon.com/STS/latest/APIReference/API_Credentials.html'],
    formatVerified: false,
  },
];

/**
 * Context rules added in catalog v5: URL userinfo on the schemes git, package
 * indexes, mail and directory servers use, and the token headers a bearer rule does not see.
 */
const CONTEXT_RULES_V5: SecretRuleSpec[] = [
  {
    id: 'secret.url-userinfo-password',
    description: 'A password in the userinfo of an http(s), ftp(s), sftp, ssh, git, smtp(s), imap(s), ldap(s) or ws(s) URL (git remotes, pip and npm index URLs, mail and directory servers). A secret, not an e-mail address.',
    regex: String.raw`(?i)\b${USERINFO_SCHEMES}://[^\s:/?#@'"\x60<>]{0,256}:([^\s/?#@'"\x60<>{}]{3,256})@[^\s/?#@'"\x60<>]{1,256}`,
    secretGroup: 1,
    keywords: ['://'],
    allow: VALUE_ALLOW,
    stopwords: VALUE_STOPWORDS,
    validate: 'userinfo-not-default',
    references: ['https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1', 'https://git-scm.com/docs/git-credential'],
    formatVerified: true,
  },
  {
    id: 'secret.url-userinfo-token',
    description: 'A token used as the whole userinfo of a URL (https://<token>@github.com/...): high-entropy, not an identifier, at least 16 characters.',
    regex: String.raw`(?i)\b(?:https?|ftps?|sftp|ssh|git|wss?)://([^\s:/?#@'"\x60<>{}]{16,256})@[^\s/?#@'"\x60<>]{1,256}`,
    secretGroup: 1,
    keywords: ['://'],
    entropy: 3,
    allow: VALUE_ALLOW,
    stopwords: VALUE_STOPWORDS,
    validate: 'not-identifier',
    references: ['https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1'],
    formatVerified: true,
  },
  {
    id: 'secret.http-auth-header',
    description: 'A literal credential in an Authorization: token header (GitHub and others) or in an X-Auth-Token, Private-Token (GitLab) or X-API-Key header, in any case.',
    regex: String.raw`(?i)(?:\bauthorization["']?[ \t]*[:=][ \t]*["']?token[ \t]+|\b(?:x-auth-token|private-token|x-api-key)["']?[ \t]*[:=][ \t]*["']?)${VALUE}`,
    secretGroup: 1,
    keywords: ['authorization', 'x-auth-token', 'private-token', 'x-api-key'],
    entropy: 2.5,
    allow: VALUE_ALLOW,
    stopwords: VALUE_STOPWORDS,
    validate: 'not-identifier',
    references: ['https://www.rfc-editor.org/rfc/rfc9110#section-11.6.2', 'https://docs.gitlab.com/api/rest/authentication/'],
    formatVerified: true,
  },
];

/**
 * Key blocks: the regex matches the header and the extender widens the
 * finding over the whole block, so redaction, response DLP and fingerprints cover the key material
 * and two keys of one type never share a fingerprint. Replaces the header-only legacy detector.
 */
const KEY_BLOCK_RULES: SecretRuleSpec[] = [
  {
    id: 'secret.private-key',
    description: 'A private key block: -----BEGIN … PRIVATE KEY----- (PKCS#1, PKCS#8, EC, DSA, OpenSSH, encrypted PKCS#8) or -----BEGIN PGP PRIVATE KEY BLOCK-----, through its -----END line (within 16 KiB), or over the base64 run that follows when there is no END line. Whitespace and \\n escapes (an escaped JSON string) are part of the block.',
    regex: String.raw`-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----`,
    keywords: ['-----begin'],
    extend: 'private-key-block',
    references: ['https://www.rfc-editor.org/rfc/rfc7468', 'https://www.rfc-editor.org/rfc/rfc4880#section-6.2', 'https://man.openbsd.org/ssh-keygen'],
    formatVerified: true,
  },
  {
    id: 'secret.putty-private-key',
    description: "A PuTTY private key file (PPK, PuTTY-User-Key-File-2 or -3), through its Private-MAC line: the Private-Lines block holds the key, encrypted or not.",
    regex: String.raw`PuTTY-User-Key-File-[23]:`,
    keywords: ['putty-user-key-file-'],
    extend: 'putty-private-key',
    references: ['https://the.earth.li/~sgtatham/putty/0.81/htmldoc/AppendixC.html'],
    formatVerified: true,
  },
];

/**
 * Provider rules added in catalog v5, written from each vendor's documentation
 * while this is open. Formats a vendor does not document (SendGrid, Databricks and Docker Hub
 * token prefixes, Google refresh tokens) are left to the context rules until a ported rule or a live
 * token confirms them; a Twilio `SK…` value is an API key SID, an identifier.
 */
const PROVIDER_RULES_V5: SecretRuleSpec[] = [
  {
    id: 'secret.slack-webhook-url',
    description: 'Slack incoming webhook URL: https://hooks.slack.com/services/T<workspace>/B<webhook>/<secret>. Slack: "Your webhook URL contains a secret."',
    // Slack's ids are upper-case; the id classes are tolerant of case until a live URL confirms them.
    regex: String.raw`\bhooks\.slack\.com/services/T[0-9A-Za-z]{6,16}/B[0-9A-Za-z]{6,16}/([0-9A-Za-z]{16,64})`,
    secretGroup: 1,
    keywords: ['hooks.slack.com/services/'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks'],
    formatVerified: false,
  },
  {
    id: 'secret.discord-webhook-url',
    description: 'Discord webhook URL with its token: https://discord.com/api[/v<n>]/webhooks/<id>/<token> (also discordapp.com, canary. and ptb.). The token executes the webhook without other authentication; the secret is <id>/<token>, so the id is masked with it.',
    regex: String.raw`(?i)\b(?:canary\.|ptb\.)?discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/([0-9]{17,20}/[0-9A-Za-z_-]{20,128})`,
    secretGroup: 1,
    keywords: ['discord.com/api', 'discordapp.com/api'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://docs.discord.com/developers/resources/webhook', 'https://docs.discord.com/developers/reference'],
    formatVerified: false,
  },
  {
    id: 'secret.shopify-access-token',
    description: 'Shopify access token: offline and online tokens begin with shpat_, delegate access tokens with shppa_ (the body is opaque).',
    regex: String.raw`${PRE}shp(?:at|pa)_([0-9A-Za-z]{16,128})`,
    secretGroup: 1,
    keywords: ['shpat_', 'shppa_'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    references: ['https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens'],
    formatVerified: false,
  },
  {
    id: 'secret.google-oauth-access-token',
    description: 'Google OAuth 2.0 access token (ya29. as in the metadata server example; at most 2,048 bytes).',
    regex: String.raw`${PRE}(ya29\.[0-9A-Za-z_-]{20,1000}[0-9A-Za-z_-]{0,1000}[0-9A-Za-z_-]{0,48})`,
    secretGroup: 1,
    keywords: ['ya29.'],
    entropy: 3,
    stopwords: STOPWORDS,
    validate: 'not-identifier',
    stripPrefix: true,
    references: ['https://docs.cloud.google.com/docs/authentication/rest', 'https://developers.google.com/identity/protocols/oauth2#size'],
    formatVerified: false,
  },
  {
    id: 'secret.docker-config-auth',
    description: 'A Docker config.json "auth" field: base64 of username:password (Docker keeps credentials there "in a base64-encoded format" without a credential store).',
    regex: String.raw`"auth"[ \t]*:[ \t]*"([A-Za-z0-9+/]{8,1000}={0,2})"`,
    secretGroup: 1,
    keywords: ['"auth"'],
    validate: 'basic-auth',
    references: ['https://docs.docker.com/reference/cli/docker/login/'],
    formatVerified: true,
  },
];

export const CLEAN_ROOM_RULES: SecretRuleFile = {
  source: 'clean-room',
  licence: 'Apache-2.0',
  sourceCommit: null,
  rules: [
    {
      id: 'secret.railway-token',
      description: 'Railway API or project token: a UUID next to RAILWAY_TOKEN, RAILWAY_API_TOKEN or the Project-Access-Token header.',
      regex: String.raw`(?i)\b(?:railway_api_token|railway_token|project-access-token)["']?[ \t]*[:=][ \t]*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`,
      secretGroup: 1,
      keywords: ['railway_token', 'railway_api_token', 'project-access-token'],
      entropy: 2.5,
      references: ['https://docs.railway.com/reference/cli-api', 'https://docs.railway.com/guides/public-api'],
      formatVerified: false,
    },
    {
      id: 'secret.heroku-api-key',
      description: 'Heroku OAuth access token or API key with the HRKU- prefix (issued since 1 April 2024).',
      regex: String.raw`${PRE}HRKU-([0-9A-Za-z_-]{20,128})`,
      secretGroup: 1,
      keywords: ['hrku-'],
      entropy: 3,
      stopwords: STOPWORDS,
      validate: 'not-identifier',
      references: ['https://devcenter.heroku.com/changelog-items/2800'],
      formatVerified: false,
    },
    {
      id: 'secret.fly-macaroon',
      description: 'Fly.io access token: the FlyV1 scheme followed by one or more comma-joined fm2_ macaroons.',
      regex: String.raw`${PRE}FlyV1[ \t]+(fm2_[A-Za-z0-9+/=_-]{20,1000}(?:,fm2_[A-Za-z0-9+/=_-]{20,1000})*)`,
      secretGroup: 1,
      keywords: ['flyv1'],
      entropy: 3,
      stopwords: STOPWORDS,
      references: ['https://docs.fly.io/security/tokens', 'https://docs.machines.dev/'],
      formatVerified: false,
    },
    {
      id: 'secret.github-fine-grained-pat',
      description: 'GitHub fine-grained personal access token (github_pat_ prefix).',
      regex: String.raw`${PRE}github_pat_([0-9A-Za-z_]{40,244})`,
      secretGroup: 1,
      keywords: ['github_pat_'],
      entropy: 3,
      stopwords: STOPWORDS,
      validate: 'not-identifier',
      references: ['https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats'],
      formatVerified: false,
    },
    {
      id: 'secret.supabase-access-token',
      description: 'Supabase personal access token for the Management API (sbp_ prefix; scoped tokens start sbp_fc).',
      regex: String.raw`${PRE}sbp_([0-9A-Za-z_]{32,128})`,
      secretGroup: 1,
      keywords: ['sbp_'],
      entropy: 3,
      stopwords: STOPWORDS,
      validate: 'not-identifier',
      references: ['https://supabase.com/docs/guides/platform/personal-access-tokens'],
      formatVerified: false,
    },
    {
      id: 'secret.supabase-secret-key',
      description: 'Supabase secret API key (sb_secret_ prefix): full data access, bypassing row-level security.',
      regex: String.raw`${PRE}sb_secret_([0-9A-Za-z_-]{20,128})`,
      secretGroup: 1,
      keywords: ['sb_secret_'],
      entropy: 3,
      stopwords: STOPWORDS,
      validate: 'not-identifier',
      references: ['https://supabase.com/docs/guides/api/api-keys'],
      formatVerified: false,
    },
    vercel('vcp', 'secret.vercel-personal-token', 'personal access token'),
    vercel('vci', 'secret.vercel-integration-token', 'integration token'),
    vercel('vca', 'secret.vercel-app-access-token', 'Sign in with Vercel app access token'),
    vercel('vcr', 'secret.vercel-app-refresh-token', 'Sign in with Vercel app refresh token'),
    vercel('vck', 'secret.vercel-api-key', 'API key (AI Gateway)'),
    {
      id: 'secret.database-url-password',
      description: 'Database or broker URL with a password in its userinfo (postgres, mysql, mariadb, mongodb, redis, amqp, mssql, cockroachdb, clickhouse).',
      regex: String.raw`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|cockroachdb|clickhouse)://[^\s:/?#@'"\x60<>]{0,256}:([^\s/?#@'"\x60<>{}]{3,256})@[^\s/?#@'"\x60<>]{1,256}`,
      secretGroup: 1,
      keywords: ['postgres', 'mysql', 'mariadb', 'mongodb', 'redis', 'amqp', 'mssql', 'sqlserver', 'cockroachdb', 'clickhouse'],
      allow: VALUE_ALLOW,
      stopwords: VALUE_STOPWORDS,
      // `postgres:postgres`, `guest:guest`, `root:root`: documented local defaults are placeholders, on any host.
      validate: 'userinfo-not-default',
      references: ['https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING-URIS', 'https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1'],
      formatVerified: true,
    },
    {
      id: 'secret.env-assignment',
      description: 'Assignment (environment, YAML, JSON, config) whose name ends in token, secret, secret_key, password, passwd, api_key, apikey or access_key, in any case (fixes the word-boundary miss on OPENAI_API_KEY= in secret.assignment; since catalog v5 also openai_api_key=, Github_Token=, "token": and secret:). A lower-case dotted code reference (user.password) is a variable, not a value, and a name after a colon, slash, dot or hyphen (an ARN segment such as :secret:name, a URL path, a flag) is not an assignment.',
      regex: String.raw`(?i)(?:^|[^0-9a-z_:/.-])([a-z0-9_]*(?:token|secret|secret_key|password|passwd|api_key|apikey|access_key))["']?[ \t]*[:=][ \t]*["']?${VALUE}`,
      secretGroup: 2,
      keywords: ['token', 'secret', 'password', 'passwd', 'api_key', 'apikey', 'access_key'],
      entropy: 2,
      allow: [...VALUE_ALLOW, CODE_REF],
      stopwords: VALUE_STOPWORDS,
      formatVerified: true,
    },
    {
      id: 'secret.quoted-assignment',
      description: 'Quoted literal assigned to a key named like api_key, client_secret, secret_key, password, access_token, auth_token or api_token, in any case and with any prefix (the lower-case forms secret.assignment covers today, without its word-boundary miss; api_token added by for Terraform-style cloudflare_api_token = "..."; bare token and secret keys since catalog v5).',
      regex: String.raw`(?i)(?:^|[^0-9a-z_-])[a-z0-9_-]{0,64}?(?:api[_-]?key|client[_-]?secret|secret[_-]?key|password|passwd|access[_-]?token|auth[_-]?token|api[_-]?token|token|secret)["']?[ \t]*(?::=|=>|:|=)[ \t]*["']([^"'\s$<{]{8,256})["']`,
      secretGroup: 1,
      keywords: ['apikey', 'api_key', 'api-key', 'client_secret', 'client-secret', 'clientsecret', 'secret_key', 'secret-key', 'secretkey', 'password', 'passwd', 'access_token', 'access-token', 'accesstoken', 'auth_token', 'auth-token', 'authtoken', 'api_token', 'api-token', 'apitoken', 'token', 'secret'],
      entropy: 2,
      allow: VALUE_ALLOW,
      stopwords: VALUE_STOPWORDS,
      formatVerified: true,
    },
    {
      id: 'secret.cli-credential-flag',
      description: 'A credential passed on a command line: --token, --password, --passwd, --api-key, --access-token, --auth-token or --client-secret with a literal value.',
      regex: String.raw`(?:^|\s)--(?:token|password|passwd|api-key|apikey|access-token|auth-token|client-secret)(?:=|[ \t]+)["']?([^\s"'\x60$<{(\[*%#-][^\s"'\x60;|&()<>{}]{5,512})`,
      secretGroup: 1,
      keywords: ['--token', '--password', '--passwd', '--api-key', '--apikey', '--access-token', '--auth-token', '--client-secret'],
      entropy: 2,
      allow: VALUE_ALLOW,
      stopwords: VALUE_STOPWORDS,
      formatVerified: true,
    },
    {
      id: 'secret.curl-user',
      description: 'curl -u or --user with a literal user:password.',
      regex: String.raw`\bcurl\b[^\n|;&]{0,256}?[ \t](?:-u|--user)[ \t]*["']?([^\s"'\x60:$<{]{1,256}:[^\s"'\x60]{1,256})`,
      secretGroup: 1,
      keywords: ['curl'],
      allow: [
        String.raw`^[^:]*:(?i)(?:x+|\*+|\.+|password|passwd|pass|secret|changeme|token|apikey|api[-_]key)$`,
        String.raw`^[^:]*:(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]*>)$`,
        String.raw`^(?i)(?:user(?:name)?|your[-_]?(?:user(?:name)?|email|login)):(?:pass(?:word)?|your[-_]?pass(?:word)?)$`,
      ],
      stopwords: VALUE_STOPWORDS,
      validate: 'userinfo-not-default',
      references: ['https://curl.se/docs/manpage.html#-u'],
      formatVerified: true,
    },
    {
      id: 'secret.basic-auth',
      description: 'Authorization: Basic header with inline base64 credentials that decode to user:password.',
      regex: String.raw`(?i)\bauthorization["']?[ \t]*[:=][ \t]*["']?basic[ \t]+([a-z0-9+/]{4,1000}={0,2})`,
      secretGroup: 1,
      keywords: ['authorization'],
      validate: 'basic-auth',
      references: ['https://www.rfc-editor.org/rfc/rfc7617'],
      formatVerified: true,
    },
    ...CONTEXT_RULES_V5,
    ...KEY_BLOCK_RULES,
    ...PROVIDER_RULES,
    ...PROVIDER_RULES_V5,
    // Govern Agents' own token family and the forms minted before it.
    ...SWAYANTRA_TOKEN_RULES,
  ],
};
