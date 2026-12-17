/**
 * Confidence, secret classes, placeholders and provider host sets ("Confidence and class decide the default action",
 * "Placeholders" and "Classes that need care").
 *
 * Every key-shaped value is built at run time from fragments, so this file
 * holds no literal token. Every value is fake.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { PATHS, type Manifest } from '../scripts/port-secret-rules';
import {
  BUILTIN_DETECTORS,
  classifyArguments,
  classifySecretFinding,
  fingerprintSecret,
  fingerprintToken,
  GEMINI_API_HOSTS,
  hostInSet,
  isPlaceholder,
  keyBody,
  LEGACY_SECRET_DETECTORS,
  placeholderReason,
  redactText,
  scanString,
  scanText,
  SECRET_CATALOG_DETECTORS,
  SECRET_CLASS_TABLE,
  UNKNOWN_SECRET,
  type Detector,
  type SecretClassification,
} from '../src/classify';
import { CONTEXT_WINDOW, looksLikeFirebaseConfig } from '../src/secrets/classes';
import { PLACEHOLDER_PATTERNS } from '../src/secrets/placeholders';
import { probeRegex } from '../src/secrets/redos';
import { SECRET_RULES } from '../src/secrets/rules.generated';

const fake = (...parts: string[]) => parts.join('');
const RAND = fake('Zq8R2mXv', '7LpK4nTd', '9WcY3bHf');
const b64u = (s: string) => Buffer.from(s).toString('base64url');
const jwt = (claims: object) => `${b64u('{"alg":"HS256","typ":"JWT"}')}.${b64u(JSON.stringify(claims))}.${fake('Zq8R2mXv7LpK', '4nTd9WcY3bHfJs6Q1aE5uG0oI8yT2rW')}`;
const GOOGLE = fake('AIza', 'SyD8xQ2mV7nL4kP9', 'wR3tY6bH1cJ5fG0a-Z_');
const KEY = new Uint8Array(32).map((_, i) => i + 7);

interface Seen extends SecretClassification {
  detector: string;
  value: string;
}

/** The secret findings in `text`, with the value each covers and what it is. */
function secretsIn(text: string, detectors: readonly Detector[] = BUILTIN_DETECTORS): Seen[] {
  return scanString(text, detectors)
    .findings.filter((f) => f.cls === 'secret')
    .map((f) => ({ detector: f.detector, value: text.slice(f.valueStart ?? f.start, f.valueEnd ?? f.end), ...f.secret! }));
}
const only = (text: string): Seen => {
  const found = secretsIn(text);
  expect(found).toHaveLength(1);
  return found[0]!;
};

describe('the 2.4 class table', () => {
  it('Stripe sk_test_ and rk_test_ (Clerk reuses sk_test_): medium, sandbox, on Stripe and Clerk hosts', () => {
    for (const key of [fake('sk_', 'test_', RAND), fake('rk_', 'test_', RAND)]) {
      const f = only(`export STRIPE_KEY=${key}`);
      expect(f).toMatchObject({ detector: 'secret.stripe-test-key', value: key, confidence: 'medium', secretClass: 'sandbox' });
      expect(hostInSet('api.stripe.com', f.providerHosts)).toBe(true);
      expect(hostInSet('api.clerk.com', f.providerHosts)).toBe(true);
      expect(hostInSet('api.example.com', f.providerHosts)).toBe(false);
    }
  });

  it('Stripe sk_live_, rk_live_, organisation keys and webhook secrets: high, live', () => {
    expect(only(fake('sk_', 'live_', RAND))).toMatchObject({ detector: 'secret.stripe-live-key', confidence: 'high', secretClass: 'live' });
    expect(only(fake('rk_', 'live_', RAND))).toMatchObject({ detector: 'secret.stripe-live-key', confidence: 'high', secretClass: 'live' });
    const org = fake('sk_', 'org_', 'live_', RAND);
    expect(only(`STRIPE_ORG_KEY=${org}`)).toMatchObject({ detector: 'secret.stripe-org-key', value: org, confidence: 'high', secretClass: 'live' });
    const wh = fake('whsec_', RAND, 'Js6Q1aE5');
    const f = only(`STRIPE_WEBHOOK_SECRET=${wh}`);
    expect(f).toMatchObject({ detector: 'secret.stripe-webhook-secret', value: wh, confidence: 'high', secretClass: 'live' });
    // A signing secret is never sent to any host, so no host is its provider's.
    expect(f.providerHosts).toEqual([]);
  });

  it('Stripe and Clerk pk_ keys, Supabase sb_publishable_ and the legacy anon JWT: public, still detected and masked', () => {
    for (const key of [fake('pk_', 'live_', RAND), fake('pk_', 'test_', 'Y2xlcmsuZXhhbXBsZS5jb20k')]) {
      expect(only(`loadStripe('${key}')`)).toMatchObject({ detector: 'secret.stripe-publishable-key', value: key, secretClass: 'public' });
      expect(redactText(`k=${key}`).text).toBe('k=[REDACTED:secret]');
    }
    const pub = fake('sb_', 'publishable_', 'Zq8R2mXv7LpK4nTd9WcY3b_Hf1Jc0Yb');
    expect(only(`SUPABASE_KEY=${pub}`)).toMatchObject({ detector: 'secret.supabase-publishable-key', secretClass: 'public' });
    const anon = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'anon', exp: 2000000000 });
    expect(only(`SUPABASE_ANON_KEY=${anon}`)).toMatchObject({ detector: 'secret.supabase-anon-jwt', value: anon, secretClass: 'public' });
    expect(classifyArguments({ k: anon })).toEqual(['secret']);
  });

  it('Supabase sb_secret_ and the legacy service_role JWT: high, elevated', () => {
    const sk = fake('sb_', 'secret_', RAND, 'Hf1Jc0Yb');
    expect(only(`SUPABASE_SECRET_KEY=${sk}`)).toMatchObject({ detector: 'secret.supabase-secret-key', confidence: 'high', secretClass: 'elevated' });
    const sr = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'service_role', exp: 2000000000 });
    const f = only(`SUPABASE_SERVICE_ROLE_KEY=${sr}`);
    expect(f).toMatchObject({ detector: 'secret.supabase-service-role-jwt', value: sr, confidence: 'high', secretClass: 'elevated' });
    expect(hostInSet('abcdefghijklmnopqrst.supabase.co', f.providerHosts)).toBe(true);
  });

  it('a Supabase JWT is classed by its role claim; any other JWT stays a medium, live bearer credential', () => {
    const role = (r: string) => only(`Authorization: Bearer ${jwt({ role: r, exp: 2000000000 })}`);
    expect(role('service_role')).toMatchObject({ detector: 'secret.supabase-service-role-jwt', secretClass: 'elevated' });
    expect(role('anon')).toMatchObject({ detector: 'secret.supabase-anon-jwt', secretClass: 'public' });
    expect(role('authenticated')).toMatchObject({ detector: 'secret.jwt', confidence: 'medium', secretClass: 'live' });
    // A payload that is not JSON has no role: a generic JWT.
    const odd = fake('eyJhbGciOiJIUzI1NiJ9', '.', 'eyJub3QganNvbg', '.', 'Zq8R2mXv7LpK4nTd9WcY3bHf');
    expect(secretsIn(odd).map((f) => f.detector)).toEqual(['secret.jwt']);
  });

  it('Google AIza: a medium credential on *.googleapis.com, high in a Gemini or server context', () => {
    const plain = only(`curl "https://maps.googleapis.com/maps/api/geocode/json?key=${GOOGLE}"`);
    expect(plain).toMatchObject({ detector: 'secret.google-api-key', value: GOOGLE, confidence: 'medium', secretClass: 'live' });
    expect(plain.subclass).toBeUndefined();
    expect(hostInSet('generativelanguage.googleapis.com', plain.providerHosts)).toBe(true);
    expect(hostInSet('googleapis.com', plain.providerHosts)).toBe(false);
    expect(hostInSet('evilgoogleapis.com', plain.providerHosts)).toBe(false);
    for (const text of [
      `curl -H "x-goog-api-key: ${GOOGLE}" https://generativelanguage.googleapis.com/v1beta/models`,
      `export GEMINI_API_KEY=${GOOGLE}`,
      `from google import genai\nclient = genai.Client(api_key="${GOOGLE}")`,
      `FCM_SERVER_KEY=${GOOGLE}`,
    ]) expect({ text, f: only(text) }).toMatchObject({ text, f: { detector: 'secret.google-api-key', confidence: 'high', secretClass: 'live' } });
    // The Gemini endpoints denies a key to unless the broker injects it.
    expect(hostInSet('generativelanguage.googleapis.com', GEMINI_API_HOSTS)).toBe(true);
    expect(hostInSet('us-central1-aiplatform.googleapis.com', GEMINI_API_HOSTS)).toBe(true);
    expect(hostInSet('a.b-aiplatform.googleapis.com', GEMINI_API_HOSTS)).toBe(false);
    expect(hostInSet('maps.googleapis.com', GEMINI_API_HOSTS)).toBe(false);
  });

  it('AIza inside a Firebase client config is the firebase-client sub-class; a Gemini context wins over it', () => {
    const web = `const firebaseConfig = {\n  apiKey: "${GOOGLE}",\n  authDomain: "demo-app.firebaseapp.com",\n  projectId: "demo-app",\n  storageBucket: "demo-app.firebasestorage.app",\n  messagingSenderId: "1234567890",\n  appId: "1:1234567890:web:abcdef"\n};\ninitializeApp(firebaseConfig);`;
    expect(only(web)).toMatchObject({ detector: 'secret.google-api-key', confidence: 'medium', secretClass: 'live', subclass: 'firebase-client' });
    const env = `NEXT_PUBLIC_FIREBASE_API_KEY=${GOOGLE}\nNEXT_PUBLIC_FIREBASE_AUTH_DOMAIN=demo-app.firebaseapp.com\nNEXT_PUBLIC_FIREBASE_PROJECT_ID=demo-app`;
    expect(only(env)).toMatchObject({ subclass: 'firebase-client' });
    // Firebase alone, or a lone config key, is not a client config.
    expect(only(`FIREBASE_TOKEN_HINT=1 key=${GOOGLE}`).subclass).toBeUndefined();
    expect(looksLikeFirebaseConfig('projectid only')).toBe(false);
    // Firebase AI Logic calls Gemini with the config key: the Gemini reading wins.
    const ai = `${web}\nconst model = getGenerativeModel(getAI(app, { backend: new GoogleAIBackend() }), { model: "gemini-2.5-flash" });`;
    const f = only(ai);
    expect(f).toMatchObject({ confidence: 'high' });
    expect(f.subclass).toBeUndefined();
    // Context past the window does not count.
    const far = `authDomain: "x.firebaseapp.com", projectId: "x", firebase${' '.repeat(CONTEXT_WINDOW + 10)}key=${GOOGLE}`;
    expect(only(far).subclass).toBeUndefined();
  });

  it('Google authorization keys bound to a service account: a context rule (medium) until the format is confirmed', () => {
    const value = fake('AQ.', 'Ab8RN6Lq2Xv9Tz4Pw7Ks3Md5Hf1Jc0Yb');
    for (const text of [`export GEMINI_API_KEY=${value}`, `curl -H 'x-goog-api-key: ${value}' https://generativelanguage.googleapis.com/v1beta/models`, `{"keyString": "${value}"}`]) {
      expect({ text, f: only(text) }).toMatchObject({ text, f: { detector: 'secret.google-authorization-key', value, confidence: 'medium', secretClass: 'live' } });
    }
    // An AIza key in the same context is the provider rule's.
    expect(only(`GEMINI_API_KEY=${GOOGLE}`).detector).toBe('secret.google-api-key');
  });

  it('Admin API keys are elevated; the Azurite emulator key, which Microsoft publishes, is public', () => {
    expect(only(`OPENAI_ADMIN_KEY=${fake('sk-', 'admin-', RAND, 'Qw3rTy8uIo9p')}`)).toMatchObject({ detector: 'secret.openai-api-key', secretClass: 'elevated' });
    expect(only(`OPENAI_API_KEY=${fake('sk-', 'proj-', RAND, 'Qw3rTy8uIo9p')}`)).toMatchObject({ detector: 'secret.openai-api-key', secretClass: 'live' });
    expect(only(`ANTHROPIC_ADMIN_KEY=${fake('sk-', 'ant-', 'admin01-', RAND, 'Qw3rTy8uIo9pAs2dFg4h')}`)).toMatchObject({ detector: 'secret.anthropic-api-key', secretClass: 'elevated' });
    expect(only(`ANTHROPIC_API_KEY=${fake('sk-', 'ant-', 'api03-', RAND, 'Qw3rTy8uIo9pAs2dFg4h')}`)).toMatchObject({ detector: 'secret.anthropic-api-key', secretClass: 'live' });
    const azurite = fake('Eby8vdM02x', 'NOcqFlqUwJ', 'PLlmEtlCDX', 'J1OUzFT50u', 'SRZ6IFsuFq', '2UVErCz4I6', 'tq/K1SZFPT', 'Otr/KBHBek', 'soGMGw==');
    const emu = only(`DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=${azurite};BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;`);
    expect(emu).toMatchObject({ detector: 'secret.azure-account-key', confidence: 'high', secretClass: 'public', subclass: 'well-known-emulator' });
    const real = fake('Qw3rTy8uIo9pAs2dFg4hJk6lZx7cVb5nM1qW', 'e2rT3yU4iO5pA6sD7fG8hJ9kL0zX1cV2bN3mQ4wE5rT6yU7i==');
    expect(only(`AccountName=prod;AccountKey=${real};EndpointSuffix=core.windows.net`)).toMatchObject({ detector: 'secret.azure-account-key', confidence: 'medium', secretClass: 'live' });
  });

  it('the legacy secret.stripe detector is split by class; secret.google-api-key moved into the catalog', () => {
    const ids = BUILTIN_DETECTORS.map((d) => d.id);
    expect(ids).not.toContain('secret.stripe');
    for (const id of ['secret.stripe-live-key', 'secret.stripe-test-key', 'secret.stripe-org-key', 'secret.stripe-webhook-secret', 'secret.stripe-publishable-key', 'secret.google-api-key']) {
      expect(SECRET_CATALOG_DETECTORS.map((d) => d.id)).toContain(id);
    }
    expect(LEGACY_SECRET_DETECTORS.map((d) => d.id)).not.toContain('secret.google-api-key');
    // Masks still cover the whole Stripe key, prefix included, as secret.stripe's did.
    expect(redactText(`token ${fake('sk_', 'live_', RAND)} for you`).text).toBe('token [REDACTED:secret] for you');
  });
});

describe('every detector carries a confidence, a class and a provider host set', () => {
  const manifest = JSON.parse(readFileSync(PATHS.manifest, 'utf8')) as Manifest;

  it('every catalog rule, in the manifest and the generated file alike', () => {
    const byId = new Map(SECRET_RULES.map((r) => [r.id, r]));
    for (const r of manifest.rules) {
      const g = byId.get(r.id)!;
      expect({ id: r.id, confidence: g.confidence, secretClass: g.secretClass, providerHosts: [...g.providerHosts] }).toEqual({ id: r.id, confidence: r.confidence, secretClass: r.secretClass, providerHosts: r.providerHosts });
      if (r.source === 'clean-room') expect({ id: r.id, row: SECRET_CLASS_TABLE[r.id] }).toEqual({ id: r.id, row: { confidence: r.confidence, secretClass: r.secretClass, providerHosts: r.providerHosts } });
    }
  });

  it('every built-in secret detector, legacy ones included, and every finding', () => {
    for (const d of BUILTIN_DETECTORS.filter((x) => x.cls === 'secret')) {
      const m = d.rule ?? d.secret;
      expect({ id: d.id, has: m !== undefined && ['high', 'medium', 'low'].includes(m.confidence) }).toEqual({ id: d.id, has: true });
    }
    expect(Object.keys(SECRET_CLASS_TABLE).filter((id) => !BUILTIN_DETECTORS.some((d) => d.id === id))).toEqual([]);
  });

  it('confidence decides overlaps before list order', () => {
    const low: Detector = { id: 'secret.low', cls: 'secret', re: /k=\w+/g, keywords: ['k='], secret: { confidence: 'low', secretClass: 'live', providerHosts: [] } };
    const high: Detector = { id: 'secret.high', cls: 'secret', re: /hi_\w+/g, keywords: ['hi_'], secret: { confidence: 'high', secretClass: 'live', providerHosts: [] } };
    const untyped: Detector = { id: 'secret.tenant', cls: 'secret', re: /k=hi_\w+/g, keywords: ['k='] };
    const found = scanString(`k=hi_${RAND}`, [untyped, low, high]).findings;
    expect(found.map((f) => [f.detector, f.secret?.confidence])).toEqual([['secret.high', 'high']]);
    // A secret detector with no metadata (a tenant class) ranks last and its findings are unknown secrets.
    expect(scanString(`k=${RAND}`, [untyped, low]).findings.map((f) => f.detector)).toEqual(['secret.low']);
    expect(scanString(`k=hi_${RAND}`, [untyped]).findings.map((f) => f.secret)).toEqual([UNKNOWN_SECRET]);
    // A provider rule outranks a context rule of lower confidence on the same span.
    expect(only(`STRIPE_SECRET_KEY=${fake('sk_', 'test_', RAND)}`).detector).toBe('secret.stripe-test-key');
  });

  it('a hook token keeps its detector\'s class, and the context around it still refines it', () => {
    const sr = fingerprintToken('secret.supabase-service-role-jwt', fingerprintSecret(KEY, 'secret.supabase-service-role-jwt', 'x'));
    expect(only(`SUPABASE_SERVICE_ROLE_KEY=${sr}`)).toMatchObject({ detector: 'secret.supabase-service-role-jwt', secretClass: 'elevated' });
    const g = fingerprintToken('secret.google-api-key', fingerprintSecret(KEY, 'secret.google-api-key', GOOGLE));
    expect(only(`curl -H "x-goog-api-key: ${g}" https://generativelanguage.googleapis.com/v1beta/models`)).toMatchObject({ confidence: 'high' });
    expect(only(`key=${g}`)).toMatchObject({ confidence: 'medium' });
    // The value is not visible in a token, so value refinements fall back to the row.
    expect(classifySecretFinding('secret.openai-api-key', SECRET_CLASS_TABLE['secret.openai-api-key'], 'x', 0, 1, null).secretClass).toBe('live');
    expect(classifySecretFinding('secret.anything', undefined, 'x', 0, 1, 'x')).toBe(UNKNOWN_SECRET);
  });
});

describe('placeholders', () => {
  it('a placeholder in the key body\'s position is not a finding', () => {
    for (const text of [
      fake('STRIPE_SECRET_KEY=', 'sk_', 'live_', 'x'.repeat(24)),
      fake('STRIPE_SECRET_KEY=', 'sk_', 'live_', 'EXAMPLEKEY0123456789'),
      fake('aws_access_key_id = ', 'AKIA', 'IOSFODNN7', 'EXAMPLE'),
      fake('GITHUB_TOKEN=', 'ghp_', '0'.repeat(36)),
      'STRIPE_SECRET_KEY=${STRIPE_SECRET_KEY}',
      'GITHUB_TOKEN=<token>',
      'OPENAI_API_KEY=your-openai-api-key',
      'password = "changeme"',
      'Authorization: Bearer YOUR_ACCESS_TOKEN_HERE',
      fake('key=', 'AIza', 'X'.repeat(35)),
      fake('SUPABASE_KEY=', 'sb_', 'secret_', 'x'.repeat(24)),
    ]) expect({ text, found: secretsIn(text) }).toEqual({ text, found: [] });
  });

  it('a real-looking key is detected wherever it appears: fixture paths, nearby words and prefixes never suppress it', () => {
    const live = fake('sk_', 'live_', RAND);
    expect(classifyArguments({ path: 'packages/app/test/fixtures/keys.env', content: `STRIPE_SECRET_KEY=${live}` })).toEqual(['secret']);
    expect(only(`# example key for test/fixtures (placeholder, changeme)\n${live}`).value).toBe(live);
    expect(only(`// test/fixtures/stripe.ts: ${fake('sk_', 'test_', RAND)}`).secretClass).toBe('sandbox');
    // No class is suppressed by prefix: test and publishable keys are found, and their class decides the action.
    expect(secretsIn(`${fake('sk_', 'test_', RAND)} ${fake('pk_', 'test_', RAND)}`).map((f) => f.secretClass)).toEqual(['sandbox', 'public']);
  });

  it('the key body is the match without its prefix keyword; reasons name the shape', () => {
    const rule = { keywords: ['sk_live_', 'bearer'] };
    expect(keyBody(rule, fake('sk_', 'live_', 'abc'))).toBe('abc');
    expect(keyBody(rule, 'Bearer  your_token')).toBe('your_token');
    expect(keyBody({ keywords: [] }, 'abc')).toBe('abc');
    expect(placeholderReason(rule, fake('sk_', 'live_', 'aaaaaaaa'))).toBe('repeated');
    expect(placeholderReason(rule, fake('sk_', 'live_', 'xxxx'))).toBe('repeated');
    expect(placeholderReason({ keywords: [] }, 'changeme')).toBe('word');
    expect(placeholderReason({ keywords: [] }, 'insert_token_here')).toBe('prompt');
    expect(placeholderReason({ keywords: [] }, '${TOKEN}')).toBe('reference');
    expect(placeholderReason({ keywords: [] }, 'process.env.STRIPE_KEY')).toBe('reference');
    expect(placeholderReason({ keywords: [] }, 'abcd...wxyz')).toBe('truncated');
    expect(placeholderReason({ keywords: [] }, fake('Zq8R2', 'EXAMPLE', 'mXv7'))).toBe('marker');
    // Placeholder rules v2: a run of eight x's of one case is a marker; four x's inside a random body are not.
    expect(placeholderReason({ keywords: [] }, fake('Zq8R2', 'xxxxxxxx', 'mXv7'))).toBe('marker');
    expect(placeholderReason({ keywords: [] }, fake('Zq8R2', 'xxxx', 'mXv7'))).toBeNull();
    // An instruction word followed by a random-looking run is not a prompt.
    expect(placeholderReason({ keywords: [] }, fake('add_', RAND))).toBeNull();
    expect(placeholderReason({ keywords: [] }, RAND)).toBeNull();
    // Short repeats are not placeholders by repetition alone.
    expect(placeholderReason({ keywords: [] }, 'aaa')).toBeNull();
  });

  it('a body that fails the rule\'s length test is a placeholder', () => {
    const rule = { keywords: ['tok_'], bodyLengths: [8, 12] };
    expect(isPlaceholder(rule, fake('tok_', 'Zq8R2mXv'))).toBe(false);
    expect(isPlaceholder(rule, fake('tok_', 'Zq8R2mXv7LpK'))).toBe(false);
    expect(isPlaceholder(rule, fake('tok_', 'Zq8R2mXv7'))).toBe(true);
    expect(placeholderReason(rule, fake('tok_', 'Zq8R2mXv7'))).toBe('length');
    expect(isPlaceholder({ keywords: ['tok_'], bodyLengths: null }, fake('tok_', 'Zq8R2mXv7'))).toBe(false);
  });

  it('every placeholder pattern passes the ReDoS probe', () => {
    for (const re of PLACEHOLDER_PATTERNS) {
      const r = probeRegex(re, ['x', 'X', '$', '{', '}', '<', '>', '.', '_', '-', 'a', 'A', '0', ' ', '='], ['your_', 'example', 'process.env.']);
      expect({ re: re.source.slice(0, 40), ok: r.ok }).toEqual({ re: re.source.slice(0, 40), ok: true });
    }
  }, 60_000);
});
