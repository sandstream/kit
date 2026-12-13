/**
 * A positive and a negative example for every pattern in `SECRET_PATTERNS`, checked by
 * `redactSecrets-corpus.test.ts`.
 *
 * Each positive is built in the vendor's documented format, and the entry cites the document. Where
 * the vendor states only a prefix, the citation says so and names where the rest of the shape comes
 * from. Values are fake: an example the vendor or the RFC prints, or a `fake()` body that spells
 * `FakeKitTestKey…`. So that no scanner (GitHub push protection, gitleaks, kit's own gates) reads
 * this file as a leak, every credential-shaped string is joined at runtime (`j()`), with the prefix
 * apart from the body. The test fails if kit's own patterns find anything in this file's source.
 */

export interface CorpusExample {
  text: string;
  why: string;
}

export interface PatternCorpus {
  /** A `SECRET_PATTERNS` label. Each pattern under the label must match one of `positives`. */
  label: string;
  /** Where the format is documented. */
  source: string;
  /** Strings `findSecrets` must report under `label`, and `redactSecrets` must change. */
  positives: CorpusExample[];
  /** Near-misses `findSecrets` must not report under `label`. */
  negatives: CorpusExample[];
}

/** Joins the parts of a string kept apart in source, so no scanner reads it as a credential. */
export function j(...parts: string[]): string {
  return parts.join("");
}

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const B64URL = BASE62 + "-_";
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const HEX = "0123456789abcdef";

/** `n` characters spelling `FakeKitTestKey0123456789` over and over, keeping only `alphabet`. */
export function fake(n: number, alphabet: string = BASE62): string {
  const usable = [..."FakeKitTestKey0123456789"].filter((ch) => alphabet.includes(ch));
  let out = "";
  for (let i = 0; out.length < n; i++) out += usable[i % usable.length];
  return out;
}

type Example = CorpusExample & { match: boolean };
const hit = (text: string, why: string): Example => ({ text, why, match: true });
const miss = (text: string, why: string): Example => ({ text, why, match: false });
function entry(label: string, source: string, examples: Example[]): PatternCorpus {
  const strip = ({ text, why }: Example): CorpusExample => ({ text, why });
  return {
    label,
    source,
    positives: examples.filter((e) => e.match).map(strip),
    negatives: examples.filter((e) => !e.match).map(strip),
  };
}

const GH_DOCS =
  "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats";
const GH_STATELESS =
  "https://github.blog/changelog/2026-04-24-notice-about-upcoming-new-format-for-github-app-installation-tokens/";
const AWS_CLI = "https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html";
const AWS_IDS =
  "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids";
const SLACK = "https://docs.slack.dev/authentication/tokens";
const RFC = (n: number, part: string) => `https://www.rfc-editor.org/rfc/rfc${n}#${part}`;
const MACHINE_KEY =
  "https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)";
const ADONET =
  "https://learn.microsoft.com/en-us/dotnet/framework/data/adonet/connection-string-syntax";
const NO_OPENAI_DOC = "no fetchable OpenAI doc states it (platform.openai.com refused the fetch)";

// RFC 7519 §3.1 prints this JWT (header, claims, and the RFC 7515 HMAC example signature).
const RFC7519_JWT = j(
  "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9",
  ".",
  "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
  ".",
  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
);
const pem = (label: string) =>
  j("-----BEGIN ", label, "-----\n", "MIIEvQ", fake(60), "\n-----END ", label, "-----");

export const SECRET_PATTERN_CORPUS: PatternCorpus[] = [
  entry("stripe-key", "https://docs.stripe.com/keys (sk_, pk_, rk_; test or live)", [
    hit(j("sk_", "live_", fake(24)), "secret key, live mode"),
    hit(j("rk_", "test_", fake(32)), "restricted key, test mode"),
    miss(j("sk_", "live_", fake(12)), "body shorter than 20"),
    miss(j("sk_", "prod_", fake(24)), "mode is neither test nor live"),
    miss(j("task_", "test_", fake(24)), "`sk` inside a word"),
  ]),
  entry("stripe-webhook-secret", "https://docs.stripe.com/webhooks (whsec_)", [
    hit(j("whsec_", fake(32)), "endpoint signing secret"),
    miss(j("endpoint_secret = 'whsec_", "...'"), "the docs' own placeholder"),
  ]),
  entry("github-classic-pat", `${GH_DOCS} (ghp_; 40 characters: see secret-token-checksum)`, [
    hit(j("ghp_", fake(36)), "prefix and 36 base62 characters"),
    miss(j("ghp_", fake(20)), "body too short"),
  ]),
  entry("github-oauth", `${GH_DOCS} (gho_)`, [
    hit(j("gho_", fake(36)), "OAuth access token"),
    miss(j("gho_", fake(16)), "body too short"),
  ]),
  entry("github-server-token", `${GH_DOCS} (ghu_, ghs_, ghr_); ghs_APPID_JWT: ${GH_STATELESS}`, [
    hit(j("ghu_", fake(36)), "user-to-server token"),
    hit(j("ghr_", fake(36)), "refresh token"),
    hit(j("ghs_", fake(36)), "installation token, 40-character form"),
    hit(
      j("ghs_", "1234567", "_", RFC7519_JWT),
      "stateless installation token (all since 2026-10-02)",
    ),
    miss(j("ghs_", "1234567", "_", "notajwt"), "app id with no JWT after it"),
    miss(j("ghx_", fake(36)), "no such GitHub prefix"),
  ]),
  entry("github-fine-pat", `${GH_DOCS} (github_pat_; the docs give no length)`, [
    hit(j("github_pat_", fake(22), "_", fake(59)), "fine-grained PAT"),
    miss(j("github_pat_", fake(20)), "body too short"),
  ]),
  entry("aws-access-key", `${AWS_IDS} (AKIA, ASIA); example values: ${AWS_CLI}`, [
    hit(j("AKIA", "IOSFODNN7EXAMPLE"), "AWS's documented example access key id"),
    hit(j("ASIA", fake(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")), "STS temporary key id"),
    miss(j("AIDA", "IOSFODNN7EXAMPLE"), "AIDA is an IAM user id, not a key"),
    miss(j("AKIA", "IOSFODNN7EXAMPLEX"), "17 characters after the prefix"),
  ]),
  entry("aws-secret-key", AWS_CLI, [
    hit(
      j("aws_secret_access_key", " = ", "wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"),
      "the docs' example",
    ),
    miss(j("aws_secret_access_key", " = ", "${AWS_SECRET}"), "a shell reference"),
    miss(j("aws_secret_access_key", " = ", fake(39)), "39 characters"),
  ]),
  entry("gcp-private-key", "https://cloud.google.com/iam/docs/keys-create-delete (key JSON)", [
    hit(j('"private_key": "', pem("PRIVATE KEY").replace(/\n/g, "\\n"), '\\n"'), "JSON field"),
    miss(j('"private_key_id": "', fake(40, HEX), '"'), "the key id"),
    miss(j('"private_key": "-----BEGIN ', "PRIVATE KEY-----"), "no END marker"),
  ]),
  entry("pem-private-key", `RFC 7468 §10, §11: ${RFC(7468, "section-10")}`, [
    hit(pem("PRIVATE KEY"), "PKCS #8 private key"),
    hit(pem("RSA PRIVATE KEY"), "OpenSSL's traditional RSA label"),
    miss(pem("PUBLIC KEY"), "a public key"),
    miss(pem("CERTIFICATE"), "a certificate"),
  ]),
  entry("google-api-key", "Google documents no key format; AIza + 35 is what its pages serve", [
    hit(j("AIza", "Sy", fake(33, B64URL)), "AIza and 35 characters"),
    miss(j("AIza", fake(36)), "too long: no word boundary after 35"),
  ]),
  entry("slack-token", `${SLACK} (xoxb-, xoxp-, xwfp-, and the example user token)`, [
    hit(j("xoxp-", "111-222-333-", "d6bc768406e5c2e6958cfc399b438004"), "Slack's example token"),
    hit(j("xoxb-", "123456789012-", fake(24)), "bot token"),
    hit(j("xwfp-", "123456789012-", fake(24)), "workflow token"),
    miss(j("xoxo-", "123456789012-", fake(24)), "no such Slack prefix"),
    miss(j("xoxb-", "123"), "too short"),
  ]),
  entry("jwt", `RFC 7519 §3.1: ${RFC(7519, "section-3.1")}`, [
    hit(RFC7519_JWT, "the RFC's example JWT"),
    miss(j("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9", ".", "e30"), "two segments"),
  ]),
  entry(
    "ai-api-key",
    `https://docs.anthropic.com/en/api/admin-api/apikeys/get-api-key (sk-ant-api03-); sk-proj-: ${NO_OPENAI_DOC}`,
    [
      hit(j("sk-ant-", "api03-", fake(40, B64URL)), "Anthropic API key"),
      hit(j("sk-proj-", fake(48)), "OpenAI project key"),
      miss(j("sk-ant-", "api03-R2D...igAA"), "the docs' own partial_key_hint"),
    ],
  ),
  entry("openai-key", `legacy sk- plus 48 base62; ${NO_OPENAI_DOC}`, [
    hit(j("sk-", fake(48)), "legacy user key"),
    miss(j("sk-", fake(39)), "39 characters"),
    miss(j("disk-", fake(48)), "`sk-` inside a word"),
  ]),
  entry(
    "resend-key",
    "https://resend.com/docs/api-reference/introduction gives only re_; 8+24 base58 is TruffleHog's Resend detector (kit#1328)",
    [
      hit(j("re_", fake(8, BASE58), "_", fake(24, BASE58)), "re_, 8, _, 24 base58"),
      miss("re_compile_fastmap_iter", "vendored GNU regex identifier (sweep 2026-12-04)"),
      miss("re_string_context_at", "vendored GNU regex identifier"),
      miss("re_node_set_init_union", "vendored GNU regex identifier"),
      miss(j("re_", "123456789"), "the docs' own placeholder"),
      miss(j("re_", fake(8, BASE58), "_", fake(23, BASE58)), "23 characters after the `_`"),
    ],
  ),
  entry(
    "azure-account-key",
    "https://learn.microsoft.com/en-us/azure/storage/common/storage-configure-connection-string (AccountKey=, 88 base64)",
    [
      hit(
        j("AccountName=fake;", "AccountKey=", fake(86, BASE62 + "+/"), "=="),
        "connection string",
      ),
      miss(j("AccountName=account1;", "AccountKey=key1;"), "the Azurite docs' placeholder"),
    ],
  ),
  entry(
    "sendgrid-key",
    "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys (no format stated; keys are SG.<22>.<43>)",
    [
      hit(j("SG", ".", fake(22, B64URL), ".", fake(43, B64URL)), "API key"),
      miss(j("SG", ".", "short", ".", fake(43)), "first segment too short"),
      miss("config.SG.enabled", "a dotted property path"),
    ],
  ),
  entry("slack-app-token", `${SLACK} (xapp-, and rotating xoxe.xapp-)`, [
    hit(j("xapp-", "1-A0123456789-1234567890123-", fake(32, HEX)), "app-level token"),
    hit(j("xoxe.", "xapp-", "1-A0123456789-", fake(32, HEX)), "rotating app-level token"),
    miss(j("xapp-", "1"), "too short"),
  ]),
  entry(
    "npm-token",
    "https://github.blog/changelog/2021-09-23-npm-has-a-new-access-token-format/",
    [
      hit(j("npm_", fake(36)), "access token"),
      miss("npm_config_registry", "npm config env name"),
      miss("npm_package_version", "npm package env name"),
      miss(j("npm_", fake(35)), "35 characters"),
    ],
  ),
  entry("kv-secret", "dotenv KEY=value (kit's own rule; no vendor format)", [
    hit(j("API_TOKEN", "=", fake(32)), "uppercase name, 20+ character value"),
    miss(j("GITHUB_SHA", "=", fake(40, HEX)), "excluded CI metadata name"),
    miss(j("KIT_FLAG", "=", fake(24)), "kit's own flag namespace"),
  ]),
  entry("keyed-secret", "field assignments in dotenv, JSON and code (kit's own rule)", [
    hit(j('password: "', "Hunter2-Correct-Horse", '"'), "quoted value"),
    hit(j("api_key", "=", fake(24)), "unquoted value"),
    miss(j('password: "', "short", '"'), "value shorter than 8"),
    miss(j("token = ", "config.auth.token"), "a dotted code expression"),
    miss(j('"password": "', "Contraseña", '"'), "an i18n label (#580)"),
    miss(j("sorted(rows, key=", "_font_text_for_row)"), "a snake_case function name"),
    miss(j("f(", "key", ": DocumentRegistryBucketKey", ")"), "a type (typescript.d.ts)"),
    miss(j("readonly ", "credentials", ": CredentialsContainer;"), "a type (lib.dom.d.ts)"),
  ]),
  entry(
    "terraform-sensitive",
    "https://developer.hashicorp.com/terraform/language/values/variables",
    [
      hit(j("sensitive", ' = "', fake(24), '"'), "a literal value assigned to sensitive"),
      miss("sensitive = true", "the documented flag"),
    ],
  ),
  entry("tfstate-value", "https://developer.hashicorp.com/terraform/language/state (outputs)", [
    hit(j('"value": "', fake(28), '"'), "a resolved output value"),
    miss('"value": "us-east-1"', "short value"),
  ]),
  entry("url-credentials", `RFC 3986 §3.2.1: ${RFC(3986, "section-3.2.1")}`, [
    hit(j("postgres://app:", fake(20), "@db.example.com:5432/app"), "password in userinfo"),
    miss("https://example.com:8443/path", "a port, no userinfo"),
    miss(j("mysql://${p.user}:", "${password.plain_text}", "@${p.host}"), "a template literal"),
    miss(j("postgres://app:", "${DB_PASSWORD}", "@db:5432/app"), "an env placeholder"),
  ]),
  entry("url-token-userinfo", `RFC 3986 §3.2.1: ${RFC(3986, "section-3.2.1")}`, [
    hit(j("https://", fake(40), "@github.com/org/repo.git"), "token as username"),
    miss("https://git@github.com/org/repo.git", "a short username"),
  ]),
  entry("url-query-token", `RFC 6750 §2.3: ${RFC(6750, "section-2.3")}`, [
    hit(j("https://hooks.example.com/x?access_token", "=", fake(24)), "token in a query"),
    miss("https://example.com/x?token=abc", "value too short"),
  ]),
  entry("oauth-callback-code", `RFC 6749 §4.1.2: ${RFC(6749, "section-4.1.2")}`, [
    hit(
      j("https://c.example.com/cb?code=", "SplxlOBeZQQYbYS6WxSbIA", "&state=xyz"),
      "the RFC's example",
    ),
    miss(j("https://c.example.com/cb?code=", "SplxlOBeZQQYbYS6WxSbIA"), "no state"),
    miss("https://example.com/x?code=404&state=ok", "code too short"),
  ]),
  entry("oauth-code-verifier", `RFC 7636 Appendix B: ${RFC(7636, "appendix-B")}`, [
    hit(j("code_verifier=", "dBjftJeZ4CVP-mB92K27", "uhbUJU1p1r_wW1gFWFOEjXk"), "RFC's example"),
    miss(j("code_verifier=", fake(42)), "42 characters, below RFC 7636's 43"),
  ]),
  entry("bearer-header", `RFC 6750 §2.1: ${RFC(6750, "section-2.1")}`, [
    hit(j("Authorization: Bearer ", fake(32)), "an opaque bearer token"),
    miss(j("Authorization: Bearer ", "mF_9.B5f-4.1JqM"), "the RFC's 14 characters, under 16"),
    miss("Bearer authentication", "prose"),
  ]),
  entry("aspnet-machine-key", `ASP.NET <machineKey> element: ${MACHINE_KEY}`, [
    hit(j('<machineKey validationKey="', fake(128, HEX), '" />'), "a 128-hex validationKey"),
    hit(j('decryptionKey="', fake(64, HEX), '"'), "a 64-hex decryptionKey"),
    miss('<machineKey validationKey="AutoGenerate,IsolateApps" />', "the documented default"),
    miss(j('validationKey="', fake(16, HEX), '"'), "16 hex characters, under 32"),
  ]),
  entry("adonet-password", `ADO.NET connection string syntax: ${ADONET}`, [
    hit(j("Server=db;User Id=sa;Pass", "word=", fake(16), ";"), "Password= in a connection string"),
    hit(j("Data Source=sql01;Pw", "d=", fake(12)), "Pwd= at the end of the string"),
    miss("Server=db;Password=<your-password>;", "a placeholder"),
    miss("Server=db;Password=short;", "value shorter than 8"),
  ]),
];
