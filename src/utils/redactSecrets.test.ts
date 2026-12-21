import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  redactSecrets,
  safeStatusLine,
  findSecrets,
  shannonEntropy,
  secretValuesFromEnv,
  SECRET_PATTERNS,
  SECRET_SHAPE_COUNT,
  secretShapeLabels,
} from "./redactSecrets.js";

/** A linear scan of these inputs takes about 25 ms, a backtracking pattern more than ten seconds. */
const SCAN_LIMIT_MS = 1000;

/**
 * The fastest of three scans, in ms of this process's CPU time. The clock also counts what a loaded
 * CI machine gives other processes, which failed a linear scan. Windows keeps the clock, whose
 * process times tick at 15.6 ms.
 */
function fastestScanMs(payload: string): number {
  const runs = [0, 1, 2].map(() => {
    const cpu0 = process.cpuUsage();
    const t0 = process.hrtime.bigint();
    redactSecrets(payload);
    findSecrets(payload);
    if (process.platform === "win32") return Number(process.hrtime.bigint() - t0) / 1e6;
    const cpu = process.cpuUsage(cpu0);
    return (cpu.user + cpu.system) / 1000;
  });
  return Math.min(...runs);
}

describe("findSecrets — entropy backstop (fail-closed shared-memory gate)", () => {
  const has = (text: string, opts?: { entropyBackstop?: boolean }) =>
    findSecrets(text, opts).some((f) => f.label === "high-entropy-kv");

  it("catches a high-entropy value under an allowlisted env prefix (the gap)", () => {
    // KIT_/GITHUB_ are allowlisted by the kv-secret regex, so the default scan
    // misses this — the backstop must catch it.
    const leak = "KIT_SECRET=xQ9fL2vN8pR4tW6yA1bC3dE5gH7jK0mPzStV";
    assert.equal(has(leak), false, "default scan honors the prefix allowlist");
    assert.equal(has(leak, { entropyBackstop: true }), true, "backstop catches it");
    assert.equal(
      has("GITHUB_TOKENX=Zk3mP9qR7sT1vW5xY8aB2cD4eF6gH0jL", { entropyBackstop: true }),
      true,
    );
  });

  it("does NOT flag low-entropy or short values (no false positives)", () => {
    assert.equal(has("KIT_FLAG=development", { entropyBackstop: true }), false);
    assert.equal(has("KIT_MODE=production_environment_x", { entropyBackstop: true }), false);
    // a 64-char hex hash (e.g. KIT_POLICY_HASH) is ~4.0 bits/char — below threshold
    const hexHash = "a3f5c8e1b2d4f6a8c0e2b4d6f8a0c2e4a3f5c8e1b2d4f6a8c0e2b4d6f8a0c2e4";
    assert.equal(has(`KIT_POLICY_HASH=${hexHash}`, { entropyBackstop: true }), false);
  });

  it("shannonEntropy: low for repetitive, high for random", () => {
    assert.ok(shannonEntropy("aaaaaaaa") < 1);
    assert.ok(shannonEntropy("xQ9fL2vN8pR4tW6yA1bC3dE5") > 4.2);
  });
});

describe("redactSecrets — connection-string + sk-svcacct (regression)", () => {
  it("redacts the password in a DB URL but keeps scheme/user/host as context", () => {
    const out = redactSecrets("DATABASE_URL=postgres://app:S3cr3tPassw0rd@db.internal:5432/prod");
    assert.ok(!out.includes("S3cr3tPassw0rd"), "password must be gone");
    assert.match(out, /postgres:\/\/app:\[REDACTED\]@db\.internal/);
  });

  it("redacts a userless redis URL password", () => {
    const out = redactSecrets("redis://:topsecretvalue@cache.internal:6379");
    assert.ok(!out.includes("topsecretvalue"));
    assert.match(out, /\[REDACTED\]@cache\.internal/);
  });

  it("does not touch a plain URL with a port but no credentials", () => {
    const url = "https://api.example.com:8443/v1/health";
    assert.equal(redactSecrets(url), url);
  });

  it("redacts modern OpenAI sk-svcacct- / sk-admin- keys", () => {
    const out = redactSecrets("OPENAI_API_KEY=sk-svcacct-" + "A".repeat(24));
    assert.ok(!out.includes("AAAA"), "service-account key must be redacted");
    assert.ok(out.includes("[REDACTED]"));
  });

  // The GCP private-key pattern had two unbounded runs around a literal, so a blob
  // of near-miss `-----END ` tokens backtracked catastrophically (~18 KB hung ~17 s)
  // — a CPU DoS reachable via scan-staged / memory scan / status redaction.
  it("scans a hostile GCP-key-shaped blob in linear time (ReDoS-safe)", () => {
    const payload = '"private_key": "-----BEGIN K-----' + "-----END ".repeat(3000); // ~27 KB
    const ms = fastestScanMs(payload);
    assert.ok(ms < SCAN_LIMIT_MS, `GCP-shaped blob scanned in ${ms.toFixed(0)}ms — possible ReDoS`);
  });

  it("still redacts a real GCP private_key value", () => {
    const real =
      '"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\\n-----END PRIVATE KEY-----\\n"';
    assert.ok(redactSecrets(real).includes("[REDACTED]"));
  });
});

describe("redactSecrets — B3 coverage (PEM / cloud / url-token)", () => {
  it("redacts a raw (non-JSON) PEM private key block", () => {
    for (const kind of ["RSA ", "EC ", "OPENSSH ", ""]) {
      const pem = `-----BEGIN ${kind}PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END ${kind}PRIVATE KEY-----`;
      const out = redactSecrets(`key=${pem}`);
      assert.ok(out.includes("[REDACTED]"), kind);
      assert.ok(!out.includes("MIIEvQIBADANBg"), kind);
    }
    assert.deepEqual(
      findSecrets("-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----").map(
        (f) => f.label,
      ),
      ["pem-private-key"],
    );
  });

  it("redacts an Azure storage AccountKey but keeps AccountName", () => {
    const conn =
      "AccountName=devstore;AccountKey=" + "a".repeat(86) + "==;EndpointSuffix=core.windows.net";
    const out = redactSecrets(conn);
    assert.ok(out.includes("AccountName=devstore"));
    assert.ok(out.includes("[REDACTED]"));
    assert.ok(!out.includes("a".repeat(86)));
  });

  it("redacts SendGrid, Slack app-level, and npm tokens", () => {
    assert.ok(redactSecrets("SG.abcd1234efgh5678.ijkl9012mnop3456qrst").includes("[REDACTED]"));
    assert.ok(redactSecrets("xapp-1-A012B-345678-abcdef123456").includes("[REDACTED]"));
    assert.ok(redactSecrets("npm_" + "a".repeat(36)).includes("[REDACTED]"));
    // npm_config_* env vars are NOT tokens (underscore breaks the run) → no false positive
    assert.equal(redactSecrets("npm_config_registry=x"), "npm_config_registry=x");
  });

  it("redacts a token in the URL userinfo with no colon (git/registry PAT form)", () => {
    const out = redactSecrets("https://ghp_abcdefghijklmnopqrstuvwxyz012345@github.com/o/r");
    assert.match(out, /https:\/\/\[REDACTED\]@github\.com/);
    // a short, non-secret username is left alone
    assert.equal(redactSecrets("https://peter@example.com"), "https://peter@example.com");
  });

  it("URL patterns are ReDoS-safe on a long hyphen/dot run with no scheme", () => {
    // The unbounded scheme run `[a-z0-9+.-]*` rescanned from every start looking for `://`
    // → O(n²). Bounding the scheme keeps it linear.
    const payload = "a-".repeat(100000); // 200 KB, no `://`
    const ms = fastestScanMs(payload);
    assert.ok(ms < SCAN_LIMIT_MS, `hyphen-run scanned in ${ms.toFixed(0)}ms — possible ReDoS`);
    // real connection strings still redact (incl. a long-ish scheme like mongodb+srv)
    const connectionString = ["mongodb+srv://u:", "passwordvalue", "@c.mongodb.net"].join("");
    assert.match(redactSecrets(connectionString), /\[REDACTED\]@/);
  });

  it("PEM matcher is ReDoS-safe on an unterminated near-miss body", () => {
    const payload = "-----BEGIN RSA PRIVATE KEY-----" + "A".repeat(200000);
    const ms = fastestScanMs(payload);
    assert.ok(ms < SCAN_LIMIT_MS, `PEM-shaped blob scanned in ${ms.toFixed(0)}ms — possible ReDoS`);
  });
});

describe("redactSecrets — provider tokens (prefix-exclusion leak fix)", () => {
  it("redacts provider tokens previously skipped by the prefix allowlist", () => {
    for (const kv of [
      "VERCEL_TOKEN=xQ9fL2vN8pR4tW6yA1bC3dE5gH7jK0mP",
      "RAILWAY_TOKEN=Zk3mP9qR7sT1vW5xY8aB2cD4eF6gH0jL",
      "FLY_API_TOKEN=aB2cD4eF6gH0jLxQ9fL2vN8pR4tW6yA1",
      "GITHUB_TOKEN=ghXstuffZk3mP9qR7sT1vW5xY8aB2cD4eF",
      "CI_JOB_TOKEN=Zk3mP9qR7sT1vW5xY8aB2cD4eF6gH0jL9",
    ]) {
      const out = redactSecrets(kv);
      assert.ok(out.includes("[REDACTED]"), `should redact: ${kv}`);
      assert.ok(!out.includes(kv.split("=")[1]), `raw value must be gone: ${kv}`);
    }
  });

  it("still skips exact public CI/runtime metadata (no added noise)", () => {
    // exact metadata names + KIT_ flags are not credentials → left intact
    const meta =
      "GITHUB_SHA=a3f5c8e1b2d4f6a8c0e2b4d6f8a0c2e4a3f5c8e1 KIT_POLICY_HASH=deadbeefcafebabe0011";
    assert.equal(redactSecrets(meta), meta);
  });
});

describe("redactSecrets", () => {
  it("redacts stripe test secret keys", () => {
    const out = redactSecrets("test_mode_api_key = 'sk_test_51T2AMtJLRlXeUG4dKBwX2nsve3BLEzy'");
    assert.ok(out.includes("[REDACTED]"));
    assert.ok(!out.includes("sk_test_51T2AM"));
  });

  it("redacts stripe live keys + webhook secrets", () => {
    const out = redactSecrets("sk_live_AbCdEfGhIjKlMnOpQrSt whsec_aaaaaaaaaaaaaaaaaaaaaa");
    const matches = out.match(/\[REDACTED\]/g) || [];
    assert.equal(matches.length, 2);
  });

  it("redacts GitHub fine-grained PATs", () => {
    const out = redactSecrets(
      "auth: github_pat_11AAAAAAA0aaaaaaaaaaa_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    );
    assert.ok(out.includes("[REDACTED]"));
  });

  it("redacts AWS access key IDs", () => {
    const out = redactSecrets("AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE");
    assert.ok(out.includes("[REDACTED]"));
    assert.ok(!out.includes("AKIAIOSFODNN7"));
  });

  it("redacts JWTs (anon/service-role keys)", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36";
    const out = redactSecrets(`SUPABASE_KEY=${jwt}`);
    assert.ok(out.includes("[REDACTED]"));
    assert.ok(!out.includes("eyJhbGciOiJ"));
  });

  it("redacts Resend keys", () => {
    // re_ + 8 base58 + _ + 24 base58, joined so push protection does not read it as a token
    const key = ["re", "FAKE1234", "NotReaLKeyForTests234567"].join("_");
    assert.equal(redactSecrets(`sent with ${key} ok`), "sent with [REDACTED] ok");
  });

  it("preserves harmless text", () => {
    const out = redactSecrets("color = '' project-name = 'default' device_name = 'host'");
    assert.equal(out, "color = '' project-name = 'default' device_name = 'host'");
  });

  it("preserves git commit hashes (40-hex)", () => {
    const out = redactSecrets("commit 33999d7e8f9a1234abcd5678901234567890abcd merged");
    assert.ok(out.includes("33999d7"));
  });

  it("handles empty input", () => {
    assert.equal(redactSecrets(""), "");
  });

  it("redacts caller-known opaque secrets without removing surrounding diagnostics", () => {
    const secret = "opaque-provider-value-" + "z".repeat(20);
    const out = redactSecrets(`request_id=req_exact rejected ${secret}`, [secret]);
    assert.equal(out, "request_id=req_exact rejected [REDACTED]");
  });
});

describe("secretValuesFromEnv: common but unrecognized secret-bearing names (RED-2)", () => {
  it("retains password keyword coverage when a suffix follows the keyword", () => {
    for (const key of ["DB_PASSWORD_ROTATED", "PASSWORD_PRIMARY", "APP_PASSWORD_BACKUP"]) {
      const secret = "opaque-rotated-password-value";
      assert.equal(
        redactSecrets(`rejected ${secret}`, secretValuesFromEnv({ [key]: secret })),
        "rejected [REDACTED]",
        key,
      );
    }
    assert.deepEqual(
      secretValuesFromEnv({ COMPASS_DIRECTION: "north", MONKEY_RUN_ID: "test" }),
      [],
    );
  });

  it("catches PGPASSWORD, glued directly onto PG with no separator", () => {
    const values = secretValuesFromEnv({ PGPASSWORD: "hunter2-pg-secret-value" });
    assert.deepEqual(values, ["hunter2-pg-secret-value"]);
  });

  it("catches DB_PASS and MYSQL_PWD (short password aliases)", () => {
    const values = secretValuesFromEnv({
      DB_PASS: "db-pass-secret-value",
      MYSQL_PWD: "mysql-pwd-secret-value",
    });
    assert.deepEqual(values.sort(), ["db-pass-secret-value", "mysql-pwd-secret-value"]);
  });

  it("catches AUTH_HEADER", () => {
    const values = secretValuesFromEnv({ AUTH_HEADER: "Bearer opaque-header-secret-value" });
    assert.deepEqual(values, ["Bearer opaque-header-secret-value"]);
  });

  it("catches WEBHOOK_URL (a query-string token commonly rides here)", () => {
    const values = secretValuesFromEnv({
      WEBHOOK_URL: "https://hooks.example.com/x?token=opaque-webhook-secret-value",
    });
    assert.deepEqual(values, ["https://hooks.example.com/x?token=opaque-webhook-secret-value"]);
  });
});

describe("redactSecrets / findSecrets: query-token + Bearer header (RED-5)", () => {
  it("redacts a ?token= query-string value but keeps the URL/path as context", () => {
    const out = redactSecrets(
      "webhook: https://hooks.example.com/x?token=oPaQu3WebhookToken1234567890",
    );
    assert.ok(!out.includes("oPaQu3WebhookToken1234567890"));
    assert.match(out, /https:\/\/hooks\.example\.com\/x\?token=\[REDACTED\]/);
  });

  it("redacts an &access_token= query-string value mid-URL", () => {
    const out = redactSecrets(
      "cb=https://api.example.com/cb?state=x&access_token=abcDEF0123456789ghijKLMN",
    );
    assert.ok(!out.includes("abcDEF0123456789ghijKLMN"));
    assert.match(out, /access_token=\[REDACTED\]/);
    assert.match(out, /state=x/);
  });

  it("redacts a generic 'Bearer <token>' header value that isn't JWT-shaped", () => {
    const out = redactSecrets("Authorization: Bearer opaqueBearerTokenValue1234567890");
    assert.ok(!out.includes("opaqueBearerTokenValue1234567890"));
    assert.match(out, /Bearer \[REDACTED\]/);
  });

  it("findSecrets reports the same two gaps", () => {
    const labels = findSecrets(
      "https://x.test/a?token=oPaQu3WebhookToken1234567890 and Authorization: Bearer opaqueBearerTokenValue1234567890",
    ).map((f) => f.label);
    assert.ok(labels.includes("url-query-token"));
    assert.ok(labels.includes("bearer-header"));
  });
});

describe("redactSecrets: keyed values in logs and JSON (RED-6)", () => {
  const value = "opaque" + "CredentialValue1234567890";

  it("does not treat the next dotenv line as an empty key's value", () => {
    const input = "API_KEY=\nDATABASE_URL=changeme\nDEBUG=true\n";
    assert.equal(
      findSecrets(input).some((finding) => finding.label === "keyed-secret"),
      false,
    );
  });

  it("masks a query token without swallowing the next parameter or fragment", () => {
    const input = `https://example.test/cb?token=${"q".repeat(24)}&page=2#end`;
    assert.equal(redactSecrets(input), "https://example.test/cb?token=[REDACTED]&page=2#end");
  });

  it("masks quoted, lowercase and JSON assignments while keeping field names", () => {
    const input = `PASSWORD="${value}" db_pass='${value}' {"api_key":"${value}"}`;
    const output = redactSecrets(input);
    assert.ok(!output.includes(value));
    assert.match(output, /PASSWORD="\[REDACTED\]"/);
    assert.match(output, /db_pass='\[REDACTED\]'/);
    assert.match(output, /"api_key":"\[REDACTED\]"/);
    assert.ok(findSecrets(input).some((finding) => finding.label === "keyed-secret"));
  });

  it("masks escaped JSON literals without changing public metadata", () => {
    const input = `\\"auth_token\\":\\"${value}\\" {"GITHUB_SHA":"${"a".repeat(40)}"}`;
    const output = redactSecrets(input);
    assert.ok(!output.includes(value));
    assert.match(output, /GITHUB_SHA/);
    assert.match(output, new RegExp("a{40}"));
  });
});

describe("keyed-secret detection skips labels, not credentials (#580)", () => {
  const keyed = (input: string) => findSecrets(input).some((f) => f.label === "keyed-secret");

  it("does not flag i18n labels or navigation keys", () => {
    for (const input of [
      `{ key: 'sessions', href: '/dashboard/sessions' }`,
      `"password": "Contraseña"`,
      `"passwordCode": "Adgangskode"`,
      `"password_hint": "Enter your password"`,
    ])
      assert.equal(keyed(input), false, input);
  });

  it("still flags credential-shaped values and anything under an env-style name", () => {
    for (const input of [
      `password: "hunter22"`,
      `"api_key": "SuperSecretValue"`,
      `token = 'abc.def-ghi_jkl'`,
      `DB_PASSWORD="letmeinplease"`,
      `PASSWORD='Contraseña secreta'`,
    ])
      assert.equal(keyed(input), true, input);
  });

  it("redaction still masks a label-like value", () => {
    assert.equal(redactSecrets(`"password": "Contraseña"`), `"password": "[REDACTED]"`);
  });

  // A synced xlsx skill (scripts/symbol_rows.py:110) was reported as a critical
  // "secret in user skill": `key=` is the sort key argument and its value is a function name.
  it("does not flag a snake_case name passed unquoted as a keyword argument", () => {
    for (const input of [
      `    listed = _one_line(" | ".join(sorted(late, key=_no_symbol_font_text))) or "none"`,
      `rows.sort(key=sort_rows_by_column_index)`,
      `max(items, key=longest_visible_cell_text)`,
    ])
      assert.equal(keyed(input), false, input);
  });

  it("still flags an unquoted value that is not plain snake_case words", () => {
    for (const input of [
      `api_key=a1b2c3d4e5f6g7h8i9j0k1`,
      `token=abc_def_123_ghi_jkl_mno`,
      `secret=Abc_Def_Ghi_Jkl_Mno_Pqr`,
      `API_KEY=sort_rows_by_column_index`,
      `key="_no_symbol_font_text_x"`,
    ])
      assert.equal(keyed(input), true, input);
  });
});

// kit-research `archify-vs-kit`: an installed diagram skill writes SVG attributes from template
// literals (`data-edge-key="${esc(key)}"`), and `kit agent-audit` reported each as a plaintext
// secret in every skill directory it was copied to. The value is a reference, as `${AWS_SECRET}`
// and `${password.plain_text}` already are for the other rules.
describe("keyed-secret detection skips a value that is only a template reference", () => {
  const keyed = (input: string) => findSecrets(input).some((f) => f.label === "keyed-secret");

  it("does not flag a quoted value that is one ${...} or {{...}} reference", () => {
    for (const input of [
      'markup.replace(/>$/, () => ` data-delta-boundary-key="${esc(change.key)}"/>`);',
      'const attr = ` data-edge-key="${esc(String(key))}"`;',
      'API_TOKEN="${UPSTREAM_API_TOKEN}"',
      "password: '{{ vault_db_password }}'",
    ])
      assert.equal(keyed(input), false, input);
  });

  it("still flags a value that holds a literal beside the reference", () => {
    for (const input of [
      'API_TOKEN="${PREFIX}a1b2c3d4e5f6g7h8"',
      'password: "hunter22${SUFFIX}"',
      'secret = "${a}${b}"',
    ])
      assert.equal(keyed(input), true, input);
  });

  it("redaction still masks the reference", () => {
    assert.equal(redactSecrets('API_TOKEN="${UPSTREAM_API_TOKEN}"'), 'API_TOKEN="[REDACTED]"');
  });
});

describe("safeStatusLine", () => {
  it("collapses a multi-line check dump to the first non-empty line", () => {
    const dump = "color = ''\nproject-name = 'default'\n['acme']\naccount_id = 'acct_123'";
    assert.equal(safeStatusLine(dump), "color = ''");
  });

  it("skips leading blank lines", () => {
    assert.equal(safeStatusLine("\n\n  Logged in as octocat\nmore"), "Logged in as octocat");
  });

  it("redacts a secret that lands on the surfaced line", () => {
    // 24-char body → matches the canonical stripe pattern; built by concat so
    // no contiguous secret literal lands in source.
    const line = "key " + "sk_" + "test_" + "0123456789ABCDEFGHIJKLMN";
    const out = safeStatusLine(line);
    assert.ok(out.includes("[REDACTED]"));
    assert.ok(!out.includes("0123456789ABCDEFGHIJKLMN"));
  });

  it("caps the line length", () => {
    assert.ok(safeStatusLine("x".repeat(200)).length <= 80);
    assert.equal(safeStatusLine("y".repeat(100), 60).length, 60);
  });

  it("returns empty string for empty/whitespace input", () => {
    assert.equal(safeStatusLine(""), "");
    assert.equal(safeStatusLine("\n  \n"), "");
  });
});

describe("findSecrets — Swedish personnummer (PII parity, Luhn-validated)", () => {
  const pnr = (text: string) => findSecrets(text).filter((f) => f.label === "swedish-personnummer");

  it("detects a valid personnummer in 10-digit (with separator) and 12-digit form", () => {
    assert.equal(pnr("patient 900101-1239 in the notes").length, 1);
    assert.equal(pnr("199001011239").length, 1);
  });

  it("masks the match — never echoes the full number", () => {
    const [f] = pnr("900101-1239");
    assert.ok(f && !f.preview.includes("011239"), "preview must not contain the full personnummer");
    assert.match(f.preview, /…/);
  });

  it("rejects a wrong check digit, an implausible date, and phone-shaped numbers (low FP)", () => {
    assert.equal(pnr("id 9001011230 here").length, 0); // wrong Luhn check digit
    assert.equal(pnr("ts 1234567890 log").length, 0); // MM=34 → not a date
    assert.equal(pnr("call 0701234567 now").length, 0); // phone-shaped, fails validation
    assert.equal(pnr("no pii in this line").length, 0);
  });
});

/**
 * The bound has to be derived, and it has to be sayable.
 *
 * Some tables must be hardcoded: nothing in a repository can tell you what a Stripe key looks
 * like. What must never be hidden is where such a table ends — "no secrets found" and "no secrets
 * of the kinds I know" are different statements, and only the second is true. So the count is
 * derived from the list rather than written down, because a written count is a claim that rots the
 * first time someone adds a pattern.
 *
 * Measured while adding this: a grep for `label:` said 29 shapes, the derived count says 25. The
 * grep counted the interface field and a doc line. That is the whole argument in one datum.
 */

describe("the detector's declared bound", () => {
  it("is derived from the pattern list, not written down", () => {
    assert.equal(SECRET_SHAPE_COUNT, SECRET_PATTERNS.length);
    assert.ok(SECRET_SHAPE_COUNT > 10, "a plausible detector, not an empty list");
  });

  it("names every shape exactly once, so a count and a list cannot disagree", () => {
    const labels = secretShapeLabels();
    assert.equal(new Set(labels).size, labels.length, "no duplicate labels");
    assert.deepEqual(labels, [...labels].sort(), "stable order for stable output");
    // Every pattern contributes a label: a nameless pattern could never be reported.
    for (const p of SECRET_PATTERNS) assert.ok(p.label.length > 0);
  });

  it("does not classify its own production source as a secret", () => {
    const source = readFileSync(
      resolve(import.meta.dirname, "..", "..", "src", "utils", "redactSecrets.ts"),
      "utf8",
    );

    assert.deepEqual(findSecrets(source), []);
  });
});

describe("redactSecrets declared values", () => {
  it("redacts a long declared value by substring, whatever its env name", () => {
    assert.equal(redactSecrets("x=salt-0002-abcdef", [], ["salt-0002-abcdef"]), "x=[REDACTED]");
  });

  it("redacts a short declared value only as an exact token", () => {
    const out = redactSecrets("pin 4821, 48219, v4821x, (4821)", [], ["4821"]);
    assert.equal(out, "pin [REDACTED], 48219, v4821x, ([REDACTED])");
  });

  it("treats regex characters in a short declared value literally and skips blank values", () => {
    assert.equal(
      redactSecrets("a+b a.b axb", [], ["a+b", "a.b", " "]),
      "[REDACTED] [REDACTED] axb",
    );
  });

  it("still ignores short values that are only secret-shaped by name", () => {
    assert.equal(redactSecrets("enabled 1", ["1"]), "enabled 1");
  });
});

describe("redactSecrets — ASP.NET machineKey & ADO.NET connection-string passwords", () => {
  it("redacts ASP.NET machineKey validationKey and decryptionKey hex values", () => {
    const valKey = "A1B2C3D4".repeat(16); // 128 hex chars (HMACSHA512)
    const decKey = "0F1E2D3C".repeat(8); // 64 hex chars (AES-256)
    const xml = `<machineKey validationKey="${valKey}" decryptionKey="${decKey}" validation="HMACSHA512" decryption="AES" />`;
    const out = redactSecrets(xml);
    assert.ok(!out.includes(valKey), "validationKey must be redacted");
    assert.ok(!out.includes(decKey), "decryptionKey must be redacted");
    assert.equal(
      out,
      `<machineKey validationKey="[REDACTED]" decryptionKey="[REDACTED]" validation="HMACSHA512" decryption="AES" />`,
    );
    const labels = findSecrets(xml).map((f) => f.label);
    assert.deepEqual(labels, ["aspnet-machine-key", "aspnet-machine-key"]);
  });

  it("ignores ASP.NET AutoGenerate machineKey directives (no false positive)", () => {
    const xml = `<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />`;
    assert.equal(redactSecrets(xml), xml);
    assert.deepEqual(findSecrets(xml), []);
  });

  it("redacts ADO.NET Password= and Pwd= values in semicolon-delimited connection strings", () => {
    const conn1 = `Server=db.internal;Database=app;User Id=sa;Password=MyS3cr3t!99;TrustServerCertificate=True;`;
    const out1 = redactSecrets(conn1);
    assert.ok(!out1.includes("MyS3cr3t!99"));
    assert.equal(
      out1,
      `Server=db.internal;Database=app;User Id=sa;Password=[REDACTED];TrustServerCertificate=True;`,
    );
    assert.ok(findSecrets(conn1).some((f) => f.label === "adonet-password"));

    const conn2 = `connectionString="Data Source=sql01;Initial Catalog=prod;Pwd=Tr0ub4dor&3"`;
    const out2 = redactSecrets(conn2);
    assert.ok(!out2.includes("Tr0ub4dor&3"));
    assert.equal(out2, `connectionString="Data Source=sql01;Initial Catalog=prod;Pwd=[REDACTED]"`);
  });

  it("does not flag short values, placeholders, or JS statements for adonet-password", () => {
    const safe = [
      `Server=db;Password=<your-password>;`,
      `Server=db;Password=\${DB_PASSWORD};`,
      `Server=db;Password={{db_pass}};`,
      `Server=db;Password=short;`,
      `init(); password = getDefaultPassword();`,
    ];
    for (const s of safe) {
      assert.equal(
        findSecrets(s).some((f) => f.label === "adonet-password"),
        false,
        `unexpected adonet-password match on: ${s}`,
      );
    }
  });
});
