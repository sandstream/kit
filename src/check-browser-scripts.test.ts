import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { checkBrowserScripts, inventoryBrowserScripts } from "./check-browser-scripts.js";
import { ruleForCheck } from "./rules/catalog.js";

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), "kit-browser-scripts-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return {
    root,
    put(path: string, content: string) {
      const target = join(root, ...path.split("/"));
      mkdirSync(join(target, ".."), { recursive: true });
      writeFileSync(target, content);
    },
  };
}

const OPTIMIZELY = '<script src="https://cdn.optimizely.com/js/1.js"></script>';
const CARD_FORM = '<form><input name="cardnumber"><input name="cvc"></form>';
const CSP_META = '<meta http-equiv="Content-Security-Policy" content="connect-src \'self\'">';
const PINNED_SRI =
  '<script src="https://unpkg.com/react@18.3.1/umd/react.production.min.js" integrity="sha384-x" crossorigin="anonymous"></script>';

describe("browser scripts: payment pages", () => {
  it("locates the script on a card page and preserves a path with spaces", async (t) => {
    const f = fixture(t);
    const file = "public/checkout page.html";
    f.put(
      file,
      ["<!doctype html>", "<html>", "<head>", OPTIMIZELY, "</head>", CARD_FORM].join("\r\n"),
    );
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "fail");
    assert.equal(row.severity, "high");
    assert.match(row.detail, /public\/checkout page\.html loads cdn\.optimizely\.com/);
    assert.match(row.suggestion ?? "", /hosted fields/);
    assert.deepEqual(row.files, [file]);
    assert.deepEqual(row.findingSources, [
      {
        severity: "high",
        evidence: {
          status: "located",
          locations: [{ file, line: 4, pattern: "browser-script-on-payment-page" }],
        },
      },
      {
        severity: "medium",
        evidence: {
          status: "missing",
          reported: [{ file, pattern: "browser-script-missing-csp" }],
        },
      },
    ]);
  });

  it("counts scripts in a Next.js _document against every card page", async (t) => {
    const f = fixture(t);
    f.put(
      "pages/_document.tsx",
      ["export default () => <Html><Head>", OPTIMIZELY, OPTIMIZELY, "</Head></Html>;"].join("\n"),
    );
    f.put("pages/checkout.tsx", `export default () => <input autoComplete="cc-number" />;`);
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "fail");
    assert.match(row.detail, /pages\/checkout\.tsx \(via pages\/_document\.tsx\)/);
    assert.deepEqual(row.findingSources?.[0], {
      severity: "high",
      evidence: {
        status: "located",
        locations: [2, 3].map((line) => ({
          file: "pages/_document.tsx",
          line,
          pattern: "browser-script-on-payment-page",
        })),
        reported: [{ file: "pages/checkout.tsx", pattern: "browser-script-card-form" }],
      },
    });
    assert.deepEqual(row.files, ["pages/_document.tsx", "pages/checkout.tsx"]);
    assert.equal(row.findingSources?.length, 2);
  });

  it("does not fail for the payment provider's own script or a card form with no third party", async (t) => {
    const f = fixture(t);
    f.put(
      "checkout.html",
      `${CSP_META}<script src="https://js.stripe.com/v3/"></script>${CARD_FORM}`,
    );
    f.put("about.html", `${OPTIMIZELY}<p>no form</p>`);
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "pass");
    assert.match(row.detail, /2 external script\(s\) from 2 origin\(s\); CSP found/);
  });
});

it("ignores a commented script and keeps the opening line when it is active", async (t) => {
  const f = fixture(t);
  const file = "checkout.html";
  const text = (open: string, close: string) =>
    `${CSP_META}\r\n${open}\r${OPTIMIZELY}\n${close}\r\n${CARD_FORM}`;
  f.put(file, text("<!--", "-->"));
  const commented = await checkBrowserScripts(f.root);
  assert.equal(commented.status, "skip");
  assert.equal(commented.findingSources, undefined);

  f.put(file, text("", ""));
  const active = await checkBrowserScripts(f.root);
  assert.equal(active.status, "fail");
  assert.deepEqual(active.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file, line: 3, pattern: "browser-script-on-payment-page" }],
      },
    },
  ]);
});

it("does not count attribute or inline script text as active markup", async (t) => {
  const f = fixture(t);
  f.put(
    "plain.htm",
    [
      `<div data-example='<!-- <script src="https://example.invalid/inert.js">'></div>`,
      `<script>const open = "<!--"; const card = '<input autocomplete="cc-number">';</script>`,
      CSP_META,
      OPTIMIZELY,
      `<!-- ${CARD_FORM} -->`,
    ].join("\n"),
  );
  const inventory = inventoryBrowserScripts(f.root);
  assert.deepEqual(
    inventory.scripts.map(({ src, line }) => ({ src, line })),
    [{ src: "https://cdn.optimizely.com/js/1.js", line: 4 }],
  );
  assert.deepEqual(inventory.paymentFiles, []);
  assert.equal(inventory.csp, true);
  assert.equal((await checkBrowserScripts(f.root)).status, "pass");
});

it("does not count commented or quoted policy text as an active CSP", async (t) => {
  const f = fixture(t);
  const sampleMeta = '<meta http-equiv="Content-Security-Policy" content="default-src none">';
  f.put("plain.html", `<!-- ${CSP_META} --><div title='${sampleMeta}'></div>${OPTIMIZELY}`);
  const row = await checkBrowserScripts(f.root);
  assert.equal(row.status, "warn");
  assert.match(row.detail, /no Content-Security-Policy found/);
});

it("retains proven browser findings and marks scope incomplete when a sibling cannot be read", async (t) => {
  const f = fixture(t);
  f.put("oversized.html", "x".repeat(256 * 1024 + 1));
  const gapOnly = await checkBrowserScripts(f.root);
  assert.equal(gapOnly.status, "warn");
  assert.equal(gapOnly.didNotRun, true);
  assert.equal(gapOnly.scanIncomplete, true);
  assert.equal(gapOnly.evidenceStatus, "partial");

  f.put("index.html", '\n<script src="https://unpkg.com/fixture@latest"></script>');
  const warn = await checkBrowserScripts(f.root);
  assert.equal(warn.status, "warn");
  assert.equal(warn.didNotRun, true);
  assert.equal(warn.scanIncomplete, true);
  assert.equal(warn.evidenceStatus, "partial");
  assert.match(warn.detail, /Content-Security-Policy could not be verified/);
  assert.deepEqual(warn.findingSources, [
    {
      severity: "medium",
      evidence: {
        status: "located",
        locations: [{ file: "index.html", line: 2, pattern: "browser-script-mutable-cdn" }],
      },
    },
  ]);

  f.put("index.html", `\n${OPTIMIZELY}${CARD_FORM}`);
  const fail = await checkBrowserScripts(f.root);
  assert.equal(fail.status, "fail");
  assert.equal(fail.scanIncomplete, true);
  assert.equal(fail.evidenceStatus, "partial");
  assert.deepEqual(fail.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file: "index.html", line: 2, pattern: "browser-script-on-payment-page" }],
      },
    },
  ]);
});

describe("browser scripts: CDN pinning and SRI", () => {
  it("warns on a mutable CDN reference", async (t) => {
    const f = fixture(t);
    f.put("index.html", `${CSP_META}<script src="https://unpkg.com/lucide@latest"></script>`);
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "warn");
    assert.equal(row.severity, "medium");
    assert.match(row.detail, /mutable CDN URL: index\.html unpkg\.com @latest/);
    assert.deepEqual(row.findingSources, [
      {
        severity: "medium",
        evidence: {
          status: "located",
          locations: [{ file: "index.html", line: 1, pattern: "browser-script-mutable-cdn" }],
        },
      },
    ]);
  });

  it("warns low on a pinned CDN file without integrity", async (t) => {
    const f = fixture(t);
    f.put(
      "index.html",
      `${CSP_META}<script src="https://unpkg.com/react@18.3.1/umd/react.production.min.js"></script>`,
    );
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "warn");
    assert.equal(row.severity, "low");
    assert.match(row.detail, /pinned without integrity: index\.html unpkg\.com/);
    assert.deepEqual(row.findingSources, [
      {
        severity: "low",
        evidence: {
          status: "located",
          locations: [{ file: "index.html", line: 1, pattern: "browser-script-missing-integrity" }],
        },
      },
    ]);
  });

  it("passes with a count when every script is pinned with integrity", async (t) => {
    const f = fixture(t);
    f.put("index.html", `${PINNED_SRI}<script src="/static/app.js"></script>`);
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "pass");
    assert.equal(row.detail, "1 external script(s), all pinned with integrity");
  });
});

describe("browser scripts: CSP", () => {
  it("warns when third-party scripts exist and no CSP is found", async (t) => {
    const f = fixture(t);
    f.put("index.html", OPTIMIZELY);
    f.put("next.config.js", "module.exports = { async headers() { return [] } };");
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "warn");
    assert.match(row.detail, /no Content-Security-Policy found for 1 third-party origin/);
    assert.match(row.suggestion ?? "", /connect-src/);
    assert.deepEqual(row.findingSources, [
      {
        severity: "medium",
        evidence: {
          status: "missing",
          reported: [{ file: "index.html", pattern: "browser-script-missing-csp" }],
        },
      },
    ]);
  });

  for (const [file, text] of [
    [
      "next.config.mjs",
      "headers: [{ key: 'Content-Security-Policy', value: \"default-src 'self'\" }]",
    ],
    ["vercel.json", '{"headers":[{"headers":[{"key":"Content-Security-Policy","value":"x"}]}]}'],
    ["netlify.toml", '[[headers]]\n  [headers.values]\n  Content-Security-Policy = "x"'],
    ["public/_headers", "/*\n  Content-Security-Policy: default-src 'self'"],
    ["server.ts", "app.use(helmet());"],
  ]) {
    it(`finds a CSP in ${file}`, async (t) => {
      const f = fixture(t);
      f.put("index.html", OPTIMIZELY);
      f.put(file, text);
      assert.equal((await checkBrowserScripts(f.root)).status, "pass");
    });
  }
});

describe("browser scripts: scope and bounds", () => {
  it("skips when only same-origin scripts exist, and is cited as CWE-829", async (t) => {
    const f = fixture(t);
    f.put("index.html", '<script src="/app.js"></script><script src="./b.js"></script>');
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "skip");
    assert.equal(ruleForCheck(row.name)?.id, "CWE-829");
  });

  it("never reads generated, vendored or test directories", async (t) => {
    const f = fixture(t);
    for (const dir of ["node_modules/x", "dist", "build", ".next", "vendor", ".git", "__tests__"])
      f.put(`${dir}/index.html`, OPTIMIZELY);
    f.put("src/page.test.tsx", OPTIMIZELY);
    assert.equal((await checkBrowserScripts(f.root)).status, "skip");
  });

  it("reports an oversized page or the file cap as an incomplete scan, never a pass", (t) => {
    const f = fixture(t);
    f.put("big.html", "x".repeat(2048));
    for (let i = 0; i < 4; i++) f.put(`p${i}.html`, "<p></p>");
    const small = inventoryBrowserScripts(f.root, {
      maxFiles: 100,
      maxFileBytes: 1024,
      maxDepth: 16,
    });
    assert.deepEqual(small.errors, ["over 1 KB: big.html"]);
    const capped = inventoryBrowserScripts(f.root, {
      maxFiles: 2,
      maxFileBytes: 4096,
      maxDepth: 16,
    });
    assert.deepEqual(capped.errors, ["file limit reached (2)"]);
  });

  it("turns an incomplete clean scan into a did-not-run warning", async (t) => {
    const f = fixture(t);
    f.put("big.html", `${PINNED_SRI}${"x".repeat(300 * 1024)}`);
    const row = await checkBrowserScripts(f.root);
    assert.equal(row.status, "warn");
    assert.equal(row.didNotRun, true);
    assert.match(row.detail, /1 path\(s\) not scanned: over 256 KB: big\.html/);
  });

  it("ignores an oversized .js bundle, which is not markup", async (t) => {
    const f = fixture(t);
    f.put("public/bundle.js", "x".repeat(300 * 1024));
    assert.equal((await checkBrowserScripts(f.root)).status, "skip");
  });

  it("stops at the depth limit and reports it", (t) => {
    const f = fixture(t);
    f.put("a/b/c/index.html", OPTIMIZELY);
    const inv = inventoryBrowserScripts(f.root, { maxFiles: 100, maxFileBytes: 4096, maxDepth: 1 });
    assert.deepEqual(inv.scripts, []);
    assert.ok(inv.errors.includes("depth limit reached"));
  });

  it("names nested files with forward slashes on every platform", (t) => {
    const f = fixture(t);
    f.put("site/pages/a.html", OPTIMIZELY);
    const inv = inventoryBrowserScripts(f.root);
    assert.deepEqual(
      inv.scripts.map((s) => s.file),
      ["site/pages/a.html"],
    );
  });
});

it("retains script positions from pages read before a scan gap", async (t) => {
  const f = fixture(t);
  f.put("large.html", "x".repeat(300 * 1024));
  f.put("index.html", CSP_META + "\n" + '<script src="https://unpkg.com/fixture@latest"></script>');
  const row = await checkBrowserScripts(f.root);
  assert.equal(row.status, "warn");
  assert.match(row.detail, /large\.html/);
  assert.deepEqual(row.findingSources, [
    {
      severity: "medium",
      evidence: {
        status: "located",
        locations: [{ file: "index.html", line: 2, pattern: "browser-script-mutable-cdn" }],
      },
    },
  ]);
});

describe("browser scripts: Next.js layouts", () => {
  it("does not apply _document scripts to static files in public/", (t) => {
    const f = fixture(t);
    f.put("pages/_document.tsx", `export default () => <Html><Head>${OPTIMIZELY}</Head></Html>;`);
    f.put("public/pay.html", `${CSP_META}${CARD_FORM}`);
    return checkBrowserScripts(f.root).then((row) => assert.equal(row.status, "pass"));
  });
});
