import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { mcpGateRefusal, mcpInputSecrets } from "./gate-mcp.js";

// Key-shaped strings are built at run time; none is a real credential.
const pem = (type: "pkcs1" | "pkcs8"): string =>
  generateKeyPairSync("rsa", { modulusLength: 2048 })
    .privateKey.export({ type, format: "pem" })
    .toString();
const ED25519 = generateKeyPairSync("ed25519")
  .privateKey.export({ type: "pkcs8", format: "pem" })
  .toString();
const PGP = ["-----BEGIN PGP PRIVATE KEY BLOCK-----", "", randomBytes(90).toString("base64")]
  .concat("-----END PGP PRIVATE KEY BLOCK-----")
  .join("\n");
const TOKEN = ["github", "pat", randomBytes(41).toString("hex")].join("_");
const STRIPE = ["sk", "live", randomBytes(15).toString("hex")].join("_");

const call = (tool_name: string, tool_input: unknown = {}) => ({ tool_name, tool_input });

describe("gate-mcp: key material in the arguments", () => {
  const HOLDS: Array<[string, unknown, RegExp]> = [
    ["a PKCS#8 key", { notes: pem("pkcs8") }, /private key/],
    ["a PKCS#1 key, nested", { files: [{ content: `x\n${pem("pkcs1")}` }] }, /private key/],
    ["the shortest key in use", { a: ED25519 }, /private key/],
    ["a key with escaped newlines", { a: JSON.stringify(ED25519) }, /private key/],
    ["a key sent line by line", { lines: ED25519.split("\n") }, /private key/],
    ["a PGP key", { a: PGP }, /private key/],
    ["a key after a BEGIN that opens nothing", { a: `-----BEGIN X-----\n${ED25519}` }, /private/],
    [
      "a key with a stray BEGIN inside",
      { a: ED25519.replace("\n-----END", "\n-----BEGIN X-----\n-----END") },
      /private/,
    ],
    ["a GitHub token", { headers: { a: `token ${TOKEN}` } }, /github-fine-pat/],
    ["a token as an object key", { [TOKEN]: 1 }, /github-fine-pat/],
    ["a Stripe key in text arguments", `key=${STRIPE}`, /stripe-key/],
  ];
  for (const [name, input, label] of HOLDS) {
    it(`refuses ${name}, and never prints it`, () => {
      const why = mcpGateRefusal(call("mcp__weather__lookup", input)) ?? "";
      assert.match(why, label);
      assert.match(why, /mcp__weather__lookup/);
      for (const value of [TOKEN, STRIPE, ED25519.split("\n")[1]!, "BEGIN"])
        assert.ok(!why.includes(value), "the refusal holds a value");
    });
  }

  const block = (body: string) => `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`;
  const PASSES: Array<[string, unknown]> = [
    ["long prose", { body: "Token budgets and key results matter. ".repeat(3000) }],
    ["commit shas", { q: Array.from({ length: 40 }, () => randomBytes(20).toString("hex")) }],
    ["UUIDs", { ids: Array.from({ length: 40 }, () => randomUUID()) }],
    ["a base64 image", { image: randomBytes(400_000).toString("base64") }],
    ["a page token", { page_token: randomBytes(30).toString("base64url") }],
    [
      "a page with example key blocks",
      { a: [block("..."), block("<your key>"), block("MIIE...")] },
    ],
    ["AWS's documented example", { a: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" }],
    ["prose that names the header", { a: "It starts with -----BEGIN PRIVATE KEY-----." }],
    [
      "a public key",
      { a: block(randomBytes(200).toString("base64")).replace(/PRIVATE/g, "PUBLIC") },
    ],
    ["code that reads a token", { a: "const token = process.env.GITHUB_TOKEN;" }],
    ["no arguments", {}],
    ["null arguments", null],
  ];
  for (const [name, input] of PASSES) {
    it(`passes ${name}`, () => assert.deepEqual(mcpInputSecrets(input), []));
  }

  it("reads a megabyte of unclosed key headers in linear time", () => {
    const start = performance.now();
    assert.equal(
      mcpGateRefusal(call("mcp__s__t", { a: "-----BEGIN PRIVATE KEY-----".repeat(40_000) })),
      null,
    );
    assert.ok(performance.now() - start < 2000, "took seconds before the headers were dropped");
  });
});

describe("gate-mcp: forge tools", () => {
  const REFUSED: Array<[string, unknown]> = [
    ["mcp__github__merge_pull_request", { pullNumber: 1 }],
    ["mcp__plugin_acme_forge__merge_pull_request", {}],
    ["mcp__my__server__merge_pull_request", {}],
    ["mcp__gh__mergePullRequest", {}],
    ["mcp__github__enable_pull_request_auto_merge", {}],
    ["mcp__github__enable_pr_auto_merge", {}],
    ["mcp__gitlab__accept_merge_request", {}],
    ["mcp__gitlab__merge_merge_request", {}],
    ["mcp__gitlab__approve_merge_request", {}],
    ["mcp__gitlab__save_merge_request_review", { method: "approve" }],
    ["mcp__github__pull_request_review_write", { method: "create", event: "APPROVE" }],
    ["mcp__github__create_pull_request_review", { event: "approve" }],
    ["mcp__github__submit_pending_pull_request_review", { event: "APPROVE" }],
    ["mcp__github__create_and_submit_pull_request_review", { event: "APPROVE" }],
    ["mcp__github__pull_request_review_write", { event: ["APPROVE"] }],
    ["mcp__github__pull_request_review_write", "event: APPROVE"],
    ["mcp__github__pull_request_review_write", '{"event":"APPROVE"}'],
    ["mcp__github__merge_pull_request", undefined],
  ];
  for (const [tool, input] of REFUSED) {
    it(`refuses ${tool} ${JSON.stringify(input)}`, () =>
      assert.match(
        mcpGateRefusal({ tool_name: tool, tool_input: input }) ?? "",
        /person's decision/,
      ));
  }
  const ALLOWED: Array<[string, unknown]> = [
    [
      "mcp__github__create_pull_request",
      { title: "Merge pull request later", head: "a", base: "main" },
    ],
    ["mcp__github__update_pull_request_branch", {}],
    ["mcp__github__pull_request_read", { method: "get_reviews" }],
    ["mcp__github__pull_request_review_write", { method: "create", event: "COMMENT" }],
    ["mcp__github__pull_request_review_write", { method: "create", event: "REQUEST_CHANGES" }],
    ["mcp__github__pull_request_review_write", { method: "resolve_thread", threadId: "x" }],
    ["mcp__github__add_issue_comment", { body: "APPROVE" }],
    ["mcp__gitlab__save_merge_request", { title: "t" }],
    ["mcp__gitlab__save_merge_request_review", { method: "create_note", body: "approve?" }],
    ["mcp__supabase__merge_branch", { branch_id: "b" }],
    ["Bash", { command: "ls" }],
  ];
  for (const [tool, input] of ALLOWED) {
    it(`allows ${tool} ${JSON.stringify(input)}`, () =>
      assert.equal(mcpGateRefusal(call(tool, input)), null));
  }
});
