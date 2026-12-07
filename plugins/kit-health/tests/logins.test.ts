import { expect, test } from "claude-code/testing";

import { readLogins, type Runner } from "../hooks/register";

const tools =
  (list: unknown[]): Runner =>
  async () => ({
    exitCode: 0,
    stdout: JSON.stringify({ tools: list }),
    stderr: "",
    isStdoutTruncated: false,
    isStderrTruncated: false,
  });

const OP = {
  name: "op",
  declared: null,
  auth: { via: "builtin", status: "unauthenticated", command: "op whoami" },
};
const INFISICAL = {
  name: "infisical",
  declared: null,
  auth: { via: "service", status: "unauthenticated", command: "infisical login status" },
};
const GH = {
  name: "gh",
  declared: "latest",
  auth: { via: "builtin", status: "unauthenticated", command: "gh auth status" },
};
const VERCEL = {
  name: "vercel",
  declared: "latest",
  auth: { via: "builtin", status: "authenticated", command: "vercel whoami" },
};

test("a tool only kit probes by default (not declared, no [services] entry) is not a login gap", async () => {
  const rows = await readLogins(tools([OP, GH, VERCEL]));
  expect(rows.map((r) => r.tool)).toEqual(["gh"]);
});

test("a login the project declares under [services] is a gap even when the tool is not under [tools]", async () => {
  const rows = await readLogins(tools([OP, INFISICAL]));
  expect(rows.map((r) => r.tool)).toEqual(["infisical"]);
});

test("a kit that does not say whether a tool is declared keeps the old behaviour", async () => {
  const old = { name: "gh", auth: { status: "unauthenticated", command: "gh auth status" } };
  expect((await readLogins(tools([old]))).map((r) => r.tool)).toEqual(["gh"]);
});

test("the tool behind the project vault is a gap when logged out, even if kit only probes it by default", async () => {
  const rows = await readLogins(tools([OP, GH]), "op");
  expect(rows.map((r) => r.tool)).toEqual(["op", "gh"]);
});

test("without a vault tool the Infisical project is not told about 1Password", async () => {
  const rows = await readLogins(tools([OP, INFISICAL]), "infisical");
  expect(rows.map((r) => r.tool)).toEqual(["infisical"]);
});
