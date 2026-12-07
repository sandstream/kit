import { expect, test } from "claude-code/testing";

import { cleanStatus, collectGaps } from "../hooks/register";
import type { KitStatus } from "../types";

const DONE = { done: 6, total: 6 };
const status = (vault: KitStatus["vault"], features = ["vault"]): KitStatus => ({
  text: "t",
  score: DONE,
  features,
  vault,
});

test("no vault chosen is a gap that says to choose one", () => {
  const gaps = collectGaps(status({ store: null, tool: null }), []);
  expect(gaps).toEqual([
    { key: "vault", text: "no vault chosen", hint: "set [secrets].store in .kit.toml" },
  ]);
});

test("a chosen vault is no gap by itself", () => {
  expect(collectGaps(status({ store: "infisical", tool: "infisical" }), [])).toEqual([]);
  expect(collectGaps(status({ store: "env", tool: null }), [])).toEqual([]);
});

test("a logged-out vault tool says it is the vault", () => {
  const login = [
    { tool: "infisical", status: "unauthenticated", command: "infisical login status" },
  ];
  const [gap] = collectGaps(status({ store: "infisical", tool: "infisical" }), login);
  expect(gap!.text).toBe("infisical (vault): not logged in");
});

test("a kit that does not list vault, or has no .kit.toml here, gets no vault gap", () => {
  expect(collectGaps(status({ store: null, tool: null }, []), [])).toEqual([]);
  expect(collectGaps(status(null), [])).toEqual([]);
  expect(collectGaps({ text: "t", score: DONE }, [])).toEqual([]);
});

test("the vault strings from kit are cleaned", () => {
  const s = cleanStatus({
    text: "t",
    vault: { store: "infi\u001b[31msical", tool: "infi\nsical" },
  });
  expect(s.vault).toEqual({ store: "infisical", tool: "infi sical" });
});
