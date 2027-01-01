import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { hideHomePaths, namesHomePath } from "./home-paths.js";

const HOME = "/opt/people/sam";

describe("hideHomePaths", () => {
  it("writes a home folder as ~ on macOS, Linux and Windows", () => {
    const cases: Array<[string, string]> = [
      ["cannot read /Users/sam/code/app/.env", "cannot read ~/code/app/.env"],
      ['"/home/sam/x" and (/home/eve)', '"~/x" and (~)'],
      ["at C:\\Users\\Sam\\app\\a.ts:3", "at ~\\app\\a.ts:3"],
      ['{"p":"C:\\\\Users\\\\Sam\\\\a"}', '{"p":"~\\\\a"}'],
      ["file:///Users/sam/a", "file://~/a"],
      [`${HOME}/a, ${HOME} and ${HOME}my/a`, `~/a, ~ and ${HOME}my/a`],
    ];
    for (const [text, expected] of cases) {
      assert.equal(hideHomePaths(text, HOME), expected);
    }
  });

  it("leaves other paths and links alone", () => {
    for (const text of [
      "src/home/page.ts",
      "/srv/home/app",
      "https://a.example/home/start",
      "/usr/local/bin/gh",
      "~/code",
    ]) {
      assert.equal(hideHomePaths(text, HOME), text);
      assert.equal(hideHomePaths(text, "/"), text);
    }
  });
});

describe("namesHomePath", () => {
  it("looks at every text inside a value", () => {
    assert.equal(namesHomePath({ a: [{ b: "in /Users/sam/x" }] }, HOME), true);
    assert.equal(namesHomePath({ a: ["src/a.ts", 3, null, true] }, HOME), false);
  });
});
