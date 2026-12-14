import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { surfaceRows } from "./agent-audit-user.js";
import { findSecretMatches, redactSecrets } from "./utils/redactSecrets.js";

const flag = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=" + "--remote-debugging-port=9333";
const key = "PANEL_PREFS_KEY";
const declaration = `const ${key} = 'reader-panel-prefs';`;
const storage = `${declaration}\nconst panel = localStorage.getItem(${key});`;
const request = (expr: string) => `fetch('/notes?token=' + ${expr} + '&page=' + page);`;
const secret = "C9tVf".repeat(6);
const credential = `const PASSWORD = '${secret}';`;

function row(text: string, file = "reader.js", label = "Codex user skill") {
  const match = surfaceRows(`~/.agents/skills/reader/${file}`, label, text).find((r) =>
    r.name.startsWith("secret in "),
  );
  assert.ok(match);
  return match;
}

function lines(result: ReturnType<typeof row>) {
  return result.findingSources?.map(({ evidence }) =>
    evidence.status === "located" ? evidence.locations[0].line : undefined,
  );
}

describe("browser code and examples in user skills", () => {
  it("keeps the WebView2 port example visible for each agent", () => {
    for (const agent of ["Codex", "Antigravity"]) {
      const result = row(`Example: \`${flag}\`.`, "reference.md", `${agent} user skill`);
      assert.equal(result.status, "warn");
      assert.match(result.detail, /browser/i);
      assert.equal(result.findingSources?.length, 1);
    }
  });

  it("keeps the evidence for storage labels and dynamic URL values", () => {
    const source = [
      storage,
      `sessionStorage.setItem(${key}, state);`,
      request("value"),
      request("encodeURIComponent(value)"),
      "fetch('/ping?token=' + value, { cache: 'no-store' });",
    ].join("\n");
    assert.equal(findSecretMatches(source).length, 4);
    const result = row(source);
    assert.equal(result.status, "warn");
    assert.equal(result.severity, "medium");
    assert.equal(result.expectedLocatedFindingCount, 4);
    assert.deepEqual(lines(result), [1, 4, 5, 6]);
    assert.doesNotMatch(redactSecrets(source), /reader-panel-prefs/);
  });

  it("requires the exact port option inside inline Markdown code", () => {
    for (const text of [
      flag,
      `\`${flag.replace("9333", "65536")}\``,
      `\`${flag.replace("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "OTHER_ARGS")}\``,
      `\`${flag}extra\``,
      `\`${flag} ${secret}\``,
      `\`${flag}\`\n${credential}`,
    ]) {
      assert.equal(row(text, "guide.md").status, "fail");
    }
    assert.equal(row(`\`${flag}\``, "guide.sh").status, "fail");
  });

  it("requires a storage label and refuses any other use of that name", () => {
    for (const text of [
      declaration,
      storage.replace("reader-panel-prefs", secret),
      storage.replace("getItem", "send"),
      storage.replace("localStorage", "custom.localStorage"),
      storage.replaceAll(key, "SERVICE_API_KEY"),
      `${declaration}\n// localStorage.getItem(${key});`,
      `${declaration}\n/*\nlocalStorage.getItem(${key});\n*/`,
      `${declaration}\nconst docs = " localStorage.getItem(${key})";`,
      `${declaration}\n${storage}`,
      `${storage}\nconnect(${key});`,
      `${declaration}\nlocalStorage.setItem('label', ${key});`,
    ])
      assert.equal(row(text).status, "fail");
    assert.equal(row(storage, "reader.md").status, "fail");
    assert.equal(row(storage, "reader.js", "user command").status, "fail");
  });

  it("keeps literal credentials and mixed files critical with their original locations", () => {
    for (const text of [
      `fetch('/notes?token=${secret}&page=2');`,
      `fetch('/notes?token=' + value + '&password=${secret}');`,
      `fetch('/ping?token=' + value, { password: '${secret}' });`,
      `${storage}\n${credential}`,
      `${request("value")}\n${credential}`,
      `${storage}\nconst client = "gh${"p"}_${secret}";`,
    ]) {
      const result = row(text);
      assert.equal(result.status, "fail");
      assert.equal(result.severity, "critical");
      assert.ok(!result.detail.includes(secret));
    }
    assert.deepEqual(lines(row(`${storage}\n${credential}`)), [1, 3]);
  });
});
