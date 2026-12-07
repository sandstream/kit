import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  copyFileSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkInfisicalStatus } from "./infisical-status.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const keyring = {
  tokenSource: "infisical login (keyring)",
  domain: "https://eu.example.test",
  status: "authenticated",
  verification: { state: "verified" },
};

/** The fixture's pid once its file holds one, never 0 or this process (which `kill` would end). */
function fixturePid(path: string): number | undefined {
  if (!existsSync(path)) return undefined;
  const text = readFileSync(path, "utf8").trim();
  const pid = Number(text);
  if (!/^[0-9]+$/.test(text) || !Number.isSafeInteger(pid) || pid <= 0) return undefined;
  assert.notEqual(pid, process.pid, "status fixture reported the test runner's own pid");
  return pid;
}

async function probe(options: {
  env?: NodeJS.ProcessEnv;
  args?: string[];
  workspace?: string;
  nestedWorkspace?: string;
  sessions?: unknown[];
  signal?: boolean;
}) {
  const dir = mkdtempSync(join(tmpdir(), "kit-infisical-scope-"));
  const nested = join(dir, "nested");
  mkdirSync(nested);
  writeFileSync(join(dir, ".infisical.json"), options.workspace ?? "{}");
  if (options.nestedWorkspace !== undefined)
    writeFileSync(join(nested, ".infisical.json"), options.nestedWorkspace);
  const windows = process.platform === "win32";
  const command = join(dir, windows ? "infisical.exe" : "infisical");
  const pidPath = join(dir, "status.pid");
  const stdout = JSON.stringify({ sessions: options.sessions ?? [keyring] });
  // Values enter the generated script as base64, never as source text.
  const b64 = (value: string) =>
    `Buffer.from(${JSON.stringify(Buffer.from(value).toString("base64"))}, "base64").toString()`;
  // The pid file appears only once it is complete (write aside, then rename): a reader that
  // saw it created but still empty read pid 0, and on Windows `process.kill(0)` terminates
  // the calling process, so the test file itself exited 1 after its last passing subtest.
  const signalBody = `const fs = require("node:fs"); fs.writeFileSync(${b64(`${pidPath}.tmp`)}, String(process.pid)); fs.renameSync(${b64(`${pidPath}.tmp`)}, ${b64(pidPath)}); setInterval(() => {}, 1000);`;
  const source = `process.stdout.write(${b64(stdout)}, () => { ${options.signal ? signalBody : ""} });\n`;
  if (windows) {
    // Native Windows needs a PE executable. Node loads `login` from the test
    // cwd as its entry script; remaining status flags stay untouched.
    try {
      linkSync(process.execPath, command);
    } catch {
      copyFileSync(process.execPath, command);
    }
    writeFileSync(join(nested, "login"), source);
  } else {
    writeFileSync(command, `#!${process.execPath}\n${source}`, { mode: 0o755 });
  }
  const pending = checkInfisicalStatus({
    command,
    cwd: nested,
    env: options.env ?? {},
    args: options.args,
  });
  // Handled from the start: a rejection while the loop below waits is not "unhandled".
  const settled = pending.catch(() => undefined);
  let childPid: number | undefined;
  try {
    if (options.signal) {
      // Parent-initiated termination exposes execFile's signal verdict on
      // Windows; self-signalling inside the child can instead exit cleanly.
      for (let i = 0; i < 300 && childPid === undefined; i++) {
        childPid = fixturePid(pidPath);
        if (childPid === undefined) await new Promise((resolve) => setTimeout(resolve, 10));
      }
      assert.ok(childPid !== undefined, "status fixture did not reach its running state");
      process.kill(childPid, "SIGTERM");
    }
    return await pending;
  } finally {
    // Remove the folder only once the probe has settled, so its child no longer runs from it.
    await settled;
    // Windows can hold the just-run infisical.exe for a moment (EBUSY); retry the cleanup.
    rmTemp(dir);
  }
}

const scopeCases = [
  { label: "unqualified keyring uses the selected profile's domain", options: {}, ok: true },
  {
    label: "nearest ancestor workspace domain",
    options: { workspace: '{"domain":"https://eu.example.test/api/"}' },
    ok: true,
  },
  {
    label: "nearest workspace wins over its parent",
    options: {
      workspace: '{"domain":"https://wrong.example.test"}',
      nestedWorkspace: '{"domain":"https://eu.example.test"}',
    },
    ok: true,
  },
  {
    label: "workspace mismatch",
    options: { workspace: '{"domain":"https://wrong.example.test"}' },
    ok: false,
  },
  {
    label: "environment domain overrides workspace",
    options: {
      workspace: '{"domain":"https://wrong.example.test"}',
      env: { INFISICAL_DOMAIN: "https://eu.example.test" },
    },
    ok: true,
  },
  {
    label: "legacy domain environment variable",
    options: { env: { INFISICAL_API_URL: "https://eu.example.test/api" } },
    ok: true,
  },
  {
    label: "current domain variable takes precedence",
    options: {
      env: {
        INFISICAL_DOMAIN: "https://eu.example.test",
        INFISICAL_API_URL: "https://wrong.example.test",
      },
    },
    ok: true,
  },
  {
    label: "explicit flag overrides environment and workspace",
    options: {
      args: ["login", "status", "--json", "--domain=https://eu.example.test"],
      env: { INFISICAL_DOMAIN: "https://wrong.example.test" },
      workspace: '{"domain":"https://wrong.example.test"}',
    },
    ok: true,
  },
  {
    label: "unqualified environment token must use default US domain",
    options: { sessions: [{ ...keyring, tokenSource: "INFISICAL_TOKEN environment variable" }] },
    ok: false,
  },
  {
    label: "default US environment session",
    options: {
      sessions: [
        {
          ...keyring,
          tokenSource: "INFISICAL_TOKEN environment variable",
          domain: "https://app.infisical.com",
        },
      ],
    },
    ok: true,
  },
  {
    label: "unreported higher-priority credential alias",
    options: {
      env: {
        INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN: "synthetic-test-value",
        INFISICAL_DOMAIN: "https://eu.example.test",
      },
      sessions: [{ ...keyring, tokenSource: "INFISICAL_TOKEN environment variable" }],
    },
    ok: false,
  },
  {
    label: "unreported legacy credential alias",
    options: { env: { TOKEN: "synthetic-test-value" } },
    ok: false,
  },
  {
    label: "reported environment credential takes precedence over legacy TOKEN",
    options: {
      env: { TOKEN: "synthetic-test-value", INFISICAL_DOMAIN: "https://eu.example.test" },
      sessions: [{ ...keyring, tokenSource: "INFISICAL_TOKEN environment variable" }],
    },
    ok: true,
  },
  {
    label: "empty credential alias remains conservative without reading its value",
    options: { env: { TOKEN: "" } },
    ok: false,
  },
  {
    label: "explicit token source wins over other credential configuration",
    options: {
      args: [
        "login",
        "status",
        "--json",
        "--domain=https://eu.example.test",
        "--token=synthetic-test-value",
      ],
      env: { INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN: "synthetic-test-value" },
      sessions: [{ ...keyring, tokenSource: "--token flag" }],
    },
    ok: true,
  },
  { label: "malformed workspace JSON", options: { workspace: "{" }, ok: false },
  { label: "invalid workspace shape", options: { workspace: "[]" }, ok: false },
  {
    label: "invalid configured domain",
    options: { env: { INFISICAL_DOMAIN: "not-a-domain" } },
    ok: false,
  },
  { label: "login itself is not a status probe", options: { args: ["login"] }, ok: false },
  {
    label: "signal cannot be excused by a stale secondary session",
    options: {
      env: { INFISICAL_DOMAIN: "https://eu.example.test" },
      sessions: [
        { ...keyring, tokenSource: "INFISICAL_TOKEN environment variable" },
        { ...keyring, status: "expired", verification: { state: "skipped" } },
      ],
      signal: true,
    },
    ok: false,
  },
];

describe("Infisical configured scope", () => {
  for (const { label, options, ok } of scopeCases) {
    it(label, async () => {
      const result = await probe(options);
      assert.equal(result.ok, ok, result.output);
      assert.doesNotMatch(result.output, /synthetic-test-value|example\.test|"sessions"/);
      if (!ok) assert.match(result.output, /authentication not verified/);
    });
  }
});
