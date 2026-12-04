/**
 * The portability lint rules in eslint.config.js (`kit-portability/*`), which hold two of
 * CLAUDE.md's "kit also runs on macOS and Windows" rules for code that runs on users' machines:
 * no filesystem path glued with "/", and no bash, sh, `grep -P` or `sed -i`. Each rule fires on a
 * bad sample, stays quiet on the look-alikes kit's source is full of (URLs, owner/repo, counts,
 * POSIX labels), and holds its allowlist count exactly.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FILE = join(REPO_ROOT, "src", "sample.ts");

type Allow = Record<string, { count: number; reason: string }>;
interface Message {
  ruleId: string | null;
  messageId?: string;
  line: number;
  message: string;
}

async function lint(code: string, rule: string, allow?: Allow): Promise<Message[]> {
  const { Linter } = await import("eslint");
  const tseslint = (await import("typescript-eslint")).default;
  const config = (await import(pathToFileURL(join(REPO_ROOT, "eslint.config.js")).href)) as {
    portabilityPlugin: object;
  };
  const linter = new Linter({ cwd: REPO_ROOT, configType: "flat" });
  const setting = allow ? ["error", allow] : "error";
  const messages = linter.verify(
    code,
    [
      {
        files: ["**/*.ts"],
        languageOptions: { parser: tseslint.parser as never },
        plugins: { "kit-portability": config.portabilityPlugin as never },
        rules: { [`kit-portability/${rule}`]: setting as never },
      },
    ],
    { filename: FILE },
  ) as Message[];
  const fatal = messages.find((m) => m.ruleId === null);
  assert.equal(fatal, undefined, fatal?.message);
  return messages;
}

const lines = (messages: Message[]): number[] => messages.map((m) => m.line);

describe("kit-portability/slash-path", () => {
  it("fires on a filesystem path glued with a slash", async () => {
    const bad = [
      "existsSync(`${dir}/${name}`);",
      'readFileSync(dir + "/" + name, "utf8");',
      "const hookPath = `${hooksDir}/${hook}`;",
      'const dir = root + "/x";',
      "await fs.writeFile(`${root}/out.json`, data);",
    ].join("\n");
    assert.deepEqual(lines(await lint(bad, "slash-path")), [1, 2, 3, 4, 5]);
  });

  it("stays quiet on URLs, owner/repo, counts, labels and node:path", async () => {
    const good = [
      "existsSync(join(dir, name));",
      "const url = `https://api.github.com/repos/${owner}/${repo}`;",
      "const label = `${done}/${total} passed`;",
      "const remote = `github.com/${org}/${name}`;",
      'const file = posix.join(shown, "globalState.json");',
      "const childRel = rel ? `${rel}/${entry}` : entry;",
      'import("node:fs");',
      'const pattern = "src/**/*.ts";',
      "fetch(`${base}/${module}/@v/list`);",
    ].join("\n");
    assert.deepEqual(await lint(good, "slash-path"), []);
  });
});

describe("kit-portability/posix-shell", () => {
  it("fires on bash, sh, grep -P, sed -i and bash -c", async () => {
    const bad = [
      "spawnSync(\"bash\", [wizard], { stdio: 'inherit' });",
      'execFile("/bin/sh", ["-c", script]);',
      "run(\"grep -P '\\\\d+' file\");",
      "run(`sed -i s/a/b/ ${file}`);",
      "run(\"bash -c 'make'\");",
      'spawn("make", [], { shell: "/bin/bash" });',
      'child_process.exec("sh", ["-c", "true"]);',
    ].join("\n");
    assert.deepEqual(lines(await lint(bad, "posix-shell")), [1, 2, 3, 4, 5, 6, 7]);
  });

  it("stays quiet on git grep, other tools and shell: true", async () => {
    const good = [
      'execFile("git", ["grep", "-F", "-l", needle]);',
      'spawn("node", [script], { shell: process.platform === "win32" });',
      'run("grep -F needle file");',
      'run("sed -n 1p file");',
      'const shell = "bash";',
      'spawn("npm", ["ci"], { shell: true });',
    ].join("\n");
    assert.deepEqual(await lint(good, "posix-shell"), []);
  });
});

describe("portability allowlist", () => {
  const reason = "a written reason long enough to pass the schema";
  const two = 'spawnSync("bash", [a]);\nspawnSync("sh", [b]);';

  it("is quiet at exactly the allowed count, and fails one above or one below", async () => {
    assert.deepEqual(await lint(two, "posix-shell", { "src/sample.ts": { count: 2, reason } }), []);
    const above = await lint(two, "posix-shell", { "src/sample.ts": { count: 1, reason } });
    assert.deepEqual(lines(above), [1, 2]);
    assert.match(above[0].message, /2 in this file; allowlisted: 1/);
    const below = await lint(two, "posix-shell", { "src/sample.ts": { count: 3, reason } });
    assert.equal(below.length, 1);
    assert.match(below[0].message, /says 3 for this file, but 2 remain: lower it/);
  });

  it("applies only to the file it names", async () => {
    const other = await lint(two, "posix-shell", { "src/other.ts": { count: 2, reason } });
    assert.deepEqual(lines(other), [1, 2]);
  });
});

describe("eslint.config.js wiring", () => {
  it("runs both rules on src/ and not on tests", async () => {
    const { ESLint } = await import("eslint");
    const eslint = new ESLint({ cwd: REPO_ROOT });
    const source = (await eslint.calculateConfigForFile(join(REPO_ROOT, "src", "cli.ts"))) as {
      rules: Record<string, unknown>;
    };
    assert.ok(source.rules["kit-portability/slash-path"]);
    assert.ok(source.rules["kit-portability/posix-shell"]);
    const test = (await eslint.calculateConfigForFile(join(REPO_ROOT, "src", "cli.test.ts"))) as {
      rules: Record<string, unknown>;
    };
    assert.equal(test.rules["kit-portability/slash-path"], undefined);
  });
});
