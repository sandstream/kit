import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * kit builds, tests, publishes and ships on one Node major: `mise.toml` (local work and every job
 * that runs mise-action), `.kit.toml`, the Dockerfile base image and every workflow's
 * `node-version` name the same one. CI's extra matrix (`linux-node-22` in ci.yml) runs the suite
 * on the lowest major `package.json` engines admits, so users on that line stay covered until its
 * end of life. A bump that moves one of these and not the others fails here, and so does an extra
 * matrix that is not the engines floor or not below the primary major.
 */
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (...parts: string[]) => readFileSync(join(root, ...parts), "utf8");
const WORKFLOWS = join(root, ".github", "workflows");
const EXTRA_JOB = "linux-node-22";

/** The major of a `node = "26"` line in a TOML [tools] table. */
function tomlNodeMajor(text: string, file: string): string {
  const m = /^node = "(\d+)"$/m.exec(text);
  assert.ok(m, `${file} pins node = "<major>"`);
  return m[1];
}

/** Each `node-version:` major in a block of workflow text, quoted or not. */
function nodeVersions(text: string): string[] {
  return [...text.matchAll(/^\s+node-version:\s*"?(\d+)"?\s*$/gm)].map((m) => m[1]);
}

/** ci.yml's jobs by id, as text. Jobs are the two-space-indented keys under `jobs:`. */
function jobs(text: string): Map<string, string> {
  const body = text.slice(text.indexOf("\njobs:\n"));
  const out = new Map<string, string>();
  const parts = body.split(/^ {2}([A-Za-z0-9_-]+):\s*$/m);
  for (let i = 1; i < parts.length; i += 2) out.set(parts[i], parts[i + 1]);
  return out;
}

const primary = tomlNodeMajor(read("mise.toml"), "mise.toml");
const floor = /(\d+)/.exec(
  (JSON.parse(read("package.json")) as { engines: { node: string } }).engines.node,
)?.[1];

describe("kit's Node major", () => {
  it(".kit.toml pins the same major as mise.toml", () => {
    assert.equal(tomlNodeMajor(read(".kit.toml"), ".kit.toml"), primary);
  });

  it("the Dockerfile base image is that major", () => {
    const from = /^FROM node:(\d+)-/m.exec(read("Dockerfile"));
    assert.ok(from, "the Dockerfile starts from a node:<major>-… image");
    assert.equal(from[1], primary, "Dockerfile base major vs mise.toml");
  });

  it("ci.yml's checks job and test shards run that major", () => {
    const ci = jobs(read(".github", "workflows", "ci.yml"));
    for (const id of ["checks", "linux-shard"]) {
      const job = ci.get(id);
      assert.ok(job, `ci.yml has the ${id} job`);
      assert.deepEqual(nodeVersions(job), [primary], `${id} node-version vs mise.toml`);
    }
  });

  it("every other workflow's node-version is that major", () => {
    for (const file of readdirSync(WORKFLOWS).filter((f) => /\.ya?ml$/.test(f))) {
      let text = read(".github", "workflows", file);
      if (file === "ci.yml") text = text.replace(jobs(text).get(EXTRA_JOB) ?? "", "");
      for (const v of nodeVersions(text)) assert.equal(v, primary, `${file}: node-version ${v}`);
    }
  });

  it("action/action.yml uses that same Node major", () => {
    assert.deepEqual(
      nodeVersions(read("action", "action.yml")),
      [primary],
      "action/action.yml node-version vs mise.toml",
    );
  });

  it("the extra matrix runs the engines floor, a lower major than the primary one", () => {
    assert.ok(floor, "package.json engines.node names a major");
    assert.ok(Number(floor) < Number(primary), `engines floor ${floor} is below ${primary}`);
    const job = jobs(read(".github", "workflows", "ci.yml")).get(EXTRA_JOB);
    assert.ok(job, `ci.yml has the ${EXTRA_JOB} job`);
    assert.deepEqual(nodeVersions(job), [floor], `${EXTRA_JOB} node-version`);
    assert.match(job, new RegExp(`MISE_NODE_VERSION: "${floor}"`), "mise must not override it");
    assert.match(job, new RegExp(`in v${floor}\\.\\*\\)`), "the job checks the major it ran");
  });
});
