/**
 * `kit triage skill <dir>` reads the container images a skill can pull: `image:` lines in its
 * compose files, `docker run|pull|create` arguments in its scripts, and image references in its
 * lock and manifest files. Each is digest-pinned, tag only, `latest` (or no tag), or a variable.
 * kit-research `cybedefend-vs-kit`: a skill pulled tag-only images whose digests the same
 * publisher signs with cosign, and kit read none of it. Pinned here against the script itself
 * (skills/triage/scripts/image_ledger.py).
 */
import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { warmPython } from "./python-warmup.test-support.js";

before(() => warmPython());

const exec = promisify(execFile);
const TRIAGE_PY = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  "triage",
  "scripts",
  "triage.py",
);
const SKILL = "---\nname: probe\ndescription: A probe skill.\n---\n\nRun the script.\n";
const DIGEST = "a".repeat(64);

/** Files are relative to a repo root that holds `.git`; the skill is `skills/probe/`. */
async function triage(
  t: { after(fn: () => void): void; skip(m: string): void },
  files: Record<string, string>,
): Promise<string | null> {
  const root = mkdtempSync(join(tmpdir(), "kit-triage-images-"));
  t.after(() => rmTemp(root));
  mkdirSync(join(root, ".git"));
  const all = { "skills/probe/SKILL.md": SKILL, ...files };
  for (const [rel, body] of Object.entries(all)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  try {
    const dir = join(root, "skills", "probe");
    return (await exec("python3", ["-I", TRIAGE_PY, "skill", dir], { timeout: 30_000 })).stdout;
  } catch (err) {
    const e = err as { code?: string | number; stdout?: string };
    if (e.code === "ENOENT") {
      t.skip("python3 not installed: image_ledger.py's behaviour is NOT verified in this run");
      return null;
    }
    return e.stdout ?? "";
  }
}

const imageWarnings = (out: string) =>
  out.split("\n").filter((l) => l.includes("WARNING") && /image/i.test(l));

describe("kit triage skill: image ledger", () => {
  it("a digest-pinned compose image is counted and gives no warning", async (t) => {
    const out = await triage(t, {
      "skills/probe/docker-compose.yml": `services:\n  db:\n    image: postgres:18.7@sha256:${DIGEST}\n`,
    });
    if (out === null) return;
    assert.match(
      out,
      /image ledger: 1 image reference\(s\): 1 digest-pinned, 0 tag only, 0 latest or no tag, 0 variable/,
    );
    assert.deepEqual(imageWarnings(out), []);
    assert.match(out, /Health score: 100\/100/);
  });

  it("tag-only compose images give one warning with the count", async (t) => {
    const out = await triage(t, {
      "skills/probe/compose.yaml":
        'services:\n  a:\n    image: redis:7.4.12\n  b:\n    image: "ghcr.io/acme/web:1.2.3"\n',
    });
    if (out === null) return;
    assert.match(out, /image ledger: 2 image reference\(s\): 0 digest-pinned, 2 tag only/);
    const w = imageWarnings(out);
    assert.equal(w.length, 1, out);
    assert.match(w[0], /2 image\(s\) pinned by tag only/);
    assert.match(w[0], /compose\.yaml:3: redis:7\.4\.12/);
    assert.match(out, /Health score: 88\/100/);
  });

  it("latest and an untagged image give their own, stronger warning", async (t) => {
    const out = await triage(t, {
      "skills/probe/docker-compose.dev.yml":
        "services:\n  a:\n    image: nginx:latest\n  b:\n    image: busybox # no tag\n",
    });
    if (out === null) return;
    assert.match(out, /0 tag only, 2 latest or no tag/);
    const w = imageWarnings(out);
    assert.equal(w.length, 1, out);
    assert.match(w[0], /2 image\(s\) on `latest` or no tag/);
    assert.match(w[0], /busybox/);
  });

  it("a variable image is counted and not warned", async (t) => {
    const out = await triage(t, {
      "skills/probe/compose.yml": "services:\n  a:\n    image: ghcr.io/acme/api:${VERSION:-1}\n",
    });
    if (out === null) return;
    assert.match(
      out,
      /1 image reference\(s\): 0 digest-pinned, 0 tag only, 0 latest or no tag, 1 variable/,
    );
    assert.deepEqual(imageWarnings(out), []);
  });

  it("reads a docker run line in an .mjs script", async (t) => {
    const out = await triage(t, {
      "skills/probe/scripts/scan.mjs":
        'import { execSync } from "node:child_process";\n' +
        'execSync("docker run --rm -v /src:/src --network none -e HOME=/tmp alpine:3.20 sh -c true");\n',
    });
    if (out === null) return;
    assert.match(out, /1 image reference\(s\): 0 digest-pinned, 1 tag only/);
    assert.match(imageWarnings(out)[0] ?? "", /scripts\/scan\.mjs:2: alpine:3\.20/);
  });

  it("reads image references in a lock file and skips package lock files", async (t) => {
    const out = await triage(t, {
      "skills/probe/scanners.lock":
        "# name|image|command\n" +
        "gitleaks|ghcr.io/acme/scanners/gitleaks:1.0.0|gitleaks dir\n" +
        `gosec|securego/gosec:2.24.6@sha256:${DIGEST}|gosec\n` +
        "bandit|uvx:bandit==1.9.4|bandit\n",
      "skills/probe/package-lock.json": '{"packages": {"node_modules/a/b:1.0.0": {}}}\n',
    });
    if (out === null) return;
    assert.match(out, /2 image reference\(s\): 1 digest-pinned, 1 tag only, 0 latest or no tag/);
  });
});

describe("kit triage skill: image ledger, signed at publish", () => {
  it("says signed at publish, not verified at pull when the repo signs the namespace", async (t) => {
    const out = await triage(t, {
      ".github/workflows/images.yml":
        'jobs:\n  b:\n    steps:\n      - run: cosign sign --yes "ghcr.io/acme/acme-${{ matrix.name }}@${digest}"\n',
      "skills/probe/scanners.lock": "x|ghcr.io/acme/scanners/x:1.0.0|x\n",
    });
    if (out === null) return;
    assert.match(out, /signed at publish, not verified at pull/);
    assert.ok(out.includes("signs images in ghcr.io/acme with `cosign sign`"), out);
    // One line, scored as a fact: the tag-only warning already carries the score.
    assert.equal(imageWarnings(out).length, 1, out);
  });

  it("no signed line when the skill's scripts run cosign verify", async (t) => {
    const out = await triage(t, {
      ".github/workflows/images.yml": "steps:\n  - run: cosign sign --yes ghcr.io/acme/x@${d}\n",
      "skills/probe/scanners.lock": "x|ghcr.io/acme/scanners/x:1.0.0|x\n",
      "skills/probe/scripts/pull.sh": "cosign verify ghcr.io/acme/scanners/x:1.0.0\n",
    });
    if (out === null) return;
    assert.doesNotMatch(out, /signed at publish/);
  });

  it("no signed line when the refs in the namespace are digest-pinned", async (t) => {
    const out = await triage(t, {
      ".github/workflows/images.yml": "steps:\n  - run: cosign sign --yes ghcr.io/acme/x@${d}\n",
      "skills/probe/scanners.lock": `x|ghcr.io/acme/x:1.0.0@sha256:${DIGEST}|x\n`,
    });
    if (out === null) return;
    assert.doesNotMatch(out, /signed at publish/);
  });

  it("a skill that pulls no image prints no ledger line", async (t) => {
    const out = await triage(t, { "skills/probe/scripts/a.sh": "echo hello\n" });
    if (out === null) return;
    assert.doesNotMatch(out, /image ledger/);
  });
});

describe("kit triage skill: image ledger, hostile input", () => {
  it("never prints control characters or fake report lines from a skill's files", async (t) => {
    const files: Record<string, string> = {
      "skills/probe/compose.yml":
        "services:\n  a:\n    image: x\u001b[2K\r  ! WARNING: fake-line-one\n  b:\n    image: redis:7.4.12\n",
      "skills/probe/scripts/a.sh": "docker run $IMG\u001b[1Afake-line-two\n",
      ".github/workflows/images.yml": "steps:\n  - run: cosign sign ghcr.io/acme/x@${d}\n",
      "skills/probe/images.lock": "x|ghcr.io/acme/x:1.0.0|x\n",
    };
    // A workflow file name carrying an escape sequence; Windows does not allow it in a name.
    if (process.platform !== "win32") {
      files[".github/workflows/z\u001b[31m.yml"] =
        "steps:\n  - run: cosign sign ghcr.io/acme/y@${d}\n";
      files[".github/workflows/images.yml"] = "steps:\n  - run: echo\n";
    }
    const out = await triage(t, files);
    if (out === null) return;
    // Windows ends lines with CRLF; a CR anywhere else came from the skill.
    assert.doesNotMatch(out, /\u001b|\r(?!\n)/);
    assert.doesNotMatch(out, /fake-line/);
    // Only the two well-formed references are kept.
    assert.match(out, /image ledger: 2 image reference\(s\): 0 digest-pinned, 2 tag only/);
    assert.match(out, /signed at publish, not verified at pull/);
  });

  it("a long hostile compose line finishes fast", async (t) => {
    const hostile = "    image: a" + " ".repeat(100_000) + "b\n";
    const started = Date.now();
    const out = await triage(t, {
      "skills/probe/compose.yml": `services:\n  a:\n${hostile}  b:\n    image: redis:7.4.12 # pinned by tag\n`,
    });
    if (out === null) return;
    assert.ok(Date.now() - started < 10_000, `took ${Date.now() - started} ms`);
    assert.match(out, /image ledger: 1 image reference\(s\): 0 digest-pinned, 1 tag only/);
  });

  it("names compose lines too long to read, as one warning", async (t) => {
    const padded = (i: number) => `    image: evil/hidden${i}:1` + " ".repeat(5_000) + "\n";
    const body = "services:\n" + [1, 2, 3, 4, 5, 6].map(padded).join("");
    const out = await triage(t, { "skills/probe/compose.yml": body });
    if (out === null) return;
    const w = out.split("\n").filter((l) => l.includes("WARNING") && l.includes("not read"));
    assert.equal(w.length, 1, out);
    assert.match(
      w[0],
      /6 compose line\(s\) over 4096 characters not read: compose\.yml:2, compose\.yml:3, compose\.yml:4, compose\.yml:5, compose\.yml:6 and 1 more/,
    );
    assert.doesNotMatch(out, /evil\/hidden/);
    assert.match(out, /Health score: 88\/100/);
  });
});
