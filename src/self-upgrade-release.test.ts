import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  KIT_REPOSITORY,
  auditProblem,
  latestPublishedVersion,
  provenanceProblem,
  trustedTagSigners,
  validSigner,
  verifySignedRelease,
  withoutCooling,
  type RunResult,
  type SignedReleaseDeps,
} from "./self-upgrade-release.js";

const FPR = "F6BBD5CDAFA615C51F43D73206EA76F88AC0482A";
const OTHER = "0123456789ABCDEF0123456789ABCDEF01234567";
const VERSION = "7.7.0";
const INTEGRITY = `sha512-${Buffer.from("tarball-digest").toString("base64")}`;
const DIGEST = Buffer.from("tarball-digest").toString("hex");

function validsig(primary: string): string {
  return `[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 06EA76F88AC0482A Owner\n[GNUPG:] VALIDSIG ${FPR} 2026-11-30 1796000000 0 4 0 1 10 00 ${primary}\n`;
}

function attestations(
  over: { repository?: string; path?: string; ref?: string; digest?: string; name?: string } = {},
) {
  const statement = {
    subject: [
      {
        name: over.name ?? `pkg:npm/sandstream-kit@${VERSION}`,
        digest: { sha512: over.digest ?? DIGEST },
      },
    ],
    predicate: {
      buildDefinition: {
        externalParameters: {
          workflow: {
            repository: over.repository ?? KIT_REPOSITORY,
            path: over.path ?? ".github/workflows/publish.yml",
            ref: over.ref ?? `refs/tags/v${VERSION}`,
          },
        },
      },
    },
  };
  const payload = Buffer.from(JSON.stringify(statement)).toString("base64");
  return {
    attestations: [
      {
        predicateType: "https://github.com/npm/attestation/tree/main/specs/publish/v0.1",
        bundle: {},
      },
      { predicateType: "https://slsa.dev/provenance/v1", bundle: { dsseEnvelope: { payload } } },
    ],
  };
}

interface Fake {
  tagSigner?: string | null;
  tagPackage?: { name: string; version: string };
  fetchFails?: boolean;
  provenance?: unknown;
  audit?: unknown;
}

/** Deps that answer like git, gpg, npm and the registry would; records every command. */
function fakeDeps(f: Fake = {}): SignedReleaseDeps & { calls: string[]; removed: string[] } {
  const calls: string[] = [];
  const removed: string[] = [];
  const ok = (stdout = "", stderr = ""): RunResult => ({ ok: true, stdout, stderr });
  return {
    calls,
    removed,
    tempDir: () => mkdtempSync(join(tmpdir(), "kit-signed-release-test-")),
    removeDir: (d) => {
      removed.push(d);
      rmSync(d, { recursive: true, force: true });
    },
    run: async (cmd, args) => {
      calls.push(`${cmd} ${args.join(" ")}`);
      const sub = args.find((a) =>
        ["init", "fetch", "verify-tag", "show", "install", "audit"].includes(a),
      );
      if (sub === "fetch" && f.fetchFails) return { ok: false, stdout: "", stderr: "not found" };
      if (sub === "verify-tag") {
        const signer = f.tagSigner === undefined ? FPR : f.tagSigner;
        return signer
          ? ok("", validsig(signer))
          : { ok: false, stdout: "", stderr: "[GNUPG:] ERRSIG x" };
      }
      if (sub === "show")
        return ok(JSON.stringify(f.tagPackage ?? { name: "sandstream-kit", version: VERSION }));
      if (sub === "audit") {
        const doc = f.audit ?? {
          invalid: [],
          missing: [],
          verified: [
            {
              name: "sandstream-kit",
              version: VERSION,
              attestations: { provenance: { predicateType: "https://slsa.dev/provenance/v1" } },
              attestationBundles: [{ predicateType: "https://slsa.dev/provenance/v1" }],
            },
          ],
        };
        return ok(JSON.stringify(doc));
      }
      return ok();
    },
    fetchJson: async (url) => {
      if (url.endsWith(`/sandstream-kit/${VERSION}`)) {
        return {
          dist: { integrity: INTEGRITY, attestations: { url: "https://registry.example/att" } },
        };
      }
      if (url === "https://registry.example/att") return f.provenance ?? attestations();
      if (url.endsWith("/sandstream-kit")) return { "dist-tags": { latest: VERSION } };
      throw new Error(`unexpected ${url}`);
    },
  };
}

describe("trusted tag signers", () => {
  it("reads 40-hex fingerprints and ignores anything else", () => {
    const toml = `[self_upgrade]\ntrusted_tag_signers = ["${FPR.toLowerCase()}", "F6BB D5CD", 7, "${OTHER.slice(0, 20)} ${OTHER.slice(20)}"]\n`;
    assert.deepEqual(trustedTagSigners(toml), [FPR, OTHER]);
  });

  it("is empty without the table or on malformed TOML", () => {
    assert.deepEqual(trustedTagSigners('[init]\nknown_services = ["sentry"]\n'), []);
    assert.deepEqual(trustedTagSigners("[self_upgrade\n"), []);
  });
});

describe("validSigner", () => {
  it("returns the primary key of a VALIDSIG line", () => {
    assert.equal(validSigner(validsig(OTHER)), OTHER);
  });

  it("returns null for a bad or missing signature", () => {
    assert.equal(validSigner("[GNUPG:] BADSIG 06EA76F88AC0482A Owner\n"), null);
    assert.equal(validSigner(""), null);
  });
});

describe("provenanceProblem", () => {
  it("accepts provenance from the signed tag for the served tarball", () => {
    assert.equal(provenanceProblem(attestations(), VERSION, INTEGRITY), null);
  });

  it("refuses another repository, workflow, ref, subject or digest", () => {
    const cases: [Parameters<typeof attestations>[0], RegExp][] = [
      [{ repository: "https://github.com/evil/kit" }, /evil\/kit/],
      [{ path: ".github/workflows/other.yml" }, /other\.yml/],
      [{ ref: "refs/heads/main" }, /refs\/heads\/main/],
      [{ name: "pkg:npm/sandstream-kit@7.6.0" }, /no subject/],
      [{ digest: "00" }, /digest/],
    ];
    for (const [over, why] of cases) {
      assert.match(provenanceProblem(attestations(over), VERSION, INTEGRITY) ?? "", why);
    }
  });

  it("refuses a package with no SLSA provenance", () => {
    assert.match(provenanceProblem({ attestations: [] }, VERSION, INTEGRITY) ?? "", /no SLSA/);
  });
});

describe("verifySignedRelease", () => {
  it("accepts a tag signed by a listed key with matching provenance and signatures", async () => {
    const deps = fakeDeps();
    assert.deepEqual(await verifySignedRelease(VERSION, [FPR], deps), { ok: true, signer: FPR });
    assert.ok(deps.calls.some((c) => c.includes(`refs/tags/v${VERSION}:refs/tags/v${VERSION}`)));
    assert.ok(deps.calls.some((c) => c.includes("install --ignore-scripts")));
    assert.equal(deps.removed.length, 2, "both temporary folders are removed");
  });

  it("refuses without a listed signer, and checks nothing", async () => {
    const deps = fakeDeps();
    const r = await verifySignedRelease(VERSION, [], deps);
    assert.equal(r.ok, false);
    assert.deepEqual(deps.calls, []);
  });

  it("refuses a prerelease", async () => {
    assert.equal((await verifySignedRelease("7.8.0-rc.1", [FPR], fakeDeps())).ok, false);
  });

  const refusals: [string, Fake, RegExp][] = [
    ["an unsigned tag", { tagSigner: null }, /no good signature/],
    ["a tag signed by a key that is not listed", { tagSigner: OTHER }, /not listed/],
    ["a tag that cannot be fetched", { fetchFails: true }, /could not be fetched/],
    [
      "a tag holding another version",
      { tagPackage: { name: "sandstream-kit", version: "7.6.0" } },
      /does not hold/,
    ],
    [
      "provenance from another ref",
      { provenance: attestations({ ref: "refs/heads/main" }) },
      /refs\/heads\/main/,
    ],
    [
      "an invalid signature from npm audit signatures",
      { audit: { invalid: [{ name: "x" }], missing: [], verified: [] } },
      /invalid signature/,
    ],
    [
      "an npm that does not list verified attestations",
      { audit: { invalid: [], missing: [] } },
      /npm 11 or later/,
    ],
    [
      "a package whose provenance npm did not verify",
      {
        audit: {
          invalid: [],
          missing: [],
          verified: [
            { name: "sandstream-kit", version: VERSION, attestations: {}, attestationBundles: [] },
          ],
        },
      },
      /did not verify/,
    ],
  ];
  for (const [what, fake, why] of refusals) {
    it(`refuses ${what}`, async () => {
      const deps = fakeDeps(fake);
      const r = await verifySignedRelease(VERSION, [FPR], deps);
      assert.equal(r.ok, false);
      assert.match(r.ok ? "" : r.reason, why);
      assert.equal(new Set(deps.removed).size, deps.removed.length, "no folder removed twice");
    });
  }
});

describe("helpers", () => {
  it("reads npm's latest stable version", async () => {
    assert.equal(await latestPublishedVersion(fakeDeps()), VERSION);
    assert.equal(
      await latestPublishedVersion({
        fetchJson: async () => ({ "dist-tags": { latest: "8.0.0-rc.1" } }),
      }),
      null,
    );
    assert.equal(
      await latestPublishedVersion({
        fetchJson: async () => {
          throw new Error("offline");
        },
      }),
      null,
    );
  });

  it("turns cooling off only while the function runs, and restores it after a throw", async () => {
    const before = process.env.KIT_COOLING_ENFORCE;
    process.env.KIT_COOLING_ENFORCE = "1";
    try {
      assert.equal(await withoutCooling(async () => process.env.KIT_COOLING_ENFORCE), "0");
      assert.equal(process.env.KIT_COOLING_ENFORCE, "1");
      await assert.rejects(
        withoutCooling(async () => {
          throw new Error("triage failed");
        }),
      );
      assert.equal(process.env.KIT_COOLING_ENFORCE, "1");
    } finally {
      if (before === undefined) delete process.env.KIT_COOLING_ENFORCE;
      else process.env.KIT_COOLING_ENFORCE = before;
    }
  });
});

describe("auditProblem", () => {
  const SLSA = "https://slsa.dev/provenance/v1";
  const verified = (version: string, bundles = [{ predicateType: SLSA }]) => ({
    invalid: [],
    verified: [
      {
        name: "sandstream-kit",
        version,
        attestations: { provenance: { predicateType: SLSA } },
        attestationBundles: bundles,
      },
    ],
  });

  it("accepts a verified SLSA provenance for this exact version", () => {
    assert.equal(auditProblem(verified(VERSION), VERSION), null);
  });

  it("refuses another version, a missing SLSA bundle, and npm 10's output", () => {
    assert.match(auditProblem(verified("7.6.0"), VERSION) ?? "", /did not verify/);
    assert.match(auditProblem(verified(VERSION, []), VERSION) ?? "", /did not verify/);
    assert.match(auditProblem({ invalid: [] }, VERSION) ?? "", /npm 11 or later/);
  });
});
