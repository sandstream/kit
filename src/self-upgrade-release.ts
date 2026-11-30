/**
 * A kit release its owner signed may skip the cooling period of `kit upgrade --self`.
 *
 * Cooling holds back a version younger than 14 days because a hijacked publisher account can push
 * a malicious version, and the wait gives the ecosystem time to notice. For a person who publishes
 * kit themselves, the wait protects nothing: they made and tested the release. The waiver opens
 * only for a release that proves it is theirs, in two independent ways:
 *
 *   1. The git tag `v<version>` in github.com/sandstream/kit is signed by a key whose fingerprint
 *      the user listed in `~/.kit/defaults.toml` ([self_upgrade] trusted_tag_signers). kit checks
 *      the signature with the user's own gpg (`git verify-tag --raw`), and the tag's package.json
 *      must name sandstream-kit at that version.
 *   2. The npm package carries SLSA provenance that names that repository, `publish.yml` and that
 *      exact tag, for the exact tarball npm serves (sha512 = `dist.integrity`). `npm audit
 *      signatures` checks the Sigstore signature of that provenance on the downloaded package,
 *      installed with `--ignore-scripts` in a temporary folder.
 *
 * A user who lists no key keeps the full cooling period. Everything else in triage still runs:
 * the waiver turns off cooling only, for this one exact version.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "smol-toml";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

export const KIT_REPOSITORY = "https://github.com/sandstream/kit";
const PUBLISH_WORKFLOW = ".github/workflows/publish.yml";
const PACKAGE = "sandstream-kit";
const SLSA_V1 = "https://slsa.dev/provenance/v1";

export interface RunResult {
  ok: boolean;
  stdout: string;
  stderr: string;
}

export interface SignedReleaseDeps {
  run: (cmd: string, args: string[], cwd: string) => Promise<RunResult>;
  fetchJson: (url: string) => Promise<unknown>;
  tempDir: () => string;
  removeDir: (dir: string) => void;
}

export type SignedRelease = { ok: true; signer: string } | { ok: false; reason: string };

/** Upper-case 40-hex fingerprints from `[self_upgrade] trusted_tag_signers`; [] on any problem. */
export function trustedTagSigners(toml: string): string[] {
  try {
    const doc = parse(toml) as { self_upgrade?: { trusted_tag_signers?: unknown } };
    const list = doc.self_upgrade?.trusted_tag_signers;
    if (!Array.isArray(list)) return [];
    return list
      .filter((v): v is string => typeof v === "string")
      .map((v) => v.replace(/\s+/g, "").toUpperCase())
      .filter((v) => /^[0-9A-F]{40}$/.test(v));
  } catch {
    return [];
  }
}

/** The signers listed in the user's `~/.kit/defaults.toml` (KIT_DEFAULTS_FILE in tests). */
export function loadTrustedTagSigners(env: NodeJS.ProcessEnv = process.env): string[] {
  const path = env.KIT_DEFAULTS_FILE ?? join(homedir(), ".kit", "defaults.toml");
  try {
    return trustedTagSigners(readFileSync(path, "utf8"));
  } catch {
    return [];
  }
}

/**
 * The primary-key fingerprint of a good signature in gpg's status output, or null. VALIDSIG is
 * printed only for a good signature; its last field is the primary key, the one a user lists.
 */
export function validSigner(status: string): string | null {
  for (const line of status.split("\n")) {
    const f = line.trim().split(/\s+/);
    if (f[0] !== "[GNUPG:]" || f[1] !== "VALIDSIG" || f.length < 12) continue;
    const primary = f[f.length - 1]!.toUpperCase();
    return /^[0-9A-F]{40}$/.test(primary) ? primary : null;
  }
  return null;
}

/** npm's `sha512-<base64>` integrity as lower-case hex, or null. */
function integrityHex(integrity: string): string | null {
  const m = /^sha512-([A-Za-z0-9+/=]+)$/.exec(integrity);
  return m ? Buffer.from(m[1]!, "base64").toString("hex") : null;
}

interface Statement {
  subject?: { name?: string; digest?: { sha512?: string } }[];
  predicate?: {
    buildDefinition?: {
      externalParameters?: { workflow?: { repository?: string; path?: string; ref?: string } };
    };
  };
}

function slsaStatement(attestations: unknown): Statement | null {
  const list = (attestations as { attestations?: unknown[] })?.attestations;
  if (!Array.isArray(list)) return null;
  for (const a of list as { predicateType?: string; bundle?: unknown }[]) {
    if (a?.predicateType !== SLSA_V1) continue;
    const payload = (a.bundle as { dsseEnvelope?: { payload?: string } })?.dsseEnvelope?.payload;
    if (typeof payload !== "string") return null;
    try {
      return JSON.parse(Buffer.from(payload, "base64").toString("utf8")) as Statement;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Why the provenance does not tie this tarball to the signed tag, or null when it does. Reads the
 * statement only: the Sigstore signature over it is checked by `npm audit signatures`. Pure.
 */
export function provenanceProblem(
  attestations: unknown,
  version: string,
  integrity: string,
): string | null {
  const st = slsaStatement(attestations);
  if (!st) return "the package has no SLSA provenance";
  return subjectProblem(st, version, integrity) ?? workflowProblem(st, version);
}

/** The statement must be about this exact tarball. */
function subjectProblem(st: Statement, version: string, integrity: string): string | null {
  const name = `pkg:npm/${PACKAGE}@${version}`;
  const subject = st.subject?.find((s) => s.name === name);
  if (!subject) return `the provenance names no subject ${name}`;
  const want = integrityHex(integrity);
  return want && subject.digest?.sha512 === want
    ? null
    : "the provenance digest is not the tarball npm serves";
}

/** The build must be kit's publish workflow, run from the signed tag. */
function workflowProblem(st: Statement, version: string): string | null {
  const wf = st.predicate?.buildDefinition?.externalParameters?.workflow ?? {};
  const expected: [keyof typeof wf, string, string][] = [
    ["repository", KIT_REPOSITORY, "repository"],
    ["path", PUBLISH_WORKFLOW, "workflow"],
    ["ref", `refs/tags/v${version}`, "ref"],
  ];
  for (const [key, want, label] of expected) {
    if (wf[key] !== want) return `the provenance names ${label} ${wf[key] ?? "none"}`;
  }
  return null;
}

/** Fetches the tag into an empty bare repository and returns its signer, or why not. */
async function tagSigner(version: string, deps: SignedReleaseDeps): Promise<SignedRelease> {
  const dir = deps.tempDir();
  try {
    const tag = `v${version}`;
    const git = (args: string[]) =>
      deps.run("git", ["-c", "core.fsmonitor=false", "-C", dir, ...args], dir);
    if (!(await git(["init", "-q", "--bare"])).ok) return { ok: false, reason: "git init failed" };
    const fetched = await git([
      "fetch",
      "-q",
      "--no-tags",
      "--depth=1",
      KIT_REPOSITORY,
      `refs/tags/${tag}:refs/tags/${tag}`,
    ]);
    if (!fetched.ok)
      return { ok: false, reason: `tag ${tag} could not be fetched from ${KIT_REPOSITORY}` };
    const verified = await git(["verify-tag", "--raw", tag]);
    const signer = validSigner(verified.stderr);
    if (!verified.ok || !signer) return { ok: false, reason: `tag ${tag} has no good signature` };
    const pkg = await git(["show", `${tag}:package.json`]);
    const meta = pkg.ok ? (JSON.parse(pkg.stdout) as { name?: string; version?: string }) : {};
    if (meta.name !== PACKAGE || meta.version !== version) {
      return { ok: false, reason: `tag ${tag} does not hold ${PACKAGE}@${version}` };
    }
    return { ok: true, signer };
  } catch (err) {
    return {
      ok: false,
      reason: `tag check failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    deps.removeDir(dir);
  }
}

interface AuditDoc {
  invalid?: unknown[];
  verified?: {
    name?: string;
    version?: string;
    attestations?: { provenance?: { predicateType?: string } };
    attestationBundles?: { predicateType?: string }[];
  }[];
}

/** Why `npm audit signatures --json --include-attestations` output does not verify the package. */
export function auditProblem(doc: AuditDoc, version: string): string | null {
  if ((doc.invalid?.length ?? 0) > 0) return "npm audit signatures found an invalid signature";
  // npm 10 accepts --include-attestations but lists nothing as verified (seen with 10.9.9),
  // so a missing list says nothing about the package: refuse, and name the cause.
  if (!Array.isArray(doc.verified)) {
    return "this npm does not list verified attestations (npm 11 or later is needed)";
  }
  const own = doc.verified.find((v) => v.name === PACKAGE && v.version === version);
  const slsa =
    own?.attestations?.provenance?.predicateType === SLSA_V1 &&
    (own.attestationBundles ?? []).some((b) => b?.predicateType === SLSA_V1);
  return slsa ? null : "npm audit signatures did not verify the provenance of the package";
}

/** Installs the exact version with --ignore-scripts in an empty folder and runs npm audit signatures. */
async function auditSignatures(version: string, deps: SignedReleaseDeps): Promise<string | null> {
  const dir = deps.tempDir();
  try {
    writeFileSync(join(dir, "package.json"), '{"name":"kit-verify","private":true}');
    const npm = (args: string[]) => deps.run("npm", args, dir);
    const spec = `${PACKAGE}@${version}`;
    const install = await npm([
      "install",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--silent",
      spec,
    ]);
    if (!install.ok) return "the package could not be downloaded for the signature check";
    const audit = await npm(["audit", "signatures", "--json", "--include-attestations"]);
    if (!audit.ok) return "npm audit signatures failed";
    return auditProblem(JSON.parse(audit.stdout) as AuditDoc, version);
  } catch (err) {
    return `signature check failed: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    deps.removeDir(dir);
  }
}

/** Whether `version` is a release signed by one of `signers`, with provenance from that tag. */
export async function verifySignedRelease(
  version: string,
  signers: readonly string[],
  deps: SignedReleaseDeps = defaultDeps,
): Promise<SignedRelease> {
  if (signers.length === 0) return { ok: false, reason: "no trusted tag signer is listed" };
  if (!/^\d+\.\d+\.\d+$/.test(version))
    return { ok: false, reason: `${version} is not a stable version` };
  const tag = await tagSigner(version, deps);
  if (!tag.ok) return tag;
  if (!signers.includes(tag.signer)) {
    return { ok: false, reason: `tag v${version} is signed by ${tag.signer}, which is not listed` };
  }
  const meta = (await deps.fetchJson(`https://registry.npmjs.org/${PACKAGE}/${version}`)) as {
    dist?: { integrity?: string; attestations?: { url?: string } };
  };
  const integrity = meta?.dist?.integrity;
  const url = meta?.dist?.attestations?.url;
  if (typeof integrity !== "string" || typeof url !== "string") {
    return { ok: false, reason: `npm lists no integrity or provenance for ${PACKAGE}@${version}` };
  }
  const problem = provenanceProblem(await deps.fetchJson(url), version, integrity);
  if (problem) return { ok: false, reason: problem };
  const audit = await auditSignatures(version, deps);
  return audit ? { ok: false, reason: audit } : tag;
}

/** The version npm's `latest` tag names, or null. */
export async function latestPublishedVersion(
  deps: Pick<SignedReleaseDeps, "fetchJson"> = defaultDeps,
): Promise<string | null> {
  try {
    const doc = (await deps.fetchJson(`https://registry.npmjs.org/${PACKAGE}`)) as {
      "dist-tags"?: { latest?: unknown };
    };
    const latest = doc?.["dist-tags"]?.latest;
    return typeof latest === "string" && /^\d+\.\d+\.\d+$/.test(latest) ? latest : null;
  } catch {
    return null;
  }
}

/** Runs `fn` with the cooling period turned off (KIT_COOLING_ENFORCE=0), and restores it after. */
export async function withoutCooling<T>(fn: () => Promise<T>): Promise<T> {
  const before = process.env.KIT_COOLING_ENFORCE;
  process.env.KIT_COOLING_ENFORCE = "0";
  try {
    return await fn();
  } finally {
    if (before === undefined) delete process.env.KIT_COOLING_ENFORCE;
    else process.env.KIT_COOLING_ENFORCE = before;
  }
}

const defaultDeps: SignedReleaseDeps = {
  run: async (cmd, args, cwd) => {
    const r = await execFileNoThrow(cmd, args, { cwd, timeout: 180_000 });
    return { ok: r.ok, stdout: r.stdout, stderr: r.stderr };
  },
  fetchJson: async (url) => {
    const resp = await fetch(url, { signal: AbortSignal.timeout(15_000) });
    if (!resp.ok) throw new Error(`${url}: HTTP ${resp.status}`);
    return resp.json();
  },
  tempDir: () => mkdtempSync(join(tmpdir(), "kit-signed-release-")),
  removeDir: (dir) => rmSync(dir, { recursive: true, force: true, maxRetries: 3 }),
};
