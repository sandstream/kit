/**
 * `kit triage repo <target> --then-scan`: the metadata triage, then a static scan of the code.
 *
 * kit-research `reporecon-vs-kit`: `kit triage repo` judges a repository from GitHub's metadata
 * alone (age, activity, license, archived) and never reads its code, by design: it exists to run
 * BEFORE you fetch (skills/triage/scripts/triage.py, `_declare_repo_probes_unavailable`). A repo
 * that passes on metadata can still ship a planted credential stealer. This flag reverses "triage
 * never fetches", and only under the flag:
 *
 * 1. The metadata triage runs first. If it fails, nothing is fetched.
 * 2. The repository is shallow-cloned into a fresh temp dir: `--depth 1 --no-checkout`, then a
 *    checkout, with `core.hooksPath` pointed at nothing (`/dev/null`; an empty directory on
 *    Windows), symlinks checked out as files, no fsmonitor, no LFS smudge, no submodules, and
 *    `GIT_TERMINAL_PROMPT=0` so a private or missing repo fails instead of asking for a password.
 * 3. kit's own control files in the clone (`.kit.toml`, `.kit-baseline.json`, scanner ignore and
 *    config files) are renamed with an `.untrusted` suffix, so the repo under triage cannot turn
 *    off a scanner or baseline its own findings. They are still scanned, as data. The caller's
 *    `.kit.toml`, when there is one, is the scan's config.
 * 4. `kit triage clone` (src/triage-clone.ts) lists what the checkout would run on its own once an
 *    editor or agent opens it (hooks, MCP servers, folder-open tasks, always-on rules), with the
 *    file each runs and its size; a warning from it fails the verdict (kit-research
 *    `ai-hulud-agent-config-worm-vs-kit`: the scan step ran external scanners only, and none of them
 *    reads agent config). The clone is shallow, so its history check reads one commit.
 *    Then `kit scan --strict` runs in the clone. Scanners read files; nothing in the repo is
 *    executed: no install, no build, no lifecycle script, no hook.
 * 5. The clone is deleted, and a receipt records what was scanned (URL, commit), what ran (each
 *    command) and the outcome, in `.kit/triage-scans/`.
 */
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { governedGitEnv } from "./git-config-source.js";
import { triageClone, type CloneReport } from "./triage-clone.js";

const NAME = /^[A-Za-z0-9._-]+$/;

/**
 * Files in the scanned tree that steer kit or a scanner: config, baselines, ignore lists and
 * exception files. A repo under triage could otherwise silence the scan of itself.
 */
const UNTRUSTED_CONTROL_FILES = [
  ".kit.toml",
  ".kit-baseline.json",
  ".kit",
  ".kit-secretsignore",
  ".kit-allowlist.json",
  "audit-exceptions.json",
  "guarddog-exceptions.json",
  ".semgrepignore",
  ".trivyignore",
  ".trivyignore.yaml",
  "trivy.yaml",
  "trivy.yml",
  ".grype.yaml",
  ".grype.yml",
  "osv-scanner.toml",
  ".gitleaks.toml",
  ".gitleaksignore",
  ".snyk",
];

/** `owner/repo` from `owner/repo`, `github.com/owner/repo` or a GitHub URL; null otherwise. */
export function githubRepo(target: string): { owner: string; repo: string } | null {
  const bare = target
    .trim()
    .replace(/^git@github\.com:/i, "")
    .replace(/^(https?:\/\/)?(www\.)?github\.com\//i, "")
    .replace(/[?#].*$/, "");
  const [owner, rawRepo] = bare.split("/");
  const repo = rawRepo?.replace(/\.git$/i, "");
  if (!owner || !repo || !NAME.test(owner) || !NAME.test(repo)) return null;
  if ([owner, repo].some((p) => p === "." || p === "..")) return null;
  return { owner, repo };
}

export interface ThenScanReceipt {
  schema: "kit-triage-then-scan/1";
  target: string;
  clone_url: string;
  commit: string | null;
  metadata_triage: "passed" | "failed";
  /** Each command kit ran, in order. None of them runs code from the repository. */
  ran: string[];
  /** Control files renamed with `.untrusted` before the scan. */
  untrusted_renamed: string[];
  scan_config: "caller .kit.toml" | "kit defaults";
  scan: { command: string; exit_code: number | null; passed: boolean } | null;
  /** `kit triage clone` on the checkout: its auto-run surfaces and warnings. */
  clone_check: CloneReport | null;
  repo_code_run: false;
  clone_deleted: boolean;
  passed: boolean;
  error?: string;
  started_at: string;
  finished_at: string;
}

export interface ThenScanOptions {
  /** The caller's directory: the receipt goes under it, and its `.kit.toml` is the scan config. */
  cwd: string;
  /** The metadata triage; true when it passed. */
  metadata: () => Promise<boolean>;
  /** Where to clone from; defaults to `https://github.com/<owner>/<repo>.git`. */
  cloneUrl?: string;
  /** Runs the scan in `dir`; defaults to `kit scan --strict`. */
  scan?: (dir: string, env: NodeJS.ProcessEnv) => { exitCode: number | null };
  /** Lists the checkout's auto-run surfaces; defaults to `kit triage clone`. */
  cloneCheck?: (dir: string) => CloneReport;
  env?: NodeJS.ProcessEnv;
  now?: () => Date;
}

const CLI = join(dirname(fileURLToPath(import.meta.url)), "cli.js");

/** `kit scan --strict` in `dir`, its output passed through. */
function kitScan(dir: string, env: NodeJS.ProcessEnv): { exitCode: number | null } {
  const args = [...(existsSync(CLI) ? [CLI] : []), "scan", "--strict"];
  const run = spawnSync(process.execPath, args, {
    cwd: dir,
    env,
    stdio: "inherit",
    timeout: 30 * 60_000,
  });
  return { exitCode: run.status };
}

function git(args: string[], env: NodeJS.ProcessEnv, ran: string[], cwd?: string): string {
  ran.push(`git ${args.join(" ")}`);
  const run = spawnSync("git", args, { cwd, env, encoding: "utf8", timeout: 10 * 60_000 });
  if (run.status !== 0) {
    const sub = args.find((a) => ["clone", "checkout", "rev-parse"].includes(a)) ?? "";
    throw new Error(`git ${sub} failed: ${(run.stderr ?? "").trim()}`);
  }
  return (run.stdout ?? "").trim();
}

/** Shallow, hook-free clone of `url` into `dir`, then a checkout. Returns the commit. */
function cloneNoHooks(
  url: string,
  dir: string,
  hooks: string,
  env: NodeJS.ProcessEnv,
  ran: string[],
): string {
  const safe = [
    "-c",
    `core.hooksPath=${hooks}`,
    "-c",
    "core.symlinks=false",
    "-c",
    "core.fsmonitor=false",
  ];
  git(
    [
      ...safe,
      "clone",
      "--quiet",
      "--depth",
      "1",
      "--no-checkout",
      "--single-branch",
      "--no-tags",
      "--",
      url,
      dir,
    ],
    env,
    ran,
  );
  git(["-C", dir, ...safe, "checkout", "--quiet", "--force", "HEAD", "--", "."], env, ran);
  return git(["-C", dir, "rev-parse", "HEAD"], env, ran);
}

/** Rename the control files the scanned repo ships; returns their names. */
function renameControlFiles(dir: string): string[] {
  const renamed: string[] = [];
  for (const name of UNTRUSTED_CONTROL_FILES) {
    const path = join(dir, name);
    try {
      lstatSync(path);
    } catch {
      continue;
    }
    renameSync(path, `${path}.untrusted`);
    renamed.push(name);
  }
  return renamed;
}

function writeReceipt(cwd: string, receipt: ThenScanReceipt, slug: string): string {
  const dir = join(cwd, ".kit", "triage-scans");
  mkdirSync(dir, { recursive: true });
  const stamp = receipt.started_at.replace(/[:.]/g, "-");
  const file = join(dir, `${slug}-${stamp}.json`);
  writeFileSync(file, `${JSON.stringify(receipt, null, 2)}\n`);
  return file;
}

/** `kit triage clone` on the checkout, then the scan; the verdict needs both. */
function checkAndScan(
  dir: string,
  env: NodeJS.ProcessEnv,
  opts: ThenScanOptions,
  receipt: ThenScanReceipt,
): void {
  receipt.ran.push("kit triage clone");
  const check = (opts.cloneCheck ?? triageClone)(dir);
  receipt.clone_check = check;
  receipt.ran.push("kit scan --strict");
  const scanned = (opts.scan ?? kitScan)(dir, env);
  const passed = scanned.exitCode === 0;
  receipt.scan = { command: "kit scan --strict", exit_code: scanned.exitCode, passed };
  receipt.passed = passed && check.warnings.length === 0;
}

/**
 * Metadata triage, then clone, scan, delete and receipt. Returns the receipt and where it was
 * written; `receipt.passed` is the verdict.
 */
export async function triageRepoThenScan(
  target: string,
  opts: ThenScanOptions,
): Promise<{ receipt: ThenScanReceipt; file: string | null }> {
  const now = opts.now ?? (() => new Date());
  const started = now().toISOString();
  const env: NodeJS.ProcessEnv = {
    // A git hook exports GIT_DIR: the checkout below would then be of the caller's repository.
    ...governedGitEnv(opts.env),
    GIT_LFS_SKIP_SMUDGE: "1",
  };
  const id = githubRepo(target);
  const url = opts.cloneUrl ?? (id ? `https://github.com/${id.owner}/${id.repo}.git` : "");
  const receipt: ThenScanReceipt = {
    schema: "kit-triage-then-scan/1",
    target,
    clone_url: url,
    commit: null,
    metadata_triage: "failed",
    ran: [],
    untrusted_renamed: [],
    scan_config: "kit defaults",
    scan: null,
    clone_check: null,
    repo_code_run: false,
    clone_deleted: true,
    passed: false,
    started_at: started,
    finished_at: started,
  };
  const slug = id ? `${id.owner}-${id.repo}` : "repo";
  if (!url) {
    receipt.error = "not a GitHub repository (owner/repo or a github.com URL)";
    return { receipt, file: null };
  }
  if (!(await opts.metadata())) {
    receipt.finished_at = now().toISOString();
    return { receipt, file: null };
  }
  receipt.metadata_triage = "passed";
  const tmp = mkdtempSync(join(tmpdir(), "kit-then-scan-"));
  try {
    const hooks = process.platform === "win32" ? join(tmp, "no-hooks") : "/dev/null";
    if (process.platform === "win32") mkdirSync(hooks);
    const dir = join(tmp, "repo");
    receipt.commit = cloneNoHooks(url, dir, hooks, env, receipt.ran);
    receipt.untrusted_renamed = renameControlFiles(dir);
    if (existsSync(join(opts.cwd, ".kit.toml"))) {
      copyFileSync(join(opts.cwd, ".kit.toml"), join(dir, ".kit.toml"));
      receipt.scan_config = "caller .kit.toml";
    }
    checkAndScan(dir, env, opts, receipt);
  } catch (e) {
    receipt.error = e instanceof Error ? e.message : String(e);
  } finally {
    rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
    receipt.clone_deleted = !existsSync(tmp);
  }
  receipt.finished_at = now().toISOString();
  return { receipt, file: writeReceipt(opts.cwd, receipt, slug) };
}
