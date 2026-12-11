/**
 * Triage — Security evaluation for open source packages, Docker images, skills, and repos.
 * Wraps the Python triage script and integrates with kit's check-security system.
 */

import { access, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";

import { triageNpmSandbox, type SandboxResult } from "./triage-sandbox.js";
import { applyCooling } from "./triage-cooling.js";
import { pipSpecFromAt } from "./triage-cooling-pypi.js";
import { exec } from "./utils/exec.js";
import type { NpxBinFact } from "./triage-npm-bins.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

/** Where kit looks for the triage skill at runtime. */
const TRIAGE_SKILL_DIR = resolve(homedir(), ".claude/skills/triage");
const TRIAGE_SCRIPT = resolve(TRIAGE_SKILL_DIR, "scripts/triage.py");
/**
 * The reason triage gives when it will not write its skill: kit installs the triage skill into
 * Claude Code's skills directory only when Claude Code already made `~/.claude`. On any other
 * machine, script-based triage does not run, and it reports this instead of passing.
 */
export const CLAUDE_CODE_NOT_DETECTED = "skipped: Claude Code not detected";

/**
 * Whether the harness home that holds `targetDir` (`<home>/skills/triage`) exists. kit never
 * creates `~/.claude` on a machine without Claude Code.
 */
export function harnessHomeExists(targetDir: string): boolean {
  return existsSync(dirname(dirname(targetDir)));
}

/** The copy kit ships in its own package (published via package.json "files"). */
const BUNDLED_TRIAGE_SKILL = resolve(__dirname, "..", "skills", "triage");
/** Every file the triage script executes. Each is installed and byte-verified against the
 *  bundled copy before use (ADR-0004): verifying triage.py alone would let a stale or planted
 *  sibling it loads run unchecked. */
export const TRIAGE_SCRIPTS = [
  "scripts/triage.py",
  "scripts/skill_binaries.py",
  "scripts/skill_scan.py",
  "scripts/plugin_scan.py",
  "scripts/plugin_hooks.py",
  "scripts/skill_name.py",
  "scripts/script_rules.py",
  "scripts/docker_scan.py",
  "scripts/docker_label.py",
  "scripts/npm_hooks.py",
  "scripts/copy_signals.py",
  "scripts/license_signal.py",
  "scripts/image_ledger.py",
] as const;
/** Stamp of the kit version that produced the installed skill copy. Used to refresh a STALE
 *  copy after a kit upgrade — otherwise an improved `triage.py` (e.g. a fixed version resolver
 *  or a new secret pattern) would never reach existing installs, silently running old logic. */
const KIT_VERSION = (() => {
  try {
    return (
      JSON.parse(readFileSync(resolve(__dirname, "..", "package.json"), "utf-8")) as {
        version: string;
      }
    ).version;
  } catch {
    return "unknown";
  }
})();

/** Write `content` to `destPath` via a same-directory tmp file + rename — atomic on the
 *  same filesystem, so a concurrent reader of `destPath` (another process mid-`runTriage`)
 *  always sees either the complete old file or the complete new one, never a partial write.
 *  The tmp name carries pid AND a random suffix — pid alone collides between concurrent
 *  calls in the SAME process (e.g. several awaited in one `Promise.all`), where one
 *  caller's rename would steal the tmp file out from under another's. */
async function writeFileAtomic(destPath: string, content: string | Buffer): Promise<void> {
  const unique = `${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
  const tmp = resolve(dirname(destPath), `.${basename(destPath)}.kit-tmp-${unique}`);
  try {
    await writeFile(tmp, content);
    // Windows can briefly deny replacement while another refresher has the
    // destination open. Keep the complete temp file and retry the atomic swap.
    for (let attempt = 0; ; attempt++) {
      try {
        await rename(tmp, destPath);
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (
          process.platform !== "win32" ||
          attempt >= 11 ||
          !["EACCES", "EBUSY", "EPERM"].includes(code ?? "")
        )
          throw err;
        await delay(Math.min(5 * (attempt + 1), 30));
      }
    }
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
}

/**
 * Self-bootstrap the gate: copy the triage skill kit ships with into
 * ~/.claude/skills/triage. Copying kit's OWN bundled, provenance-published asset
 * is not a third-party install, so it does not itself need triage. Returns true
 * if the script is in place afterwards.
 *
 * `runTriage` executes `scripts/triage.py` directly, and a kit self-upgrade
 * mid-session (this session did several) makes `installedSkillIsCurrent()` false
 * on every subsequent triage call until the copy refreshes — so a burst of
 * concurrent triage calls (e.g. several MCP servers starting at once, each
 * spawning its own `kit guard-observe`/`gate-bash` subprocess) can all try to
 * refresh it simultaneously. A plain recursive `cp` truncates-then-writes each
 * file in place; a concurrent `python3 scripts/triage.py` reading that same file
 * mid-copy sees a partial script and crashes — a transient, unreproducible
 * "TRIAGE FAILED" with no real verdict behind it. The two files that matter (the
 * executed script + the version marker that gates whether it needs refreshing)
 * are written via `writeFileAtomic` — as is SKILL.md: `cp()`'s own overwrite path
 * unlinks the destination before writing, which throws ENOENT when two concurrent
 * calls both try to unlink the copy the other just removed (found by testing this
 * fix under real concurrency, not theorized).
 */
export async function installBundledTriageSkill(
  targetDir: string = TRIAGE_SKILL_DIR,
): Promise<boolean> {
  try {
    const scriptsDir = resolve(targetDir, "scripts");
    await mkdir(scriptsDir, { recursive: true });
    const skillDoc = await readFile(resolve(BUNDLED_TRIAGE_SKILL, "SKILL.md"));
    await writeFileAtomic(resolve(targetDir, "SKILL.md"), skillDoc);
    for (const rel of TRIAGE_SCRIPTS) {
      const script = await readFile(resolve(BUNDLED_TRIAGE_SKILL, rel));
      await writeFileAtomic(resolve(targetDir, rel), script);
      await access(resolve(targetDir, rel));
    }
    // Stamp the version LAST — until this lands, installedSkillIsCurrent() stays
    // false and a concurrent caller re-attempts the refresh instead of trusting a
    // half-updated copy (script renamed, marker not yet current).
    await writeFileAtomic(resolve(targetDir, ".kit-skill-version"), KIT_VERSION);
    return true;
  } catch {
    return false;
  }
}

/** True when the installed skill was written by the CURRENT kit version. */
async function installedSkillIsCurrent(targetDir: string): Promise<boolean> {
  try {
    return (
      (await readFile(resolve(targetDir, ".kit-skill-version"), "utf-8")).trim() === KIT_VERSION
    );
  } catch {
    return false; // no marker → an old/hand-copied skill → treat as stale
  }
}

async function installedScriptMatchesBundled(targetDir: string): Promise<boolean> {
  const digest = (value: Buffer): string => createHash("sha256").update(value).digest("hex");
  try {
    for (const rel of TRIAGE_SCRIPTS) {
      const [installed, bundled] = await Promise.all([
        readFile(resolve(targetDir, rel)),
        readFile(resolve(BUNDLED_TRIAGE_SKILL, rel)),
      ]);
      if (digest(installed) !== digest(bundled)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

let bundledDigests: ReadonlySet<string> | null = null;

/**
 * sha256 of every file `installBundledTriageSkill` writes, read from kit's own package. A user skill
 * file with one of these digests is kit's copy byte for byte: its detection patterns look like what
 * they detect, so the user-surface audit would otherwise report kit's scanner as malware. Empty when
 * the package files cannot be read, so nothing is exempted.
 */
export function bundledTriageDigests(): ReadonlySet<string> {
  if (bundledDigests) return bundledDigests;
  const out = new Set<string>();
  for (const rel of ["SKILL.md", ...TRIAGE_SCRIPTS]) {
    try {
      out.add(
        createHash("sha256")
          .update(readFileSync(resolve(BUNDLED_TRIAGE_SKILL, rel)))
          .digest("hex"),
      );
    } catch {
      // Not shipped: nothing to match.
    }
  }
  bundledDigests = out;
  return out;
}

export type TriageType =
  "docker" | "npm" | "pip" | "gem" | "cargo" | "go" | "repo" | "skill" | "brew" | "all" | "tools";

export { triageNpmSandbox, type SandboxResult };

export interface TriageResult {
  target: string;
  type: TriageType;
  passed: boolean;
  output: string;
  /** npm only: what `npx <bin>` fetches for each bin of the package (triage-npm-bins.ts). */
  npxBins?: NpxBinFact[];
}

/**
 * Ensure the triage script is present. If it is missing, self-bootstrap from the
 * copy kit ships, so the watertight gate works on a fresh machine without a
 * manual "copy the triage skill" step.
 */
export async function ensureTriageScript(targetDir: string = TRIAGE_SKILL_DIR): Promise<boolean> {
  // Without Claude Code's home there is nowhere kit may put the skill: no write, no pass.
  if (!harnessHomeExists(targetDir)) return false;
  const script = resolve(targetDir, "scripts/triage.py");
  try {
    await access(script);
    // A version marker is only metadata. Trust the installed executable only when
    // its bytes still match kit's provenance-published bundled copy.
    if (
      (await installedSkillIsCurrent(targetDir)) &&
      (await installedScriptMatchesBundled(targetDir))
    )
      return true;
  } catch {
    // Missing/unreadable script follows the same self-repair path as tampering.
  }
  if (!(await installBundledTriageSkill(targetDir))) return false;
  return (
    (await installedSkillIsCurrent(targetDir)) && (await installedScriptMatchesBundled(targetDir))
  );
}

/**
 * Decide PASS strictly from the triage script's verdict lines.
 *
 * SECURITY: the script echoes the (attacker-influenceable) target into its
 * output header, so a naive `output.includes("TRIAGE PASSED")` is FORGEABLE — a
 * target containing the literal `TRIAGE PASSED` (or an embedded newline that
 * starts such a line) would forge a pass and defeat "installs nothing
 * untriaged". We therefore:
 *   1. require an EXACT, standalone `TRIAGE PASSED` line (not a substring), and
 *   2. treat any `TRIAGE FAILED` line as authoritative — a genuine failure
 *      always prints it, so even an injected PASS line cannot override a real
 *      failure (fail-closed). Neither line present → fail-closed.
 * (The script also sanitizes the echoed target as defense-in-depth, but kit
 * must stay safe against an older, un-updated installed script too.)
 */
export function verdictPassed(output: string): boolean {
  const lines = output.split(/\r?\n/).map((l) => l.trim());
  if (lines.includes("TRIAGE FAILED")) return false;
  return lines.includes("TRIAGE PASSED");
}

/**
 * Mirror env vars (KIT_NPM_REGISTRY, …) derived from `.kit.toml [air_gap]`, so a
 * config-declared internal mirror is honored by the triage subprocess even when
 * the operator didn't export the env var. Best-effort: never breaks triage if
 * the config can't be read. Env vars already in `process.env` still win.
 */
async function airGapMirrorEnv(cwd: string): Promise<Record<string, string>> {
  try {
    const { loadConfig } = await import("./config.js");
    const { resolveAirGap, airGapTriageEnv } = await import("./airgap/config.js");
    const cfg = await loadConfig(resolve(cwd, ".kit.toml"));
    return airGapTriageEnv(resolveAirGap(cfg.air_gap, process.env));
  } catch {
    return {};
  }
}

/** Relevant fields parsed from `brew info --json=v2 <formula>`. */
export interface BrewInfo {
  name?: string;
  version?: string;
  homepage?: string;
  /** Upstream GitHub/GitLab repo, normalized, if one is resolvable. */
  repoUrl?: string;
  deprecated: boolean;
  disabled: boolean;
}

/** Homebrew formula names (incl. tap `owner/repo/name` and `@version`). Anchored so
 *  a leading `-` can't smuggle a flag into the `brew info` arg-array. */
const BREW_FORMULA_RE = /^[a-z0-9][a-z0-9@/+._-]*$/i;

const REPO_URL_RE = /^(https?:\/\/(?:www\.)?(?:github|gitlab)\.com\/[^/\s]+\/[^/\s]+)/i;

/** Return a normalized GitHub/GitLab repo URL, or undefined if `u` isn't one. */
function asRepoUrl(u?: string): string | undefined {
  if (!u || typeof u !== "string") return undefined;
  const m = u.match(REPO_URL_RE);
  if (!m) return undefined;
  return m[1].replace(/\.git$/i, "").replace(/\/$/, "");
}

/** The same fields for a cask (`casks[0]`), which `brew info` lists apart from formulae. */
function parseCaskInfo(json: unknown): BrewInfo {
  const casks = (json as { casks?: unknown[] })?.casks;
  const cask = (Array.isArray(casks) ? casks[0] : undefined) as
    { token?: unknown; version?: unknown; homepage?: unknown; url?: unknown } | undefined;
  const flags = cask as { deprecated?: unknown; disabled?: unknown } | undefined;
  if (!cask || typeof cask !== "object") return { deprecated: false, disabled: false };
  const text = (value: unknown) => (typeof value === "string" ? value : undefined);
  return {
    name: text(cask.token),
    version: text(cask.version),
    homepage: text(cask.homepage),
    repoUrl: asRepoUrl(text(cask.homepage)) ?? asRepoUrl(text(cask.url)),
    deprecated: Boolean(flags?.deprecated),
    disabled: Boolean(flags?.disabled),
  };
}

/**
 * Pure parse of `brew info --json=v2 <formula>` into the fields triage needs.
 * Resolves the upstream repo from the homepage first, then the source URLs.
 */
export function parseBrewInfo(json: unknown): BrewInfo {
  const formulae = (json as { formulae?: unknown[] })?.formulae;
  if (!Array.isArray(formulae) || formulae.length === 0) return parseCaskInfo(json);
  const f = formulae[0] as BrewFormula | undefined;
  if (!f || typeof f !== "object") return { deprecated: false, disabled: false };
  return {
    name: str(f.name),
    version: str(f.versions?.stable),
    homepage: str(f.homepage),
    repoUrl:
      asRepoUrl(f.homepage) ?? asRepoUrl(f.urls?.head?.url) ?? asRepoUrl(f.urls?.stable?.url),
    deprecated: Boolean(f.deprecated),
    disabled: Boolean(f.disabled),
  };
}

interface BrewFormula {
  name?: string;
  versions?: { stable?: string };
  homepage?: string;
  urls?: { head?: { url?: string }; stable?: { url?: string } };
  deprecated?: boolean;
  disabled?: boolean;
}

/** A string field of untrusted JSON, or undefined. */
function str(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/**
 * Triage a Homebrew formula. kit has no brew-specific scoring; instead we resolve
 * the formula's upstream repo via `brew info` and delegate to the existing `repo`
 * channel so the source gets the full health-score. Fail-closed: a disabled
 * formula, or one with no resolvable upstream repo, does NOT pass (we cannot vouch
 * for an un-scored source). `brew info` runs as an arg-array (no shell), and the
 * formula name is validated first to block flag/arg injection.
 */
async function triageBrew(formula: string, cwd: string): Promise<TriageResult> {
  if (!BREW_FORMULA_RE.test(formula)) {
    return {
      target: formula,
      type: "brew",
      passed: false,
      output: `Invalid Homebrew formula name '${formula}'.\nTRIAGE FAILED`,
    };
  }
  let info: BrewInfo;
  try {
    const { stdout } = await exec("brew", ["info", "--json=v2", formula], { timeout: 60_000, cwd });
    info = parseBrewInfo(JSON.parse(stdout));
  } catch (error: unknown) {
    const err = error as { stderr?: string; message?: string };
    return {
      target: formula,
      type: "brew",
      passed: false,
      output: `brew info failed for '${formula}': ${(
        err.stderr ||
        err.message ||
        "is brew installed? https://brew.sh"
      ).trim()}\nTRIAGE FAILED`,
    };
  }

  const label = `${info.name ?? formula}${info.version ? ` ${info.version}` : ""}`;
  if (info.disabled) {
    return {
      target: formula,
      type: "brew",
      passed: false,
      output: `Homebrew formula ${label} is DISABLED.\nTRIAGE FAILED`,
    };
  }

  if (info.repoUrl) {
    const repo = await runTriage("repo", info.repoUrl, { cwd });
    const dep = info.deprecated ? " (formula DEPRECATED)" : "";
    return {
      target: formula,
      type: "brew",
      // a deprecated formula never auto-passes, even if its upstream scores clean
      passed: repo.passed && !info.deprecated,
      output: `Homebrew formula ${label} -> upstream ${info.repoUrl}${dep}\n${repo.output}`,
    };
  }

  // No GitHub/GitLab upstream resolvable -> source unscored -> fail-closed.
  return {
    target: formula,
    type: "brew",
    passed: false,
    output:
      `Homebrew formula ${label} exists${info.deprecated ? " (DEPRECATED)" : ""}, ` +
      `but no upstream GitHub/GitLab repo was resolvable (homepage: ${info.homepage ?? "n/a"}). ` +
      `Source not scored — treat as UNVERIFIED and review manually.\nTRIAGE FAILED`,
  };
}

/** RubyGems triage runs in TypeScript (triage-gem.ts), not in triage.py. */
async function runGemTriage(target: string, cwd: string): Promise<TriageResult> {
  const { triageGem, defaultGemDeps } = await import("./triage-gem.js");
  return { target, type: "gem", ...(await triageGem(cwd, target, defaultGemDeps)) };
}

/** Types triaged in TypeScript instead of triage.py. */
const NATIVE_TRIAGE: Partial<
  Record<TriageType, (target: string, cwd: string) => Promise<TriageResult>>
> = {
  brew: triageBrew,
  gem: runGemTriage,
  cargo: async (target, cwd) => {
    const { triageCargo } = await import("./triage-cargo.js");
    return { target, type: "cargo", ...(await triageCargo(cwd, target)) };
  },
  go: async (target, cwd) => {
    const { triageGo } = await import("./triage-go.js");
    return { target, type: "go", ...(await triageGo(cwd, target)) };
  },
};

/**
 * What runs after triage.py, in TypeScript, for every caller alike: the cooling period (Z6), then
 * for npm the npx bin-name check (a bin named after another package, or nobody's).
 */
async function afterScript(
  cwd: string,
  type: TriageType,
  target: string,
  passed: boolean,
  output: string,
): Promise<Omit<TriageResult, "target" | "type">> {
  const cooled = await applyCooling(cwd, type, target, { passed, output });
  if (type !== "npm") return cooled;
  const { npxBinCheck } = await import("./triage-npm-bins.js");
  const { npxBins, ...checked } = await npxBinCheck(cwd, target, cooled);
  return { ...checked, ...(npxBins.length ? { npxBins } : {}) };
}

/**
 * Script-based triage could not get its script. Without `~/.claude` that is the reported skip
 * (kit wrote nothing there); otherwise the script is missing. Either way it does not pass.
 */
function scriptMissingResult(type: TriageType, target: string): TriageResult {
  const home = dirname(dirname(TRIAGE_SKILL_DIR));
  const output = harnessHomeExists(TRIAGE_SKILL_DIR)
    ? `Triage script not found at ${TRIAGE_SCRIPT}\nInstall: copy triage skill to ~/.claude/skills/triage/`
    : `${CLAUDE_CODE_NOT_DETECTED}: kit installs its triage skill into ${TRIAGE_SKILL_DIR} only when Claude Code made ${home}, so ${type} triage did not run and did not pass`;
  return { target, type, passed: false, output };
}

export async function runTriage(
  type: TriageType,
  target: string,
  opts: { cwd?: string } = {},
): Promise<TriageResult> {
  const cwd = resolve(opts.cwd ?? process.cwd());
  const native = NATIVE_TRIAGE[type];
  if (native) return native(target, cwd);
  const scriptExists = await ensureTriageScript();
  if (!scriptExists) return scriptMissingResult(type, target);

  // npm's `name@1.2.3` means pip's `name==1.2.3`; triage.py would read `@1.2.3` as an unresolvable spec.
  const pipSpec = type === "pip" ? pipSpecFromAt(target) : null;
  const note = pipSpec
    ? `  . read ${target} as ${pipSpec} (pip's spelling of an exact version)\n`
    : "";
  try {
    const { stdout, stderr } = await exec("python3", [TRIAGE_SCRIPT, type, pipSpec ?? target], {
      timeout: 300_000, // 5 min for Docker pulls
      cwd,
      // A piped stdout on Windows is the ANSI code page, which cannot print every path; triage.py
      // also switches itself to UTF-8, and both ends agree on it here.
      encoding: "utf8",
      // config-declared mirrors, with real env taking precedence
      env: { ...(await airGapMirrorEnv(cwd)), ...process.env, PYTHONIOENCODING: "utf-8" },
    });

    const output = note + stdout + (stderr ? `\n${stderr}` : "");
    const passed = verdictPassed(output);

    return { target, type, ...(await afterScript(cwd, type, pipSpec ?? target, passed, output)) };
  } catch (error: unknown) {
    const err = error as { stdout?: string; stderr?: string; message?: string };
    const output = (err.stdout || "") + (err.stderr || "") + (err.message || "");
    return {
      target,
      type,
      passed: false,
      output: output || "Triage script execution failed",
    };
  }
}

/**
 * List available security tools
 */
export async function listTriageTools(): Promise<TriageResult> {
  return runTriage("tools", "");
}

/**
 * Parse the triage output for structured data
 */
export function parseTriageOutput(output: string): {
  healthScore?: string;
  criticalIssues: number;
  warnings: number;
  sections: string[];
} {
  const healthMatch = output.match(/Health score: (\d+\/\d+)/);
  const criticalMatch = output.match(/Critical issues: (\d+)/);
  const warningsMatch = output.match(/Warnings: (\d+)/);
  const sections = output
    .split("──────")
    .filter((s) => s.trim())
    .map((s) => s.trim().split("\n")[0]?.trim())
    .filter(Boolean);

  return {
    healthScore: healthMatch?.[1],
    criticalIssues: criticalMatch ? parseInt(criticalMatch[1]) : 0,
    warnings: warningsMatch ? parseInt(warningsMatch[1]) : 0,
    sections,
  };
}
