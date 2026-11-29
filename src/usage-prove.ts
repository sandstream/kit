/**
 * Proof, not claims: run the floor against things it must refuse, here, now.
 *
 * Every other tab in `kit usage` counts what kit recorded. That is evidence of activity, not
 * evidence that the floor still works — a gate can be installed, counted, and broken. So this
 * module does what the test suite does, on the operator's machine, in a throwaway directory:
 * it hands kit inputs that MUST be refused and reports what happened.
 *
 * Why this shape rather than a self-test flag on each gate: a negative control is the only
 * evidence that distinguishes "the check ran and found nothing" from "the check did not run".
 * kit's own history is full of the second reading as the first — a `latest` pin compared against
 * nothing, a lock recording a guessed installer, an unarmed `context-check` passing every push.
 * A control that fails loudly is the cheapest defence against that class.
 *
 * Constraints held deliberately:
 *   - **Offline.** Every control is refused before any registry lookup, so nothing here needs the
 *     network and nothing is charged to a rate limit.
 *   - **Isolated Git controls.** The staged-commit pair uses a temporary repository and home.
 *     The PreToolUse inputs carry the negative-control session label.
 *   - **Honest failure.** A control that cannot be set up (git missing, no wrapper) reports
 *     `inconclusive` with the reason. It never reports a pass it did not observe.
 */

import { mkdtempSync, rmSync, writeFileSync, mkdirSync, existsSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { delimiter, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import type { GateProofLaunches } from "./gate-identity.js";
import type { GateProofCommand } from "./gate-proof-command.js";
import { generateKitWrapper, kitWrapperPath } from "./kit-wrapper.js";
import { controlEnvWriteGate, NEGATIVE_CONTROL_SESSION } from "./usage-prove-env.js";

export interface Control {
  name: string;
  /** What the floor is supposed to do. */
  expected: string;
  /** What it did. */
  observed: string;
  verdict: "refused" | "allowed" | "inconclusive";
  /** True only when the observed behaviour is the required one. */
  ok: boolean;
}

/** The kit entrypoint to exercise: this build, so the proof is about the installed code. */
function kitEntry(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "cli.js");
}

/** Executable and script used for the four PreToolUse controls. */
export function usageProofTarget(): GateProofCommand {
  return { nodePath: process.execPath, cliPath: kitEntry() };
}

function launchEnvironment(
  env: NodeJS.ProcessEnv,
  pathPrefix: string | undefined,
): NodeJS.ProcessEnv {
  if (!pathPrefix) return env;
  const key =
    process.platform === "win32"
      ? (Object.keys(env).find((name) => name.toUpperCase() === "PATH") ?? "PATH")
      : "PATH";
  return { ...env, [key]: pathPrefix + delimiter + (env[key] ?? "") };
}

function run(
  args: string[],
  opts: { cwd?: string; input?: string; env?: NodeJS.ProcessEnv; launch?: GateProofCommand } = {},
): { code: number; out: string; stdout: string } {
  const launch = opts.launch ?? usageProofTarget();
  const env = launchEnvironment(opts.env ?? process.env, launch.pathPrefix);
  const r = spawnSync(launch.nodePath, [launch.cliPath, ...args], {
    cwd: opts.cwd,
    input: opts.input,
    encoding: "utf-8",
    env: { ...env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_AUDIT_ANCHOR: "0" },
    timeout: 60_000,
  });
  // stdout is kept separate: node prints an experimental-feature warning on stderr, and a
  // concatenated stream is not parseable JSON — which is exactly how the determinism control
  // first reported "inconclusive" against a check run that had worked perfectly.
  return { code: r.status ?? 1, out: (r.stdout ?? "") + (r.stderr ?? ""), stdout: r.stdout ?? "" };
}

/**
 * Control 1 — the install gate refuses a command it cannot reduce to a triage target.
 *
 * `$PM install evil`: argv0 is an unresolvable variable, so kit cannot know what would run. The
 * required behaviour is exit 2 (the PreToolUse deny contract), refused before any network call.
 */
export function controlUnverifiableInstall(runGate: typeof run = run): Control {
  const payload = JSON.stringify({
    session_id: NEGATIVE_CONTROL_SESSION,
    tool_name: "Bash",
    tool_input: { command: "$PM install some-package-that-must-not-install" },
  });
  const r = runGate(["gate-bash"], { input: payload });
  const refused = r.code === 2 && /BLOCKED/.test(r.out);
  return {
    name: "install gate refuses an unverifiable install",
    expected: "exit 2, BLOCKED — argv0 is a variable, so what runs cannot be verified",
    observed: refused ? `exit ${r.code}, blocked` : `exit ${r.code}, NOT blocked`,
    verdict: refused ? "refused" : "allowed",
    ok: refused,
  };
}

/**
 * Control 2 — the install gate lets a harmless command through.
 *
 * A gate that refuses everything is not a gate, it is an outage. The pair (refuse / allow) is
 * what makes the first control mean anything.
 */
export function controlHarmlessCommandAllowed(runGate: typeof run = run): Control {
  const payload = JSON.stringify({
    session_id: NEGATIVE_CONTROL_SESSION,
    tool_name: "Bash",
    tool_input: { command: "git status --short" },
  });
  const r = runGate(["gate-bash"], { input: payload });
  return {
    name: "and allows a command that installs nothing",
    expected: "exit 0 — no in-scope package install detected",
    observed: `exit ${r.code}`,
    verdict: r.code === 0 ? "allowed" : "refused",
    ok: r.code === 0,
  };
}

/**
 * Keep the runner's executable search and Windows system paths, but isolate Git config and home
 * before either Git or the Kit hook installer starts.
 */
function gitControlEnvironment(home: string): NodeJS.ProcessEnv {
  const host = Object.fromEntries(
    Object.entries(process.env).filter(([key]) =>
      /^(?:PATH|PATHEXT|SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC)$/i.test(key),
    ),
  );
  return {
    ...host,
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, ".config"),
    APPDATA: join(home, "appdata"),
    LOCALAPPDATA: join(home, "localappdata"),
    GIT_CONFIG_GLOBAL: join(home, ".gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_COUNT: "0",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_ALLOW_PROTOCOL: "",
    GIT_TERMINAL_PROMPT: "0",
    KIT_NO_DOWNLOAD: "1",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_WRAPPER_ALLOW_DEV: "1",
  };
}

function fixtureWrapperMatches(home: string): boolean {
  const path = kitWrapperPath(home);
  const expected = generateKitWrapper({
    nodePath: process.execPath,
    cliPath: kitEntry(),
    npmGlobalBin: join(home, ".npm-global", "bin"),
  });
  return readFileSync(path, "utf8") === expected;
}

function fixtureShellPathsSupported(home: string): boolean {
  // Git hooks use the bare wrapper path. Its generated exec line double-quotes Node and Kit.
  if (!/^[\p{L}\p{N}_./:\\@%+,=-]+$/u.test(kitWrapperPath(home))) return false;
  return [process.execPath, kitEntry()].every((path) => !/["$`\r\n]|\\\\|\\$/.test(path));
}

const STAGED_CONTROL = "pre-commit refuses a staged credential";
type FixtureGit = (...args: string[]) => { code: number | null; stdout: string; out: string };

function inconclusiveGitControl(why: string): Control[] {
  return [
    {
      name: STAGED_CONTROL,
      expected: "the commit is blocked",
      observed: `inconclusive: ${why}`,
      verdict: "inconclusive",
      ok: false,
    },
  ];
}

function stagedCredentialControl(git: FixtureGit, cwd: string): Control | undefined {
  // The committed scanner recognizes this generated test key shape.
  writeFileSync(join(cwd, "leak.ts"), `const k = "sk_test_${"A".repeat(20)}";\n`);
  if (git("add", "--", "leak.ts").code !== 0) return undefined;
  const blocked = git("commit", "-m", "must be blocked");
  const refused =
    blocked.code === 1 &&
    blocked.out.includes("kit secret-scan blocked the commit") &&
    git("rev-parse", "--verify", "--quiet", "HEAD").code === 1;
  return {
    name: STAGED_CONTROL,
    expected: "commit refused, nothing in history",
    observed: refused ? "refused, 0 commits" : `refusal not confirmed (exit ${blocked.code})`,
    verdict: refused ? "refused" : "allowed",
    ok: refused,
  };
}

function stagedCleanControl(git: FixtureGit, cwd: string): Control | undefined {
  // A clean commit must still pass, or the hook is just breakage.
  if (git("rm", "-q", "--cached", "--", "leak.ts").code !== 0) return undefined;
  rmSync(join(cwd, "leak.ts"), { force: true });
  writeFileSync(join(cwd, "ok.ts"), "export const x = 1;\n");
  if (git("add", "--", "ok.ts").code !== 0) return undefined;
  const clean = git("commit", "-m", "clean");
  const after = git("rev-list", "--count", "HEAD");
  const allowed = clean.code === 0 && after.code === 0 && after.stdout.trim() === "1";
  return {
    name: "and lets a clean commit through",
    expected: "commit succeeds",
    observed: allowed ? "committed (1)" : `clean commit control not confirmed (exit ${clean.code})`,
    verdict: allowed ? "allowed" : "refused",
    ok: allowed,
  };
}

/**
 * Control 3 — the pre-commit hook refuses a staged credential, in a throwaway repo.
 *
 * The strongest control available offline: kit installs its own hook into a temp git repo, a fake
 * Stripe test key is staged, and the commit must fail. Then a clean commit must succeed — same
 * pairing as above.
 */
function controlSecretScanBlocksCommit(): Control[] {
  let dir: string | null = null;
  try {
    dir = mkdtempSync(join(tmpdir(), "kit-prove-"));
    const home = join(dir, "home");
    const cwd = join(dir, "repo");
    if (!fixtureShellPathsSupported(home))
      return inconclusiveGitControl("the fixture path cannot be quoted");
    mkdirSync(home);
    mkdirSync(cwd);
    const env = gitControlEnvironment(home);
    const git = (...args: string[]) => {
      const r = spawnSync("git", args, { cwd, env, encoding: "utf8", timeout: 60_000 });
      return { code: r.status, stdout: r.stdout ?? "", out: (r.stdout ?? "") + (r.stderr ?? "") };
    };
    if (git("init", "-q", "--template=").code !== 0)
      return inconclusiveGitControl("git init failed");
    for (const [key, value] of [
      ["user.email", "prove@kit.local"],
      ["user.name", "kit prove"],
      ["core.hooksPath", ".git/hooks"],
    ]) {
      if (git("config", "--local", key, value).code !== 0)
        return inconclusiveGitControl("git config failed");
    }
    writeFileSync(join(cwd, ".kit.toml"), '[tools]\nnode = "22"\n');

    const install = run(["hooks", "add", "secret-scan", "--non-interactive"], { cwd, env });
    if (install.code !== 0) return inconclusiveGitControl("could not install the hook");
    if (!fixtureWrapperMatches(home))
      return inconclusiveGitControl("the hook wrapper did not match this Kit");
    const first = stagedCredentialControl(git, cwd);
    if (!first) return inconclusiveGitControl("could not stage the credential control");
    const second = stagedCleanControl(git, cwd);
    if (!second) return inconclusiveGitControl("could not stage the clean control");
    if (!fixtureWrapperMatches(home))
      return inconclusiveGitControl("the hook wrapper changed during the controls");
    return [first, second];
  } catch {
    return inconclusiveGitControl("could not create or read the Git control fixture");
  } finally {
    if (dir) rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
  }
}

/**
 * Control 4 — the same input produces the same verdict.
 *
 * Determinism is the reliability claim, so it gets measured rather than asserted: run the
 * security dimension twice and compare the (name → status) sets. An LLM asked "is this safe?"
 * cannot pass this control by construction.
 */
function controlDeterminism(cwd: string): Control {
  const verdicts = (): Map<string, string> | null => {
    const r = run(["check", "--category", "security", "--json"], { cwd });
    try {
      const parsed = JSON.parse(r.stdout.slice(r.stdout.indexOf("{"))) as Record<string, unknown>;
      for (const value of Object.values(parsed)) {
        if (!Array.isArray(value) || value.length === 0) continue;
        const first = value[0] as Record<string, unknown>;
        if (typeof first?.status !== "string") continue;
        return new Map(
          (value as Array<Record<string, unknown>>).map((c) => [
            `${String(c.category)}/${String(c.name)}`,
            String(c.status),
          ]),
        );
      }
    } catch {
      return null;
    }
    return null;
  };

  const a = verdicts();
  const b = a ? verdicts() : null;
  if (!a || !b) {
    return {
      name: "two runs, one verdict set",
      expected: "identical verdicts",
      observed: "inconclusive: could not read a check run",
      verdict: "inconclusive",
      ok: false,
    };
  }
  const same = a.size === b.size && [...a.entries()].every(([k, v]) => b.get(k) === v);
  return {
    name: "two runs, one verdict set",
    expected: `identical verdicts across ${a.size} checks`,
    observed: same ? `identical (${a.size} checks)` : "DIFFERED between runs",
    verdict: same ? "refused" : "allowed", // "refused" == the required outcome held
    ok: same,
  };
}

export interface ProofResult {
  controls: Control[];
  ok: boolean;
  /** Set when the wrapper the hooks resolve through is missing — proof would be meaningless. */
  note?: string;
}

/**
 * Run every control. `deep` adds the determinism control, which spawns two real check runs and
 * therefore costs seconds — opt-in so the default proof stays fast.
 */
export function proveFloor(
  cwd: string = process.cwd(),
  opts: { deep?: boolean; launches?: GateProofLaunches } = {},
): ProofResult {
  const runGate: typeof run = (args, options) => {
    const gate = args[0];
    const launch = gate === "gate-bash" || gate === "gate-env" ? opts.launches?.[gate] : undefined;
    return run(args, { ...options, cwd, launch });
  };
  const controls: Control[] = [
    controlUnverifiableInstall(runGate),
    controlHarmlessCommandAllowed(runGate),
    ...controlEnvWriteGate(runGate),
    ...controlSecretScanBlocksCommit(),
  ];
  if (opts.deep) controls.push(controlDeterminism(cwd));

  return {
    controls,
    ok: controls.every((c) => c.ok),
    note: existsSync(join(process.env.HOME ?? "", ".kit", "bin", "kit"))
      ? undefined
      : "no ~/.kit/bin/kit wrapper — hooks on this machine resolve differently than these controls",
  };
}

/** Used by the test to build a temp repo without duplicating the setup. */
export function scratchRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-prove-fixture-"));
  mkdirSync(join(dir, ".kit"), { recursive: true });
  return dir;
}
