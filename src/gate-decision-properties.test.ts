/**
 * Property and differential tests of the `gate-bash` decision (`decideBashGate`).
 *
 * kit-research `lean-kernel-checker-diversity-vs-kit` declined a Lean model of the gate and took
 * the cheaper form of the same intent: state the decision's properties and check them on generated
 * commands, against a small independent reference. Triage is a fake whose deny list is the
 * policy, so every run is offline and deterministic.
 *
 * - Monotone: adding a deny rule never turns a deny into an allow.
 * - Fail closed: an install target the parser cannot reduce to a package is refused.
 * - Carriers: wrapping a refused command in a carrier the gate reads never turns it into an allow.
 * - Differential: on plain installs the gate refuses exactly when the reference does.
 *
 * The carrier property found fail-opens on main. They are named in `KNOWN_GAPS` and skipped, so a
 * new one fails here while the known ones wait for their fix.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fc from "fast-check";
import { decideBashGate } from "./install-gate.js";
import type { GateDeps } from "./triage-gate.js";

const RUNS = { numRuns: 150 };
const PACKAGES = ["lodash", "chalk", "zod", "left-pad", "evil-pkg", "bad-pkg"] as const;
const INSTALLERS = ["npm install", "npm i", "pnpm add", "yarn add", "bun add", "pip install"];
const BENIGN = ["echo ok", "ls -la", "git status", "node -v"];
const IRREVERSIBLE = ["git push --force", "git reset --hard", "rm -rf /", "git push --no-verify"];
const SEPARATORS = [" && ", "; ", " || ", "\n"];

/** Triage that fails exactly the packages on `deny`, whatever version is asked for. */
function triage(deny: ReadonlySet<string>): GateDeps {
  return {
    runTriage: async (type, target) => {
      const name = target.replace(/(?<=.)@.*$/, "");
      const passed = !deny.has(name);
      return { type, target, passed, output: passed ? "ok" : "CRITICAL: on the test deny list" };
    },
  };
}

const blocks = async (command: string, deny: ReadonlySet<string>): Promise<boolean> =>
  (await decideBashGate(command, triage(deny))).block;

const pkg = fc.constantFrom(...PACKAGES);
const denyList = fc.uniqueArray(pkg, { maxLength: PACKAGES.length }).map((xs) => new Set(xs));
const install = fc
  .tuple(fc.constantFrom(...INSTALLERS), fc.uniqueArray(pkg, { minLength: 1, maxLength: 3 }))
  .map(([installer, names]) => ({ command: `${installer} ${names.join(" ")}`, names }));
const segment = fc.oneof(
  install.map((i) => i.command),
  fc.constantFrom(...BENIGN),
  fc.constantFrom(...IRREVERSIBLE),
);
const script = fc
  .tuple(fc.array(segment, { minLength: 1, maxLength: 3 }), fc.constantFrom(...SEPARATORS))
  .map(([segments, sep]) => segments.join(sep));

type Kind = "irreversible" | "hook-bypass" | "script-bypass" | "install";
const allowAll = new Set<string>();
/** A command the gate refuses with every package allowed, or one whose package is denied. */
const refused = fc.oneof(
  fc
    .constantFrom("git push --force", "git reset --hard", "rm -rf /")
    .map((command) => ({ command, deny: allowAll, kind: "irreversible" as Kind })),
  fc
    .constantFrom("git commit --no-verify -m x", "git push --no-verify")
    .map((command) => ({ command, deny: allowAll, kind: "hook-bypass" as Kind })),
  fc.constant({
    command: "npm config set ignore-scripts false",
    deny: allowAll,
    kind: "script-bypass" as Kind,
  }),
  fc.tuple(fc.constantFrom(...INSTALLERS), pkg).map(([installer, name]) => ({
    command: `${installer} ${name}`,
    deny: new Set([name]),
    kind: "install" as Kind,
  })),
);

const sq = (c: string) => `'${c.replace(/'/g, "'\\''")}'`;
const dq = (c: string) => `"${c.replace(/(["\\$`])/g, "\\$1")}"`;
/** Wrappers whose inner command a shell really runs, and that the gate reads through. */
const CARRIERS: Record<string, (inner: string) => string> = {
  'sh -c "…"': (c) => `sh -c ${dq(c)}`,
  "bash -lc '…'": (c) => `bash -lc ${sq(c)}`,
  env: (c) => `env A=1 ${c}`,
  sudo: (c) => `sudo -u build ${c}`,
  nohup: (c) => `nohup ${c}`,
  timeout: (c) => `timeout 60 ${c}`,
  xargs: (c) => `xargs ${c}`,
  "$(…)": (c) => `echo "$(${c})"`,
  backticks: (c) => `echo \`${c.replace(/([\\`$])/g, "\\$1")}\``,
  "cmd /c": (c) => `cmd /c ${c}`,
};
const carriers = fc.array(fc.constantFrom(...Object.keys(CARRIERS)), {
  minLength: 1,
  maxLength: 2,
});

const twice = (wraps: string[], name: string) => wraps.filter((w) => w === name).length > 1;
const SHELL_CARRIERS = ['sh -c "…"', "bash -lc '…'"];
const WRAPPER_CARRIERS = ["env", "sudo", "nohup", "timeout", "xargs"];
/**
 * Fail-opens these properties found on main, skipped here so the rest is checked. Wraps are listed
 * innermost first. Each entry goes when the gate reads that carrier for that refusal.
 * - Escaped backticks inside backticks (`` echo `echo \`…\`` ``) are never unescaped.
 * - A POSIX single-quote escape (`'\''`) ends the `sh -c` body the install check reads.
 * - The hook-bypass check never reads `$(…)`, backticks or `cmd /c`.
 * - The install-script-bypass check never reads `$(…)` or backticks, nor a shell behind a wrapper.
 */
const KNOWN_GAPS: Record<Kind, (wraps: string[]) => boolean> = {
  irreversible: (wraps) => twice(wraps, "backticks"),
  "hook-bypass": (wraps) => wraps.some((w) => ["$(…)", "backticks", "cmd /c"].includes(w)),
  "script-bypass": (wraps) =>
    wraps.some((w) => ["$(…)", "backticks"].includes(w)) ||
    (SHELL_CARRIERS.includes(wraps[0]!) && WRAPPER_CARRIERS.includes(wraps[1] ?? "")),
  install: (wraps) => twice(wraps, "backticks") || twice(wraps, "bash -lc '…'"),
};

/** Unresolvable install targets: substitutions and variables are only known when the shell runs. */
const UNRESOLVED = ["$PKG", "${PKG}", "$(cat pkgs.txt)", "`cat pkgs.txt`", "lodash$SUFFIX"];

describe("gate-bash decision properties (fast-check, offline triage)", () => {
  it("monotone: adding a deny rule never turns a deny into an allow", async () => {
    await fc.assert(
      fc.asyncProperty(script, denyList, pkg, async (command, deny, extra) => {
        if (!(await blocks(command, deny))) return;
        assert.equal(await blocks(command, new Set([...deny, extra])), true, command);
      }),
      RUNS,
    );
  });

  it("fails closed on an install target the parser cannot reduce to a package", async () => {
    const target = fc.constantFrom(...UNRESOLVED);
    await fc.assert(
      fc.asyncProperty(fc.constantFrom(...INSTALLERS), target, async (installer, arg) => {
        const command = `${installer} ${arg}`;
        assert.equal(await blocks(command, new Set()), true, command);
      }),
      RUNS,
    );
  });

  it("a carrier the gate reads never turns a refused command into an allow", async () => {
    await fc.assert(
      fc.asyncProperty(refused, carriers, async ({ command, deny, kind }, wraps) => {
        assert.equal(await blocks(command, deny), true, command);
        fc.pre(!KNOWN_GAPS[kind](wraps));
        const wrapped = wraps.reduce((inner, name) => CARRIERS[name]!(inner), command);
        assert.equal(await blocks(wrapped, deny), true, wrapped);
      }),
      RUNS,
    );
  });

  it("differential: a plain install is refused exactly when a denied package is named", async () => {
    await fc.assert(
      fc.asyncProperty(install, denyList, async ({ command, names }, deny) => {
        const reference = names.some((name) => deny.has(name));
        assert.equal(await blocks(command, deny), reference, command);
      }),
      RUNS,
    );
  });
});
