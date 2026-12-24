/**
 * Mobile store submissions and production over-the-air updates: publishing, for `gate-bash`
 * (ADR-0012 class 4; the owner's decision of 2026-12-21).
 *
 * kit-research `efh-masters-anchor-vs-kit` measured `eas submit`, `eas build --auto-submit`,
 * `eas update --branch production`, `fastlane deliver` and `xcrun altool --upload-app` passing with
 * exit 0, while `npm publish` and `vercel --prod` were refused.
 *
 * Refused, each flag as the tool's own documentation gives it:
 *   - `eas submit`, its alias `eas build:submit`, `eas submit:retry`, and `eas build` with
 *     `--auto-submit`, `-s` or `--auto-submit-with-profile` (the eas-cli 28.5.0 README);
 *   - `eas update`, `update:republish` and `update:roll-back-to-embedded` when the branch or channel
 *     they publish to is a production one, or when the command does not name it (`--auto` takes the
 *     git branch, which this text does not show);
 *   - `fastlane deliver|supply` and `fastlane pilot upload|distribute`, under their action names
 *     (`upload_to_app_store`, `upload_to_play_store`, `upload_to_testflight`) and through
 *     `fastlane run` (fastlane's `tools.rb` and each tool's `commands_generator.rb`);
 *   - `altool --upload-app|--upload-package` (altool(1)) and `iTMSTransporter -m upload` (Apple's
 *     Transporter User Guide), called directly or through `xcrun`.
 *
 * Passing on purpose: a build without a submission, an update to a named preview branch, the
 * tools' own validate-only modes (`--verify_only`, `--validate_only`, `--validate-app`,
 * `-m verify`), reads, and `--help`.
 *
 * Not covered: a lane the project defines (`fastlane ios release`; the `Fastfile` is not read),
 * `eas workflow:run`, `eas update:rollback|edit`, `eas channel:edit|rollout`, `eas metadata:push`,
 * `eas deploy`, `fastlane supply api`, altool's and Transporter's asset-pack uploads, a production branch under a name not in `PRODUCTION_TARGETS`, and a script in
 * `package.json` that wraps one of these.
 *
 * Read without execution. Pure.
 */
import type { DeployHit } from "./install-gate-deploys.js";
import { flagValue, hasFlag } from "./utils/flags.js";

const SUBMISSION = "app store submission";

/** A submission can still be stopped in review, so its refusal does not say it is final. */
function submission(named: string): DeployHit {
  return {
    kind: SUBMISSION,
    named,
    reason:
      `leaves the machine: ${SUBMISSION} (${named}). Ask the person to run it themselves; it ` +
      "hands a build to a store's review or its testers, and an agent does not publish (fail-closed)",
  };
}

const asksHelp = (args: string[]) => args.some((a) => a === "--help" || a === "-h");

/** Every value given to `--name`, as `--name value` or `--name=value`. */
function valuesOf(args: string[], ...names: string[]): string[] {
  return args.flatMap((a, i) => {
    const name = names.find((n) => a === n || a.startsWith(`${n}=`));
    if (name === undefined) return [];
    return [a === name ? (args[i + 1] ?? "") : a.slice(name.length + 1)];
  });
}

// ── eas ──────────────────────────────────────────────────────────────────────────────────────

/** Branch and channel names read as production. The project may use others, which kit cannot see. */
const PRODUCTION_TARGETS = new Set(["main", "master", "production", "prod"]);
/** A value the shell fills in later (`$BRANCH`, a substitution, `%BRANCH%`) names no target here. */
const UNREAD = /^$|[$`%]/;

/** `-s`, alone or in a cluster of `eas build`'s flags before one that takes a value (`-e -m -p`). */
const autoSubmits = (a: string) =>
  a === "--auto-submit" ||
  a === "--auto-submit-with-profile" ||
  a.startsWith("--auto-submit-with-profile=") ||
  /^-[^-emp]*s/.test(a);

/** An over-the-air update, by the branch or channel it publishes to. */
function easUpdate(sub: string, args: string[]): DeployHit | null {
  const destination = valuesOf(args, "--destination-branch", "--destination-channel");
  const targets = destination.length > 0 ? destination : valuesOf(args, "--branch", "--channel");
  const production = targets.find((t) => PRODUCTION_TARGETS.has(t.toLowerCase()));
  if (production) {
    return { kind: "production deploy", named: `eas ${sub} to ${production}` };
  }
  if (targets.length > 0 && !targets.some((t) => UNREAD.test(t))) return null;
  return {
    kind: "production deploy",
    named: `eas ${sub} that names no branch or channel; a preview is named with --branch <name>`,
  };
}

const EAS_SUBMITS = new Set(["submit", "submit:retry", "build:submit"]);
const EAS_UPDATES = new Set(["update", "update:republish", "update:roll-back-to-embedded"]);

function eas(args: string[]): DeployHit | null {
  // `npx --package eas-cli eas submit`: the runner's own words come first.
  const rest = /^eas(-cli)?(@.*)?$/.test(args[0] ?? "") ? args.slice(1) : args;
  const sub = rest.find((a) => !a.startsWith("-")) ?? "";
  if (asksHelp(rest)) return null;
  if (EAS_SUBMITS.has(sub)) return submission(`eas ${sub}`);
  if (sub === "build") return rest.some(autoSubmits) ? submission("eas build --auto-submit") : null;
  return EAS_UPDATES.has(sub) ? easUpdate(sub, rest) : null;
}

// ── fastlane ─────────────────────────────────────────────────────────────────────────────────

/** The upload tools, by command name and by action name (`fastlane run <action>`). */
const FASTLANE_TOOLS = new Map<string, "deliver" | "pilot" | "supply">([
  ["deliver", "deliver"],
  ["upload_to_app_store", "deliver"],
  ["appstore", "deliver"],
  ["pilot", "pilot"],
  ["upload_to_testflight", "pilot"],
  ["testflight", "pilot"],
  ["supply", "supply"],
  ["upload_to_play_store", "supply"],
]);
/** Each tool's subcommands that send nothing to the store. */
const FASTLANE_READS = {
  deliver: /^(init|generate_summary|download_(screenshots|metadata|app_clip_header_images))$/,
  pilot: /^(builds|add|list|find|remove|export|import|help)$/,
  supply: /^(init|api)$/,
};
/** The option with which each tool only validates; pilot has none. */
const FASTLANE_VALIDATES = { deliver: "verify_only", supply: "validate_only", pilot: "" };
const TRUE = /^(true|yes|1)$/i;

/** `--verify_only`, `--verify_only true` or, for `fastlane run`, `verify_only:true`. */
function validatesOnly(option: string, args: string[]): boolean {
  if (!option) return false;
  const values = valuesOf(args, `--${option}`);
  const next = values.at(-1);
  if (next !== undefined) return next === "" || next.startsWith("-") || TRUE.test(next);
  return args.some((a) => a.startsWith(`${option}:`) && TRUE.test(a.slice(option.length + 1)));
}

/** The words after `fastlane`. `--env <name>` may stand anywhere: its value is not a tool's name. */
function fastlaneWords(args: string[]): string[] {
  const words = args.filter((a) => !a.startsWith("-"));
  const env = hasFlag(args, "--env") ? words.indexOf(flagValue(args, "--env") ?? "") : -1;
  return words.filter((_, i) => i !== env);
}

function fastlane(args: string[]): DeployHit | null {
  const words = fastlaneWords(args);
  const run = words[0] === "run";
  const [name = "", sub = ""] = run ? [words[1]] : words;
  const tool = FASTLANE_TOOLS.get(name.toLowerCase());
  if (!tool || asksHelp(args) || validatesOnly(FASTLANE_VALIDATES[tool], args)) return null;
  // `fastlane pilot` alone prints its help.
  if (FASTLANE_READS[tool].test(sub) || (words.length === 1 && name === "pilot")) return null;
  const verb = /^(run|submit_build|upload|distribute)$/.test(sub) ? sub : "";
  return submission(["fastlane", run ? "run" : "", name, verb].filter(Boolean).join(" "));
}

// ── Apple's upload tools ─────────────────────────────────────────────────────────────────────

function altool(args: string[]): DeployHit | null {
  const upload = args.find((a) => /^--upload-(app|package)(=|$)/.test(a));
  return upload && !asksHelp(args) ? submission(`altool ${upload.split("=")[0]}`) : null;
}

function transporter(args: string[]): DeployHit | null {
  return valuesOf(args, "-m").includes("upload") ? submission("iTMSTransporter -m upload") : null;
}

/** The store tools by command name, each with the check of its arguments. */
export const STORES: ReadonlyArray<[string, (args: string[]) => DeployHit | null]> = [
  ["eas", eas],
  ["eas-cli", eas],
  ["fastlane", fastlane],
  ["altool", altool],
  ["itmstransporter", transporter],
  ["itmstransporter.cmd", transporter],
];

const XCRUN_VALUES = /^--?(sdk|toolchain)$/;

/**
 * The command `bundle exec` or `xcrun` runs, or null: `bundle exec fastlane deliver` runs
 * `fastlane deliver`, and `xcrun --sdk macosx altool …` runs `altool …`.
 */
export function carriedCommand(head: string, args: string[]): string[] | null {
  let rest = args;
  if (head === "bundle" || head === "bundler") {
    if (args[0] !== "exec") return null;
    rest = args.slice(1);
  } else if (head !== "xcrun") return null;
  let i = 0;
  while (i < rest.length && rest[i]!.startsWith("-")) i += XCRUN_VALUES.test(rest[i]!) ? 2 : 1;
  return i < rest.length ? rest.slice(i) : null;
}

/** The commands `carriedCommand` reads through. */
export const CARRIERS = new Set(["bundle", "bundler", "xcrun"]);
