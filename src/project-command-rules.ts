/**
 * A project's own command rules in `.kit.toml [policy]`: `ask_commands` (a person is asked) and
 * `refuse_commands` (refused, with the project's own message).
 *
 *   [[policy.refuse_commands]]
 *   command = "terraform apply"
 *   message = "Open a pull request; the pipeline applies it."
 *   refused = ["terraform -chdir=prod apply"]
 *   allowed = ["terraform plan"]
 *
 * A refusal must bring its own evidence (owner decision 2026-12-25; kit-research
 * `sonnet-builder-flow-vs-kit`): at least one command it refuses and one it lets through. `kit check`
 * runs both through the matcher the gate uses, so a rule that has stopped working fails by itself.
 *
 * A rule matches a command whose program is the rule's first word and whose next words follow in order.
 * Options and their values may stand between them (`git -C sub push` is `git push`), and an option in
 * the rule may stand anywhere after. The command is read through the carriers the other refusals use:
 * `bash -c`, `sudo`, `xargs` and the rest (gate-bash-carriers.ts). A second non-option word is not
 * skipped, so `make test release` does not match `make release`.
 *
 * The rules only tighten: they run after kit's own refusals. `.kit.toml` is unsigned, so an agent that
 * can edit it can remove a rule; the change shows in the diff. Pure, except `checkRefusalRules`'s read.
 */
import { z } from "zod";
import { adminHostsShape } from "./gate-admin-hosts.js";
import { readThroughCarriers } from "./gate-bash-carriers.js";
import { bin } from "./install-gate-hooks.js";
import type { SecurityCheckResult } from "./security-types.js";

const text = z.string().trim().min(1);

/** The `[policy]` keys this module reads, for the config schema. */
export const projectCommandShape = {
  ...adminHostsShape,
  ask_commands: z.array(z.string()).optional(),
  refuse_commands: z
    .array(
      z.strictObject({
        command: text,
        message: text,
        refused: z.array(text).min(1),
        allowed: z.array(text).min(1),
      }),
    )
    .optional(),
};

export interface RefusalRule {
  command: string;
  message: string;
  /** Commands the rule must refuse. */
  refused: string[];
  /** Commands the rule must let through. */
  allowed: string[];
}

export interface ProjectCommandRules {
  admin_hosts?: string[];
  ask_commands?: string[];
  refuse_commands?: RefusalRule[];
}

/** Whether `args` hold the rule's words in order, with only options and their values between them. */
function holdsWords(args: readonly string[], words: readonly string[]): boolean {
  let next = 0;
  for (let i = 0; i < args.length && next < words.length; i++) {
    if (args[i] === words[next]) next++;
    else if (!args[i]!.startsWith("-") && !(args[i - 1] ?? "").startsWith("-")) return false;
  }
  return next === words.length;
}

/** Whether `command` runs what `rule` names, through any carrier. */
export function matchesCommandRule(command: string, rule: string): boolean {
  const [program = "", ...rest] = rule.trim().toLowerCase().split(/\s+/);
  if (!program) return false;
  const options = rest.filter((w) => w.startsWith("-"));
  const words = rest.filter((w) => !w.startsWith("-"));
  const found = readThroughCarriers(command, {
    isTarget: (word) => bin(word).toLowerCase() === program,
    read: (_head, raw) => {
      const args = raw.map((a) => a.toLowerCase());
      return holdsWords(args, words) && options.every((o) => args.includes(o)) ? true : null;
    },
  });
  return found === true;
}

/** The first of the project's refusals that matches, or null. */
export function projectRefusal(command: string, rules: readonly RefusalRule[]): RefusalRule | null {
  return rules.find((r) => matchesCommandRule(command, r.command)) ?? null;
}

/** Each case of a rule that does not come out as the rule says. */
function brokenCases(rule: RefusalRule): string[] {
  const hits = (c: string) => matchesCommandRule(c, rule.command);
  return [
    ...rule.refused.filter((c) => !hits(c)).map((c) => `"${c}" should be refused and is not`),
    ...rule.allowed.filter(hits).map((c) => `"${c}" should pass and is refused`),
  ].map((line) => `rule "${rule.command}": ${line}`);
}

/** The `kit check` row that runs every rule's cases; null when the project has no such rule. */
export function checkRefusalRules(
  rules: readonly RefusalRule[] | undefined,
): SecurityCheckResult | null {
  if (!rules?.length) return null;
  const base = { category: "exposure" as const, name: "project command rules" };
  const broken = rules.flatMap(brokenCases);
  if (broken.length > 0) {
    return {
      ...base,
      status: "fail",
      severity: "medium",
      detail: `.kit.toml [policy].refuse_commands: ${broken.join("; ")}`,
      suggestion: "correct the rule's command, or the case that no longer says what you mean",
    };
  }
  const cases = rules.reduce((n, r) => n + r.refused.length + r.allowed.length, 0);
  const detail = `${rules.length} rule(s) in [policy].refuse_commands, ${cases} case(s) as written`;
  return { ...base, status: "pass", detail };
}
