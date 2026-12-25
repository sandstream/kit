/**
 * A project's own rules for `kit monkey-test` on the web: text that must hold on every page the crawl
 * opens and after every step of the money flow (kit-research `agentic-testbench-vs-kit`, D2 and D3).
 *
 * `.kit/monkey-test/rules.json`, optional: `{ "rules": [{ "id", "selector", "text" | "forbid",
 * "plant", "roles"?, "flow"? }] }`. Every visible element the selector finds must match `text`, or must
 * not match `forbid`. `plant` is a text the rule has to reject: it is put into the page for the length
 * of one check, so a rule that cannot go red fails the run. A rule whose selector is never found also
 * fails: "never ran" is not "held".
 *
 * The functions below are copied into the generated Playwright spec by `toString()`, so each one uses
 * only its arguments and the globals it finds there. Not covered: a rule across two elements (a total
 * and its lines), text inside frames and shadow roots, and what the server stored.
 */
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { monkeyFinding, type MonkeyFinding } from "./monkey-test-contract.js";

export const PROJECT_RULES_FILE = ".kit/monkey-test/rules.json";
const SPEC_FILE = "tests/monkey/monkey.spec.ts";

interface ProjectRule {
  id: string;
  selector: string;
  /** A regular expression every match must fit, or one that none may fit. Exactly one is set. */
  text?: string;
  forbid?: string;
  /** A text this rule must reject. */
  plant: string;
  /** Role ids the rule is for; every crawled role when absent. */
  roles?: string[];
  /** `money`: only in the money flow, for what the crawl never shows. */
  flow?: "crawl" | "money";
}

interface RuleProbe {
  /** Visible elements the selector found. */
  seen: number;
  broken: string[];
  plantCaught: boolean;
}

/** What is wrong with one rule, or null. */
function projectRuleProblem(rule: Record<string, unknown>): string | null {
  const filled = (v: unknown): v is string => typeof v === "string" && v.trim() !== "";
  if (!filled(rule.id) || !filled(rule.selector)) return "needs an id and a selector";
  if (filled(rule.text) === filled(rule.forbid)) return "needs exactly one of text and forbid";
  if (typeof rule.plant !== "string") return "needs plant, a text the rule must reject";
  if (filled(rule.text) && /^\s*(?:body|html|:root|\*)\s*$/i.test(rule.selector))
    return "text needs a specific selector, not the whole page";
  if (!["crawl", "money", undefined].includes(rule.flow as string | undefined))
    return 'flow must be "crawl" or "money"';
  if (rule.roles !== undefined && !(Array.isArray(rule.roles) && rule.roles.every(filled)))
    return "roles must be a list of role ids";
  const matches = new RegExp(String(rule.text ?? rule.forbid)).test(rule.plant.trim());
  return matches === filled(rule.forbid)
    ? null
    : "the rule accepts its own plant, so it could never fail";
}

/** The rules in a parsed file. Throws with the rule's id or number and what is wrong. */
export function validateProjectRules(value: unknown): ProjectRule[] {
  const rules = (value as { rules?: unknown } | null)?.rules;
  if (!Array.isArray(rules) || rules.length === 0)
    throw new Error("rules must be a non-empty list");
  const ids = new Set<unknown>();
  rules.forEach((entry: unknown, i) => {
    const rule = (entry ?? {}) as Record<string, unknown>;
    const problem = ids.has(rule.id) ? "the id is used twice" : projectRuleProblem(rule);
    if (problem) throw new Error(`${rule.id || `rule ${i + 1}`}: ${problem}`);
    ids.add(rule.id);
  });
  return rules as ProjectRule[];
}

/**
 * Runs in the page: check every visible match, then plant the fault in the first one, check again, and
 * put the page back. All of it is one synchronous call, so the app never runs with the fault in place.
 */
function probeProjectRule(rule: ProjectRule): RuleProbe {
  const pattern = new RegExp(rule.text ?? rule.forbid ?? "");
  const nodes = Array.from(document.querySelectorAll<HTMLElement>(rule.selector)).filter(
    (node) => node.getClientRects().length > 0,
  );
  const field = (node: HTMLElement): HTMLInputElement | null =>
    node.matches("input,select,textarea") ? (node as HTMLInputElement) : null;
  const read = (node: HTMLElement): string => (field(node)?.value ?? node.innerText).trim();
  const breaks = (text: string): boolean => pattern.test(text) === (rule.forbid !== undefined);
  const broken = nodes.map(read).filter(breaks);
  const first = nodes[0];
  if (!first) return { seen: 0, broken, plantCaught: false };
  const input = field(first);
  let plantCaught: boolean;
  if (input) {
    const before = input.value;
    input.value = rule.plant;
    plantCaught = breaks(read(first));
    input.value = before;
  } else {
    const planted = document.createElement("span");
    planted.textContent = rule.plant;
    // A forbidden text is added; a required one replaces what stood there.
    const before = rule.forbid === undefined ? Array.from(first.childNodes) : null;
    if (before) first.replaceChildren(planted);
    else first.append(planted);
    plantCaught = breaks(read(first));
    if (before) first.replaceChildren(...before);
    else planted.remove();
  }
  return { seen: nodes.length, broken, plantCaught };
}

/** The file's text parsed, `null` when there is none. */
async function readRules(root: string): Promise<unknown> {
  const path = join(root, PROJECT_RULES_FILE);
  return existsSync(path) ? (JSON.parse(await readFile(path, "utf8")) as unknown) : null;
}

/** Check the rules file before anything runs: how many rules, or what stops the run. */
export async function projectRulesReady(
  root: string,
): Promise<{ count: number; finding: MonkeyFinding | null }> {
  const refuse = (title: string, repro: string, file: string, fix: string) => ({
    count: 0,
    finding: monkeyFinding({ severity: "critical", area: "runner", title, repro, file, fix }),
  });
  let count: number;
  try {
    const value = await readRules(root);
    if (value === null) return { count: 0, finding: null };
    count = validateProjectRules(value).length;
  } catch (error) {
    const why = error instanceof Error ? error.message : String(error);
    const fix = "Correct the rule; docs/MONKEY_TEST.md shows the format.";
    return refuse("Project rules invalid", why, PROJECT_RULES_FILE, fix);
  }
  const spec = await readFile(join(root, SPEC_FILE), "utf8").catch(() => "");
  if (spec.includes("probeProjectRule")) return { count, finding: null };
  return refuse(
    "Project rules would not be checked",
    `${SPEC_FILE} was generated before kit had project rules`,
    SPEC_FILE,
    "Run `kit monkey-test init --force` and commit the refreshed spec.",
  );
}

/** The two shared functions as spec source. */
export function projectRulesSource(): string {
  return `type ProjectRule = { id: string; selector: string; text?: string; forbid?: string; plant: string; roles?: string[]; flow?: "crawl" | "money" };
const projectRuleProblem: (rule: Record<string, unknown>) => string | null = ${projectRuleProblem.toString()};
const validateProjectRules: (value: unknown) => ProjectRule[] = ${validateProjectRules.toString()};
const probeProjectRule: (rule: ProjectRule) => { seen: number; broken: string[]; plantCaught: boolean } = ${probeProjectRule.toString()};
`;
}

/** The part of the generated spec that runs the rules. */
export const PROJECT_RULES_SPEC = `
const projectRulesFile = ${JSON.stringify(PROJECT_RULES_FILE)};
const allProjectRules = existsSync(projectRulesFile)
  ? validateProjectRules(JSON.parse(readFileSync(projectRulesFile, "utf-8")))
  : [];

// Checks the rules of one role after each step. A crawl rule is checked in the money flow too, but
// only the flow it is written for has to reach it.
function projectRuleTracker(role: string, flow: "crawl" | "money") {
  const mine = allProjectRules.filter(
    (rule) => (rule.roles ?? [role]).includes(role) && (flow === "money" || rule.flow !== "money"),
  );
  const pending = new Set(mine.filter((rule) => (rule.flow ?? "crawl") === flow).map((rule) => rule.id));
  const finding = (title: string, route: string, repro: string, fix: string): Finding => ({
    severity: "critical", area: "ux", title, role, route, repro, fix, file: projectRulesFile,
  });
  return {
    async check(page: Page, route: string): Promise<Finding[]> {
      const out: Finding[] = [];
      for (const rule of mine) {
        const probe = await page.evaluate(probeProjectRule, rule);
        if (probe.seen === 0) continue;
        pending.delete(rule.id);
        if (probe.broken.length > 0) {
          out.push(finding(\`Project rule broken: \${rule.id}\`, route,
            \`\${rule.selector}: \${JSON.stringify(probe.broken[0].slice(0, 160))}\`,
            "Fix the page, or correct the rule if it is wrong."));
        }
        if (!probe.plantCaught) {
          out.push(finding(\`Planted fault not found: \${rule.id}\`, route,
            \`\${rule.selector} with the text \${JSON.stringify(rule.plant)}\`,
            "The rule cannot go red on this page. Point the selector at the element that shows the text."));
        }
      }
      return out;
    },
    neverRan(): Finding[] {
      return [...pending].map((id) => finding(\`Project rule never ran: \${id}\`, "*",
        "No visited page had a visible element for its selector",
        'Correct the selector, name the roles that see it in "roles", or set "flow" to "money".'));
    },
  };
}
`;
