/** The part of the generated Playwright spec that runs a project's own rules (`monkey-test-rules.ts`). */
import { probeProjectRule, PROJECT_RULES_FILE, validateProjectRules } from "./monkey-test-rules.js";

/** The two shared functions as spec source. */
export function projectRulesSource(): string {
  return `type ProjectRule = { id: string; selector: string; text?: string; forbid?: string; plant: string; roles?: string[]; flow?: "crawl" | "money" };
const validateProjectRules: (value: unknown) => ProjectRule[] = ${validateProjectRules.toString()};
const probeProjectRule: (rule: ProjectRule) => { seen: number; broken: string[]; plantCaught: boolean } = ${probeProjectRule.toString()};
`;
}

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
