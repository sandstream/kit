/**
 * `kit check`: an app with sign-in, routes where it matters who asks, and no test that anyone is
 * refused (kit-research `semgrep-realvuln-measured-vs-kit`; the owner approved it 2026-12-25). Three
 * code scanners found 0 of 1,151 known access-control faults in 202 applications, so the missing
 * test is the finding: `kit monkey-test` signs in as two roles and asks for each other's pages.
 *
 * Low, and only when all three hold:
 *   - the route inventory has a route with an id in its path, or an admin route;
 *   - the app has signed-in users, by the same signals `kit monkey-test` requires roles on;
 *   - nothing tests a refusal: no reviewed role matrix with roles, and no test file that expects
 *     401, 403 or the words for them.
 * No row when it does not apply. A refusal test found is not proof that every route is covered. Not
 * seen: apps outside the route inventory (`kit security routes` lists what it reads: JavaScript and
 * TypeScript frameworks), and a test that checks a redirect to the sign-in page only.
 */
import { join } from "node:path";

import { MONKEY_ROLE_MATRIX_PATH, monkeyRequirementsFrom } from "./monkey-test-requirements.js";
import type { MonkeyPackageJson } from "./monkey-test-contract.js";
import {
  allMonkeyDependencies,
  detectPaymentProviders,
  readMonkeyJson,
  scanMonkeySources,
} from "./monkey-test-scan.js";
import { buildRouteInventory } from "./route-inventory.js";
import { TEST_PATH } from "./scope.js";
import type { SecurityCheckResult } from "./security-types.js";
import { sanitizeDisplayText } from "./display-text.js";

const REFUSAL = /\b40[13]\b|\b(?:forbidden|unauthori[sz]ed|permission denied|access denied)\b/i;

/** The first test file that expects a refusal. */
export function refusalTest(files: Readonly<Record<string, string>>): string | undefined {
  return Object.keys(files)
    .sort()
    .find((path) => /\.\w+$/.test(path) && TEST_PATH.test(path) && REFUSAL.test(files[path]!));
}

async function reviewedRoles(root: string): Promise<boolean> {
  const matrix = await readMonkeyJson<{ configured?: unknown; roles?: unknown }>(
    join(root, MONKEY_ROLE_MATRIX_PATH),
  );
  return matrix?.configured === true && Array.isArray(matrix.roles) && matrix.roles.length > 1;
}

const NAME = "access-control tests";

export async function checkRoleTests(root: string): Promise<SecurityCheckResult[]> {
  const inventory = buildRouteInventory(root);
  const routes = inventory.routes.filter((r) =>
    r.classes.some((c) => c === "id-param" || c === "admin"),
  );
  if (routes.length === 0) return [];
  const deps = allMonkeyDependencies(
    await readMonkeyJson<MonkeyPackageJson>(join(root, "package.json")),
  );
  const { files, runtimeFiles } = await scanMonkeySources(root);
  const { roles } = await monkeyRequirementsFrom({
    root,
    deps,
    runtimeFiles,
    providers: detectPaymentProviders(deps, runtimeFiles),
    routeInventory: inventory,
  });
  if (!roles.required) return [];
  const row = { category: "exposure", name: NAME } as const;
  if (await reviewedRoles(root))
    return [{ ...row, status: "pass", detail: `roles are declared in ${MONKEY_ROLE_MATRIX_PATH}` }];
  const test = refusalTest(files);
  if (test) {
    const detail = `${sanitizeDisplayText(test)} expects a refusal; whether every route is covered is not known`;
    return [{ ...row, status: "pass", detail }];
  }
  const example = sanitizeDisplayText(`${routes[0]!.method} ${routes[0]!.path}`);
  return [
    {
      ...row,
      status: "warn",
      severity: "low",
      detail:
        `${routes.length} route(s) with an id or for admins, such as ${example}, and signed-in users ` +
        `(${sanitizeDisplayText(roles.reason)}), but no test that anyone is refused. Code scanners do not find this kind of fault`,
      suggestion: "kit monkey-test init, then describe two roles and what each may not open",
    },
  ];
}
