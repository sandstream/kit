/**
 * The project-level exposure checks that run together: client env names, built bundle, anonymous
 * and signed-in database access, Firebase security rules.
 */

import type { kitConfig } from "./config.js";
import type { SecurityCheckResult } from "./check-security.js";
import { declaredSecretSources } from "./config-secret-sources.js";

export async function checkExposureSet(
  root: string,
  governed: kitConfig | null,
): Promise<SecurityCheckResult[]> {
  const { checkClientExposedNames, checkBuiltBundleSecrets } =
    await import("./check-client-exposure.js");
  const { checkDatabaseAccess } = await import("./check-anon-access.js");
  const { checkFirebaseRules } = await import("./check-firebase-rules.js");
  const clientAllow: Record<string, string> = governed?.scan?.client_exposed_allow ?? {};
  return [
    await checkClientExposedNames(root, clientAllow, declaredSecretSources(governed, root)),
    await checkBuiltBundleSecrets(root),
    ...(await checkDatabaseAccess(root)),
    await checkFirebaseRules(root),
  ];
}
