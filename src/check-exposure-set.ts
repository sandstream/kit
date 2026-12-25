/**
 * The project-level exposure checks that run together: client env names, built bundle, anonymous
 * and signed-in database access, Firebase security rules, Supabase sign-in codes, and the
 * project's own command rules.
 */

import type { kitConfig } from "./config.js";
import type { SecurityCheckResult } from "./security-types.js";
import { declaredSecretSources } from "./config-secret-sources.js";

export async function checkExposureSet(
  root: string,
  governed: kitConfig | null,
): Promise<SecurityCheckResult[]> {
  const { checkClientExposedNames, checkBuiltBundleSecrets } =
    await import("./check-client-exposure.js");
  const { checkDatabaseAccess } = await import("./check-anon-access.js");
  const { checkFirebaseRules } = await import("./check-firebase-rules.js");
  const { checkSupabaseSignInCodes } = await import("./check-supabase-otp.js");
  const codes = await checkSupabaseSignInCodes(root);
  const { checkRefusalRules } = await import("./project-command-rules.js");
  const rules = checkRefusalRules(governed?.policy?.refuse_commands);
  const clientAllow: Record<string, string> = governed?.scan?.client_exposed_allow ?? {};
  return [
    await checkClientExposedNames(root, clientAllow, declaredSecretSources(governed, root)),
    await checkBuiltBundleSecrets(root),
    ...(await checkDatabaseAccess(root)),
    await checkFirebaseRules(root),
    ...(codes ? [codes] : []),
    ...(rules ? [rules] : []),
  ];
}
