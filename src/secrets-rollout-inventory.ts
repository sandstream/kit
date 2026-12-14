import { buildVercelDeployTargets, type VercelDeployTarget } from "./check-deploy.js";
import { createHash } from "node:crypto";
import type { kitConfig, EnvOverride, SecretKeyConfig, SecretsConfig } from "./config.js";

export interface RolloutKey {
  environment: string;
  name: string;
  source: string;
  consumers: string[];
  sourceBinding?: string;
}

/** Separate the selectors so punctuation in a project label cannot alias another destination. */
function vercelConsumer(target: VercelDeployTarget): string {
  const selectors = [
    target.scope,
    target.teamId,
    target.project,
    target.environment,
    target.remoteEnv,
  ];
  return "cloud:vercel:" + selectors.map((part) => encodeURIComponent(part ?? "")).join(":");
}

/** Bind the approval to the configured store location. Never hash a credential value. */
function sourceBinding(key?: SecretKeyConfig, secrets?: SecretsConfig) {
  if (!key) return {};
  const store = key.source === "infisical" ? secrets?.infisical : undefined;
  const selectors = [
    key.ref,
    key.name,
    key.vault_path,
    key.vault_field,
    key.aws_region,
    key.gcp_project,
    key.gcp_version,
    key.azure_vault,
    store?.project_id,
    store?.environment,
    store?.path,
  ];
  if (selectors.every((s) => s === undefined)) return {};
  return { sourceBinding: createHash("sha256").update(JSON.stringify(selectors)).digest("hex") };
}

function deploymentKeys(target?: VercelDeployTarget) {
  return new Set([...(target?.required ?? []), ...(target?.buildTime ?? [])]);
}

/**
 * Pass the base config from loadConfig(path, "dev"). A secrets override replaces the entire
 * section. Only declarations count here. No backend lookups or inspection of secret values.
 */
export function rolloutInventory(config: kitConfig, cwd: string): RolloutKey[] {
  const targets = buildVercelDeployTargets(config.deploy?.vercel ?? {}, cwd);
  const deployments = new Map(targets.map((target) => [target.environment, target]));
  const overrides = new Map(Object.entries(config.env ?? {}));
  const environments = new Set(["dev", ...overrides.keys(), ...deployments.keys()]);
  const rows: RolloutKey[] = [];
  for (const environment of [...environments].sort()) {
    // As in loadConfig, the base configuration always supplies dev.
    const override = environment === "dev" ? undefined : overrides.get(environment);
    rows.push(...environmentKeys(config, environment, override, deployments.get(environment)));
  }
  return rows;
}

function environmentKeys(
  config: kitConfig,
  environment: string,
  override: EnvOverride | undefined,
  target: VercelDeployTarget | undefined,
) {
  const rows: RolloutKey[] = [];
  const secrets = override?.secrets ?? config.secrets;
  const keys = new Map(Object.entries(secrets?.keys ?? {}));

  const deployed = deploymentKeys(target);
  // A deployment may exist without a matching [env] section. Include the keys it names.
  const names = new Set(deployed);
  if (environment === "dev" || override) {
    for (const name of keys.keys()) names.add(name);
  }
  for (const name of [...names].sort()) {
    const key = keys.get(name);
    const consumers = new Set(key?.consumers ?? []);
    if (target && deployed.has(name)) consumers.add(vercelConsumer(target));
    rows.push({
      environment,
      name,
      source: key?.source ?? "unknown",
      ...sourceBinding(key, secrets),
      consumers: [...consumers].sort(),
    });
  }
  return rows;
}
