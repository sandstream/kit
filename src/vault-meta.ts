import type { SecretsStore } from "./toml-generator.js";

/**
 * Single source of truth for every secret backend kit can wire up.
 *
 * The point of this file is to close a silent dead-end: choosing a vault at
 * `kit init` used to record `store = "<vault>"` and nothing else — the CLI was
 * never installed, no login was guided, and `kit secrets` just failed key by
 * key with "CLI not available". Three consumers now read from here so the choice
 * is actually provisioned end-to-end:
 *
 *  - `kit init` prints {@link VaultMeta.installDocs}, the vendor's own install page. kit used to add
 *    the CLI to `[tools]`, and then its own install gate refused it, because a bare mise name has no
 *    repository to triage: a first `kit init` with 1Password failed for everyone (2026-12-25).
 *  - `cli` (secrets / setup) uses {@link VaultMeta.loginCmd} / {@link initCmd}
 *    to print a LOUD, actionable "chosen but not authenticated yet" hint instead
 *    of a wall of silent per-key failures.
 *  - the secret backends resolve that same CLI mise-first (see `execCli`), so
 *    the binary kit just installed is actually found.
 *
 * `miseTool` and `installDocs` are set only for vaults with a CLI of their own. Cloud secret
 * managers (aws/gcp/azure) ship their CLI through the cloud environment / IAM,
 * not mise — kit guides their login but does not try to provision the binary.
 */
export interface VaultMeta {
  label: string;
  /** mise registry key, to find a CLI mise installed. Absent for cloud-managed backends. */
  miseTool?: string;
  /** The vendor's page on installing the CLI: a person installs it. */
  installDocs?: string;
  /** How the user authenticates. This stays the user's own account action —
   *  kit guides it, never runs it. */
  loginCmd?: string;
  /** Optional repo-binding step run after login (e.g. `infisical init` writes
   *  `.infisical.json`, binding this checkout to a project/environment). */
  initCmd?: string;
}

export const VAULT_META: Record<Exclude<SecretsStore, "env">, VaultMeta> = {
  "1password": {
    label: "1Password",
    miseTool: "1password",
    installDocs: "https://developer.1password.com/docs/cli/get-started/",
    loginCmd: "op signin",
  },
  infisical: {
    label: "Infisical",
    miseTool: "infisical",
    installDocs: "https://infisical.com/docs/cli/overview",
    loginCmd: "infisical login",
    initCmd: "infisical init",
  },
  doppler: {
    label: "Doppler",
    miseTool: "doppler",
    installDocs: "https://docs.doppler.com/docs/install-cli",
    loginCmd: "doppler login",
    initCmd: "doppler setup",
  },
  bitwarden: {
    label: "Bitwarden",
    miseTool: "bitwarden",
    installDocs: "https://bitwarden.com/help/cli/",
    loginCmd: "bw login && bw unlock",
  },
  vault: {
    label: "HashiCorp Vault",
    miseTool: "vault",
    installDocs: "https://developer.hashicorp.com/vault/install",
    loginCmd: "vault login",
  },
  "aws-sm": { label: "AWS Secrets Manager", loginCmd: "aws configure  (or assume an IAM role)" },
  "gcp-sm": { label: "GCP Secret Manager", loginCmd: "gcloud auth login" },
  "azure-kv": { label: "Azure Key Vault", loginCmd: "az login" },
};

/** Vault metadata for a configured `store`, or null for `env` / unknown. */
export function vaultMeta(store: string | undefined): VaultMeta | null {
  if (!store || store === "env") return null;
  return (VAULT_META as Record<string, VaultMeta>)[store] ?? null;
}

/**
 * Detect a secret backend a brownfield repo is already bound to, from its
 * marker files, so `kit init` can pre-select the right store instead of
 * defaulting to 1Password (and hardcoding the wrong one in `--yes` runs).
 * Returns null when nothing recognizable is present.
 */
export async function detectSecretStore(
  fileExists: (relPath: string) => Promise<boolean>,
): Promise<SecretsStore | null> {
  if (await fileExists(".infisical.json")) return "infisical";
  if ((await fileExists("doppler.yaml")) || (await fileExists(".doppler.yaml"))) return "doppler";
  return null;
}
