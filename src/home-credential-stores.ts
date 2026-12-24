/**
 * The credential stores a home directory holds beside the forge-token files: SSH private keys, the
 * cloud CLIs' credential files and wallet key files.
 *
 * kit-research `ai-security-fundamentals-vs-kit` measured `cat ~/.ssh/id_ed25519` and
 * `cat ~/.aws/credentials` passing every kit gate with exit 0. A tool that needs one of these reads
 * it itself (`ssh -i`, `git`, `aws`, `gcloud`, `az`, `kubectl`), so using it passes; printing or
 * copying it is refused (`install-gate-token-reads`), as is uploading it (`isCredentialFile`).
 *
 * The stores, matched by their tail so `~/…`, `$HOME/…`, `%USERPROFILE%\…` and an absolute home
 * path read the same, on any separator:
 *   - SSH: `.ssh/id_*` without `.pub`, `.ssh/*.pem` and `.ssh/*.key`, and a glob under `.ssh` that
 *     does not end in `.pub` (`~/.ssh/*` prints every private key). `config`, `known_hosts` and
 *     `authorized_keys` hold no secret;
 *   - AWS: `.aws/credentials` (not `.aws/config`);
 *   - GnuPG: `.gnupg/private-keys-v1.d/*` and `.gnupg/secring.gpg`;
 *   - gcloud (`~/.config/gcloud` or `%APPDATA%\gcloud`): `credentials.db`, `access_tokens.db`,
 *     `application_default_credentials.json`, `legacy_credentials/**`;
 *   - Azure CLI: `.azure/accessTokens.json`, `.azure/msal_token_cache.*`;
 *   - Kubernetes: `.kube/config`, which often holds a bearer token or a client key inline;
 *   - wallets (ADR-0012 class 6; kit-research `privy-agent-wallets-vs-kit`): Solana's default keypair
 *     `.config/solana/id.json`, Foundry's `.foundry/keystores/*` and Privy's `.privy/session.json`.
 *     `agent-config-strict` writes no Read deny rule for these three yet.
 *
 * Pure: the path is never opened, so a store under another name is not seen.
 */

const WALLETS = String.raw`\.config[\\/]solana[\\/]id\.json|\.foundry[\\/]keystores[\\/][^\\/]+|\.privy[\\/]session\.json`;

const STORES = [
  String.raw`\.ssh[\\/](?:id_[^\\/]*|[^\\/]*\.(?:pem|key)|[^\\/]*[*?[][^\\/]*)`,
  String.raw`\.aws[\\/]credentials`,
  String.raw`\.gnupg[\\/](?:private-keys-v1\.d[\\/][^\\/]+|secring\.gpg)`,
  String.raw`gcloud[\\/](?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials[\\/].+)`,
  String.raw`\.azure[\\/](?:accessTokens\.json|msal_token_cache\.[^\\/]+)`,
  String.raw`\.kube[\\/]config`,
  WALLETS,
].join("|");

const STORE = new RegExp(String.raw`(?:^|[\\/])(?:${STORES})$`, "i");

/** Whether `path` names a private key or cloud credential file in a home directory. */
export function isHomeCredentialStore(path: string): boolean {
  return STORE.test(path) && !/\.pub$/i.test(path);
}

const WALLETS_IN_CODE = String.raw`\.config[\\/]solana[\\/]id\.json|\.foundry[\\/]keystores|\.privy[\\/]session\.json`;

/** The same stores named inside inline interpreter code (`open('/root/.aws/credentials')`). */
const IN_CODE = new RegExp(
  String.raw`[\\/](?:${[
    String.raw`\.ssh[\\/](?:id_[\w-]+|[\w.-]+\.(?:pem|key))`,
    String.raw`\.aws[\\/]credentials`,
    String.raw`\.gnupg[\\/](?:private-keys-v1\.d|secring\.gpg)`,
    String.raw`gcloud[\\/](?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials)`,
    String.raw`\.azure[\\/](?:accessTokens\.json|msal_token_cache\.\w+)`,
    String.raw`\.kube[\\/]config`,
    WALLETS_IN_CODE,
  ].join("|")})(?![\w.-])`,
  "i",
);

/** Whether inline code names a home credential store. */
export function homeCredentialStoreInCode(code: string): boolean {
  return IN_CODE.test(code);
}
