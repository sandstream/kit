/**
 * The files that hold this machine's credentials, for `gate-bash` refusals that read a file operand.
 *
 * The forge-token files `install-gate-token-reads` refuses to print (`isTokenFile`: git's
 * credential store, the GitHub and GitLab CLIs' token files, `.netrc`, `/proc/<pid>/environ`),
 * plus the home credential stores (`isHomeCredentialStore`: SSH private keys, not the `.pub`
 * half, and the AWS, GnuPG, gcloud, Azure and Kubernetes credential files). A path is matched by
 * its tail, so `~/…`, `$HOME/…`, `${HOME}/…` and an absolute home path read the same. Pure.
 */
import { isHomeCredentialStore } from "./home-credential-stores.js";
import { isTokenFile } from "./install-gate-token-reads.js";

/** Whether `path` names a file that holds a forge token, a private key or a cloud credential. */
export function isCredentialFile(path: string): boolean {
  return isTokenFile(path) || isHomeCredentialStore(path);
}
