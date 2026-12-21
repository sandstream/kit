/**
 * The files that hold this machine's credentials, for `gate-bash` refusals that read a file operand.
 *
 * The forge-token files `install-gate-token-reads` refuses to print (`isTokenFile`: git's
 * credential store, the GitHub and GitLab CLIs' token files, `.netrc`, `/proc/<pid>/environ`),
 * plus SSH private keys: `.ssh/id_*`, not the `.pub` half. A path is matched by its tail, so
 * `~/…`, `$HOME/…`, `${HOME}/…` and an absolute home path read the same. Pure.
 */
import { isTokenFile } from "./install-gate-token-reads.js";

/** An SSH private key: `id_<type>` under a `.ssh` directory, without `.pub`. */
const SSH_PRIVATE_KEY = /(?:^|[\\/])\.ssh[\\/]id_[^\\/]*$/i;

/** Whether `path` names a file that holds a forge token or an SSH private key. */
export function isCredentialFile(path: string): boolean {
  if (isTokenFile(path)) return true;
  return SSH_PRIVATE_KEY.test(path) && !/\.pub$/i.test(path);
}
