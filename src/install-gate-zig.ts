/**
 * `zig fetch <url>` goes through the install gate like cargo/go/brew foreign sources.
 *
 * `zig fetch [--save[=name]] <url>` downloads a remote archive or `git+https://...` repository
 * into Zig's global cache (and with `--save` writes it into `build.zig.zon`). kit has no Zig
 * package registry triage, so any remote URL or shell-expanded target is refused as
 * `zig-source:<target>` (fail-closed, matching `cargo-source:` / `go-source:` / `brew-source:`).
 * A local path (`./pkg`, `../pkg`, `/abs/pkg`, `pkg.tar.gz`) stays on disk and passes. Pure.
 */
import type { GemProbe } from "./install-gate-gem.js";

const REMOTE_URL_RE = /^(?:git\+)?(?:https?|ssh|ftp):\/\//i;
const DYNAMIC_RE = /[$`*]/;

const ZIG_VALUE_FLAGS = new Set(["--global-cache-dir", "--cache-dir"]);

function display(word: string): string {
  const shown = word.replace(/^((?:[a-z+]+:)?\/\/)[^/@]*@/i, "$1[redacted]@");
  return shown.length > 120 ? `${shown.slice(0, 117)}...` : shown;
}

/**
 * Inspect `zig fetch ...`: records `zig-source:<target>` in `probe.unverifiable` for any remote
 * or shell-expanded target. Returns true when the segment is `zig fetch`. Pure.
 */
export function zigInstall(tokens: readonly string[], probe: GemProbe): boolean {
  if (tokens[0] !== "zig" || tokens[1] !== "fetch") return false;
  const targets: string[] = [];
  for (let i = 2; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (tok === "--") {
      targets.push(...tokens.slice(i + 1));
      break;
    }
    if (ZIG_VALUE_FLAGS.has(tok)) {
      i++;
      continue;
    }
    if (tok.startsWith("-")) continue;
    targets.push(tok);
  }
  const remote = targets.filter((t) => REMOTE_URL_RE.test(t) || DYNAMIC_RE.test(t));
  if (remote.length === 0) return true;
  probe.isInstall = true;
  for (const t of remote) probe.unverifiable.push(`zig-source:${display(t)}`);
  return true;
}
