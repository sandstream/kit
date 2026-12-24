/**
 * kit guard — PATH-shim delivery of the install gate for HUMAN terminals.
 *
 * The agent loop is already gated (PreToolUse `gate-bash` across 11 harnesses),
 * but a human typing `npm i evil` / `npx evil` / `brew install evil` in their
 * own shell reaches the machine ungated. This module puts the SAME hardened
 * parser + triage verdict (`parseInstallCommand` / `decideBashGate`) in front
 * of the package managers via ~/.kit/shims/<tool> + a PATH prepend.
 *
 * v1 is OBSERVE-ONLY by design (the exec-broker discipline: observe → evidence
 * → enforce). A shim never blocks and never breaks the tool: kit missing,
 * crashing, or slow ⇒ the real binary still runs — the worst failure mode of a
 * guard is breaking `npm` itself. Every shim is marker-tagged and writers
 * refuse to clobber a file the user authored.
 *
 * Env knobs: KIT_GUARD_BYPASS=1 skips observation entirely (shim still execs
 * the real tool); KIT_GUARD_DIR / KIT_GUARD_LOG / KIT_GUARD_RC override paths
 * (tests + unusual homes).
 */
import {
  existsSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  appendFileSync,
  renameSync,
  rmSync,
  accessSync,
  constants,
} from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { sanitizeDisplayText } from "./display-text.js";

/** The fetch-and-run + install front doors worth standing a guard at. */
export const GUARD_TOOLS: readonly string[] = [
  "npm",
  "npx",
  "pnpm",
  "yarn",
  "bun",
  "bunx",
  "pip",
  "pip3",
  "pipx",
  "uv",
  "uvx",
  "brew",
  "gem",
  "cargo",
  "git",
];

export const SHIM_MARKER = "# kit-managed guard shim (do not edit)";
export const RC_BEGIN = "# BEGIN kit guard (managed block — edit outside the markers)";
export const RC_END = "# END kit guard";

export function guardShimsDir(): string {
  return process.env.KIT_GUARD_DIR ?? join(homedir(), ".kit", "shims");
}

export function guardLogPath(): string {
  return process.env.KIT_GUARD_LOG ?? join(homedir(), ".kit", "guard-observe.jsonl");
}

function executable(path: string): boolean {
  try {
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function samePath(a: string, b: string): boolean {
  return a.replace(/\/+$/, "") === b.replace(/\/+$/, "");
}

function isKitShim(path: string): boolean {
  try {
    return readFileSync(path, "utf-8").includes(SHIM_MARKER);
  } catch {
    return false;
  }
}

export interface GuardPathWinner {
  tool: string;
  installed: boolean;
  winner: string | null;
  kitWins: boolean;
}

/** Which executable a shell PATH would actually hit for each guarded tool. */
/**
 * The directories of a PATH-style list, split on the platform's delimiter (`:` on POSIX, `;` on
 * Windows, where `:` sits inside every drive letter). Pure; `sep` is injectable for tests.
 */
export function pathDirs(pathEnv: string, sep: string = delimiter): string[] {
  return pathEnv.split(sep).filter(Boolean);
}

export function guardPathWinners(
  shimsDir: string,
  pathEnv: string,
  tools: readonly string[] = GUARD_TOOLS,
  sep: string = delimiter,
): GuardPathWinner[] {
  const dirs = pathDirs(pathEnv, sep);
  return tools.map((tool) => {
    const shim = join(shimsDir, tool);
    const installed = isKitShim(shim);
    let winner: string | null = null;
    for (const dir of dirs) {
      const candidate = join(dir, tool);
      if (executable(candidate)) {
        winner = candidate;
        break;
      }
    }
    return { tool, installed, winner, kitWins: installed && !!winner && samePath(winner, shim) };
  });
}

export interface GitCloneObservation {
  target: string;
  ref: string;
  reason: string;
}

const GIT_CLONE_VALUE_FLAGS = new Set([
  "-b",
  "--branch",
  "-o",
  "--origin",
  "--depth",
  "--template",
  "--reference",
  "--reference-if-able",
  "--separate-git-dir",
  "--jobs",
  "-j",
  "--config",
  "-c",
  "--server-option",
]);

function githubRefForCloneTarget(target: string): string | null {
  let t = target.trim();
  const scp = /^[\w.-]+@github\.com:(.+)$/.exec(t);
  if (scp) t = scp[1];
  else {
    t = t.replace(/^https?:\/\/(?:www\.)?github\.com\//i, "");
    t = t.replace(/^ssh:\/\/(?:[\w.-]+@)?github\.com\//i, "");
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) return null;
    t = t.replace(/^github\.com\//i, "");
  }
  t = t
    .replace(/\.git$/, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
  const [owner, repo] = t.split("/").filter(Boolean);
  if (!owner || !repo) return null;
  return /^[\w.-]+$/.test(owner) && /^[\w.-]+$/.test(repo) ? `github:${owner}/${repo}` : null;
}

/** Observe `git clone` as a repo intake signal. It is NOT a hard gate in v1. */
export function gitCloneObservation(
  tool: string,
  args: readonly string[],
): GitCloneObservation | null {
  if (tool !== "git") return null;
  const cloneAt = args.indexOf("clone");
  if (cloneAt < 0) return null;
  for (let i = cloneAt + 1; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--") continue;
    if (arg.startsWith("-")) {
      if (GIT_CLONE_VALUE_FLAGS.has(arg) || GIT_CLONE_VALUE_FLAGS.has(arg.split("=")[0] ?? "")) {
        if (!arg.includes("=")) i++;
      }
      continue;
    }
    const ref = githubRefForCloneTarget(arg) ?? `repo:${arg}`;
    return {
      target: arg,
      ref,
      reason: `git clone observed (observe-only; kit does not hard-gate clone). Triage third-party repo intake with: kit triage repo ${arg}`,
    };
  }
  return null;
}

/** Shell rc files the PATH block goes into (existing ones + ~/.zshrc as the macOS default). */
export function guardRcFiles(): string[] {
  const override = process.env.KIT_GUARD_RC;
  if (override) return pathDirs(override);
  const home = homedir();
  const zshrc = join(home, ".zshrc");
  const bashrc = join(home, ".bashrc");
  const out = [zshrc]; // created if missing — zsh is the macOS default shell
  if (existsSync(bashrc)) out.push(bashrc);
  return out;
}

/** Per-tool re-entry marker (`KIT_GUARD_ACTIVE_NPM`), set only when the shim
 *  hands off to ANOTHER shim manager. Per-tool so a nested `pip install` under
 *  an `npm` hand-off is still observed. */
export function reentryVar(tool: string): string {
  return `KIT_GUARD_ACTIVE_${tool.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
}

/**
 * The POSIX-sh shim for one tool. Pure — unit-tested as text AND executed for
 * real in the hand-off tests. Contract:
 *  1. observe first (best-effort, silenced, NEVER gating): `kit guard-observe`
 *     logs what the install gate would decide;
 *  2. then exec the REAL tool — first PATH match outside our own shims dir, so
 *     another manager's version choice still wins;
 *  3. kit missing/crashing changes nothing; a missing real binary exits 127
 *     like a shell would.
 *
 * The hand-off in (2) is where #461 lived: the next PATH entry can belong to
 * ANOTHER shim manager (mise/asdf/pyenv/rbenv), which re-resolves the tool
 * through PATH — with our dir still first — and the two shims ping-pong forever,
 * silently, never running the tool. So a hand-off into a shims dir (any PATH
 * entry ending in `/shims`) drops our
 * dir from PATH (making re-entry impossible for that subtree) and marks the
 * hand-off; a hand-off to a real binary leaves PATH and the environment alone so
 * nested installs stay observed. The marker is the belt: if we are re-entered
 * anyway (our dir reachable under another name — symlink, different mount path),
 * we resolve past EVERY shims dir rather than spin.
 */
export function generateShim(tool: string, shimsDir: string): string {
  const active = reentryVar(tool);
  return `#!/bin/sh
${SHIM_MARKER}
# kit guard v1 (observe): logs what kit's install gate WOULD decide, then
# ALWAYS runs the real ${tool}. Never blocks; kit unavailable => unchanged
# behavior. Bypass: KIT_GUARD_BYPASS=1. Remove: kit guard uninstall.
_kit_shims="${shimsDir}"
_kit_reentry="\${${active}:-}"
if [ -z "\${_kit_reentry}" ] && [ -z "\${KIT_GUARD_BYPASS:-}" ] && command -v kit >/dev/null 2>&1; then
  kit guard-observe ${tool} "$@" >/dev/null 2>&1 || true
fi
# PATH minus every entry that is our own shims dir (trailing slash tolerated).
_kit_path_minus_self() {
  _kit_out=""
  _kit_oifs="\${IFS}"
  IFS=:
  for _p in $PATH; do
    IFS="\${_kit_oifs}"
    [ -n "\${_p}" ] || continue
    [ "\${_p%/}" = "\${_kit_shims%/}" ] && continue
    if [ -z "\${_kit_out}" ]; then _kit_out="\${_p}"; else _kit_out="\${_kit_out}:\${_p}"; fi
  done
  IFS="\${_kit_oifs}"
  printf '%s' "\${_kit_out}"
}
_kit_handoff=""
_old_ifs="\${IFS}"
IFS=:
for _d in $PATH; do
  IFS="\${_old_ifs}"
  [ -n "\${_d}" ] || continue
  [ "\${_d%/}" = "\${_kit_shims%/}" ] && continue
  [ -x "\${_d}/${tool}" ] || continue
  case "\${_d%/}" in
    */shims)
      # Another shim manager owns ${tool}: hand off (its version wins), but with
      # our dir off PATH — it resolves ${tool} again and must not land back here.
      if [ -n "\${_kit_reentry}" ]; then
        [ -n "\${_kit_handoff}" ] || _kit_handoff="\${_d}"
        continue
      fi
      PATH="$(_kit_path_minus_self)"
      export PATH
      export ${active}=1
      exec "\${_d}/${tool}" "$@"
      ;;
  esac
  unset ${active}
  exec "\${_d}/${tool}" "$@"
done
IFS="\${_old_ifs}"
if [ -n "\${_kit_handoff}" ]; then
  # Re-entered, and only shim dirs have ${tool}: run it with our dir off PATH.
  PATH="$(_kit_path_minus_self)"
  export PATH
  exec "\${_kit_handoff}/${tool}" "$@"
fi
echo "kit-guard: ${tool} not found on PATH (beyond the shim) — run: kit guard uninstall" >&2
exit 127
`;
}

/** The managed rc block that puts the shims first on PATH. Pure. */
export function rcBlock(shimsDir: string): string {
  return `${RC_BEGIN}
# kit guard (observe mode): package-manager shims log what kit's install gate
# would decide. \`kit guard status\` shows observations; \`kit guard uninstall\` removes.
export PATH="${shimsDir}:$PATH"
${RC_END}`;
}

/** Insert/replace the managed block in an rc file's content. Pure. */
export function upsertRcBlock(content: string, block: string): string {
  // The begin marker nearest above the end: a begin marker whose end was lost further up is not
  // this block's, and the person's own lines are between them.
  const end = content.indexOf(RC_END);
  const begin = end === -1 ? -1 : content.lastIndexOf(RC_BEGIN, end);
  if (begin !== -1 && end !== -1 && end > begin) {
    return content.slice(0, begin) + block + content.slice(end + RC_END.length);
  }
  const sep = content.length === 0 || content.endsWith("\n") ? "" : "\n";
  return `${content}${sep}\n${block}\n`;
}

/** Remove the managed block (and its trailing newline) from rc content. Pure. */
export function stripRcBlock(content: string): string {
  const end = content.indexOf(RC_END);
  const begin = end === -1 ? -1 : content.lastIndexOf(RC_BEGIN, end);
  if (begin === -1 || end === -1 || end < begin) return content;
  let tail = content.slice(end + RC_END.length);
  if (tail.startsWith("\n")) tail = tail.slice(1);
  let head = content.slice(0, begin);
  if (head.endsWith("\n\n")) head = head.slice(0, -1);
  return head + tail;
}

export interface GuardObservation {
  ts: string;
  cwd: string;
  tool: string;
  /** The reconstructed command, truncated — context, not forensics. */
  command: string;
  wouldBlock: boolean;
  reason: string;
  refs: string[];
}

/** Mask credentials before storage limits or terminal output can hide their shape. */
function sanitizeGuardText(text: string): string {
  const maskUserinfo = (value: string) =>
    value.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s/?#]*/gi, (authority) => {
      const at = authority.lastIndexOf("@");
      return at < 0
        ? authority
        : authority.slice(0, authority.indexOf("://") + 3) + "[REDACTED]" + authority.slice(at);
    });
  return maskUserinfo(sanitizeDisplayText(maskUserinfo(text)));
}

function sanitizeObservation(obs: GuardObservation): GuardObservation {
  return {
    ts: sanitizeGuardText(obs.ts),
    cwd: sanitizeGuardText(obs.cwd),
    tool: sanitizeGuardText(obs.tool),
    command: sanitizeGuardText(obs.command).slice(0, 200),
    wouldBlock: obs.wouldBlock,
    reason: sanitizeGuardText(obs.reason).slice(0, 300),
    refs: obs.refs.map(sanitizeGuardText),
  };
}

/** Append one observation (0600 file, 0700 dir). Best-effort: a logging failure
 *  must never surface into the user's package-manager call. */
export function appendObservation(obs: GuardObservation): void {
  try {
    const path = guardLogPath();
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    appendFileSync(path, JSON.stringify(sanitizeObservation(obs)) + "\n", { mode: 0o600 });
  } catch {
    // observe is best-effort by contract
  }
}

/** Read the observation log (missing/corrupt rows skipped — never throws). */
export function readObservations(): GuardObservation[] {
  try {
    const lines = readFileSync(guardLogPath(), "utf-8").split("\n").filter(Boolean);
    const out: GuardObservation[] = [];
    for (const line of lines) {
      try {
        out.push(sanitizeObservation(JSON.parse(line) as GuardObservation));
      } catch {
        // one corrupt row never hides the rest
      }
    }
    return out;
  } catch {
    return [];
  }
}

/** Write a shim file, refusing to clobber a non-kit file. Returns what happened.
 *  The write is a rename onto the path, never a truncate-in-place: `sh` reads a
 *  script as it executes it, so rewriting a shim that is mid-run would feed the
 *  running shell a spliced file. Rename leaves that process on the old inode. */
export function writeShim(tool: string, dir: string): "written" | "kept-foreign" {
  const path = join(dir, tool);
  if (existsSync(path) && !readFileSync(path, "utf-8").includes(SHIM_MARKER)) {
    return "kept-foreign";
  }
  const tmp = `${path}.kit-tmp-${process.pid}`;
  try {
    writeFileSync(tmp, generateShim(tool, dir), { mode: 0o755 });
    renameSync(tmp, path);
  } catch (e) {
    try {
      rmSync(tmp, { force: true });
    } catch {
      // nothing to clean up
    }
    throw e;
  }
  return "written";
}

/** Kit-managed shims on disk whose text is not what this kit version generates.
 *  Staleness is not cosmetic here: the #461 ping-pong shipped as a silent hang and
 *  keeps hanging until the file itself is rewritten, so an upgraded kit with old
 *  shims is still a broken machine. */
export function staleShims(dir: string): string[] {
  return GUARD_TOOLS.filter((tool) => {
    try {
      const path = join(dir, tool);
      if (!existsSync(path)) return false;
      const body = readFileSync(path, "utf-8");
      return body.includes(SHIM_MARKER) && body !== generateShim(tool, dir);
    } catch {
      return false;
    }
  });
}

/** Rewrite stale kit-managed shims in place (atomically). Best-effort by contract:
 *  called from the observe path, where a failure must never reach the user's tool.
 *  Returns the tools actually refreshed. */
export function refreshShims(tools: readonly string[], dir: string): string[] {
  const done: string[] = [];
  for (const tool of tools) {
    try {
      if (writeShim(tool, dir) === "written") done.push(tool);
    } catch {
      // a shim we cannot rewrite is left exactly as it was
    }
  }
  return done;
}
