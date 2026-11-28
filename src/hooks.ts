import { open, writeFile, mkdir, readFile, rename, rm, unlink, lstat } from "node:fs/promises";
import { postCheckoutScript } from "./hooks-post-checkout.js";
import { randomBytes } from "node:crypto";
import { resolve, isAbsolute, relative } from "node:path";
import { existsSync } from "node:fs";
import type { HooksConfig } from "./config.js";
import { kitWrapperPath } from "./kit-wrapper.js";
import { describeHooksDirectory } from "./git-config-source.js";

/**
 * The directory git ACTUALLY runs hooks from. When `core.hooksPath` is set
 * (husky, lefthook, a committed `.githooks/`), git ignores `.git/hooks`
 * entirely — installing there is a silent no-op, so a security gate like
 * `context-check` would report installed but never run. Honor hooksPath so an
 * installed hook actually fires.
 *
 * Detection is scoped to the target repo (the parent of `gitDir`), not the
 * process cwd, so temp-dir tests that pass an absolute throwaway gitDir fall
 * back to `<gitDir>/hooks` even when the kit repo itself sets hooksPath.
 */
export function resolveHooksDir(gitDir = ".git", cwd = process.cwd()): string {
  return describeHooksDirectory(gitDir, cwd).dir;
}

/**
 * Path (relative to .git) of the sentinel file written by the kit
 * pre-commit hook. The post-commit detector reads it back; if it's missing
 * the commit was made with `--no-verify` and we audit the skip.
 */
const HOOK_SENTINEL_REL = ".kit-hook-ran";

/**
 * Project-relative log of commits that bypassed pre-commit. Written by the
 * post-commit hook; read once per `kit` invocation to surface a banner.
 */
export const SKIPPED_COMMITS_LOG = ".kit-skipped-commits.jsonl";

export interface HookInstallResult {
  hookName: string;
  action: "installed" | "updated" | "skipped" | "failed";
  detail: string;
  /** True when kit did not write the hook, but the existing hook already satisfies the config. */
  satisfied?: boolean;
}

export function missingHookCommands(content: string, commands: string[]): string[] {
  return commands.filter((cmd) => !content.includes(cmd));
}

/**
 * Install git hooks from configuration
 */
export async function installHooks(
  config: HooksConfig,
  gitDir = ".git",
  cwd = process.cwd(),
): Promise<HookInstallResult[]> {
  // Read-only mode: hooks are writes to .git/hooks/. Refuse + audit.
  const { isReadOnlyMode, refuseWrite } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    const refusal = await refuseWrite(
      "install-hooks",
      { hook_count: Object.keys(config).length },
      { cwd },
    );
    return [{ hookName: "read-only-refusal", action: "failed", detail: refusal.reason }];
  }
  const results: HookInstallResult[] = [];
  const hooksDir = resolveHooksDir(gitDir, cwd);

  // Ensure hooks directory exists
  try {
    await mkdir(hooksDir, { recursive: true });
  } catch (error) {
    return [
      {
        hookName: "hooks-dir",
        action: "failed",
        detail: `Failed to create hooks directory: ${error}`,
      },
    ];
  }

  for (const hookName of new Set([...Object.keys(config), "pre-commit", "post-commit"])) {
    const hookPath = safeHookPath(hooksDir, hookName);
    if (hookPath && (await hookPathState(hookPath)) === "symlink") {
      return [{ hookName, action: "failed", detail: `Refusing symbolic-link hook: ${hookPath}` }];
    }
  }

  // Install each hook
  for (const [hookName, commands] of Object.entries(config)) {
    if (!commands || commands.length === 0) {
      continue;
    }

    const result = await installHook(hooksDir, hookName, commands);
    results.push(result);
  }

  // Always install the bypass detector — independent of HooksConfig so the
  // user can't omit it. Even repos that don't configure any other hooks get
  // the sentinel pair so `--no-verify` is detectable post-facto.
  const detectorResults = await installBypassDetector(hooksDir);
  results.push(...detectorResults);

  return results;
}

/** Install the sentinel writer and the post-commit detector.
 * The detector warns about detected skips and writes them to the local log when it can.
 */
async function installBypassDetector(hooksDir: string): Promise<HookInstallResult[]> {
  const preCommit = await installPreCommitSentinel(hooksDir);
  if (preCommit.action !== "installed") {
    return [
      preCommit,
      {
        hookName: "post-commit (bypass-detector)",
        action: "skipped",
        detail:
          "pre-commit sentinel unavailable; bypass detector cannot distinguish normal commits",
      },
    ];
  }
  return [preCommit, await installPostCommitDetector(hooksDir)];
}

async function installPreCommitSentinel(hooksDir: string): Promise<HookInstallResult> {
  const hookName = "pre-commit (sentinel)";
  const path = resolve(hooksDir, "pre-commit");
  try {
    const state = await hookPathState(path);
    if (state === "symlink") throw new Error(`Refusing symbolic-link hook: ${path}`);
    const script = sentinelWriterScript();
    if (state === "present") {
      const current = await readFile(path, "utf-8");
      if (!current.includes("KIT_HOOK_SENTINEL") && !current.includes("# Generated by kit")) {
        return {
          hookName,
          action: "skipped",
          detail: "externally managed pre-commit hook left untouched; bypass detector unavailable",
        };
      }
      if (!current.includes("KIT_HOOK_SENTINEL")) {
        await writeHookFile(path, prependSentinel(current, script), true);
      }
    } else {
      await writeHookFile(path, renderStandaloneSentinel(script), false);
    }
    return {
      hookName,
      action: "installed",
      detail: "writes .git/.kit-hook-ran on every pre-commit pass",
    };
  } catch (error) {
    return {
      hookName,
      action: "failed",
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}

async function installPostCommitDetector(hooksDir: string): Promise<HookInstallResult> {
  const hookName = "post-commit (bypass-detector)";
  const path = resolve(hooksDir, "post-commit");
  try {
    const state = await hookPathState(path);
    if (state === "symlink") throw new Error(`Refusing symbolic-link hook: ${path}`);
    const script = postCommitDetectorScript();
    if (state === "present") {
      const current = await readFile(path, "utf-8");
      if (!current.includes("KIT_HOOK_SENTINEL") && !current.includes("# Generated by kit")) {
        return {
          hookName,
          action: "skipped",
          detail: "externally managed post-commit hook left untouched; bypass detector unavailable",
        };
      }
      if (!current.includes("KIT_HOOK_SENTINEL")) {
        await writeHookFile(path, prependSentinel(current, script), true);
      }
    } else {
      await writeHookFile(path, renderStandaloneSentinel(script), false);
    }
    return {
      hookName,
      action: "installed",
      detail: "logs commits whose pre-commit hook didn't run",
    };
  } catch (error) {
    return {
      hookName,
      action: "failed",
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}

function sentinelWriterScript(): string {
  return `# KIT_HOOK_SENTINEL: record that pre-commit actually ran. The
# post-commit detector compares the sentinel to HEAD; mismatch or absence
# means \`git commit --no-verify\` skipped the gate.
__kit_git_dir=\${GIT_DIR:-$(git rev-parse --git-dir 2>/dev/null)}
if [ -n "$__kit_git_dir" ]; then
  { date -u +"%Y-%m-%dT%H:%M:%SZ" > "$__kit_git_dir/${HOOK_SENTINEL_REL}"; } 2>/dev/null || true
fi`;
}

function postCommitDetectorScript(): string {
  return `# KIT_HOOK_SENTINEL: detect --no-verify skips. If the sentinel
# is missing OR older than the commit (i.e. wasn't written by this commit's
# pre-commit pass), record a skip event so the operator and CI can see it.
__kit_git_dir=\${GIT_DIR:-$(git rev-parse --git-dir 2>/dev/null)}
__kit_repo_root=$(git rev-parse --show-toplevel 2>/dev/null)
if [ -n "$__kit_git_dir" ] && [ -n "$__kit_repo_root" ]; then
  __kit_sentinel="$__kit_git_dir/${HOOK_SENTINEL_REL}"
  __kit_head=$(git rev-parse HEAD 2>/dev/null)
  if [ ! -f "$__kit_sentinel" ]; then
    __kit_reason="sentinel-missing"
  else
    # If the sentinel timestamp pre-dates the commit author time by more
    # than ~5min, treat as stale (left from an earlier run).
    __kit_sentinel_ts=$(stat -c %Y "$__kit_sentinel" 2>/dev/null || stat -f %m "$__kit_sentinel" 2>/dev/null)
    __kit_commit_ts=$(git log -1 --format=%ct HEAD 2>/dev/null)
    if [ -n "$__kit_sentinel_ts" ] && [ -n "$__kit_commit_ts" ]; then
      __kit_delta=$(( __kit_commit_ts - __kit_sentinel_ts ))
      if [ "$__kit_delta" -gt 300 ] || [ "$__kit_delta" -lt -300 ]; then
        __kit_reason="sentinel-stale"
      fi
    fi
  fi
  # A rebase, cherry-pick or am REPLAYS a commit whose pre-commit hook already ran on the
  # original. Git runs post-commit for each replayed commit but not pre-commit, so the sentinel is
  # missing and the commit looks bypassed. Measured: four false positives in one day of rebasing
  # branches. A false positive in a security banner is worse than no banner — it teaches the
  # operator to ignore the line. During a replay the post-commit hook can see the state
  # unambiguously (rebase-merge/ and CHERRY_PICK_HEAD both present; GIT_REFLOG_ACTION is NOT
  # exported here, so it cannot be used), so the event is recorded as a replay and stays silent.
  if [ -d "$__kit_git_dir/rebase-merge" ] || [ -d "$__kit_git_dir/rebase-apply" ] ||
     [ -f "$__kit_git_dir/CHERRY_PICK_HEAD" ] || [ -f "$__kit_git_dir/MERGE_HEAD" ]; then
    if [ -n "$__kit_reason" ]; then __kit_reason="replayed"; fi
    __kit_quiet=1
  fi
  if [ -n "$__kit_reason" ]; then
    __kit_log="$__kit_repo_root/${SKIPPED_COMMITS_LOG}"
    __kit_ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    printf '{"timestamp":"%s","sha":"%s","reason":"%s","user":"%s"}\\n' \\
      "$__kit_ts" "$__kit_head" "$__kit_reason" "\${USER:-unknown}" \\
      >> "$__kit_log" 2>/dev/null || true
    if [ -z "$__kit_quiet" ]; then
      echo "[kit] WARNING: pre-commit hook was skipped ($__kit_reason). Logged to ${SKIPPED_COMMITS_LOG}." >&2
    fi
  fi
  # Clean up sentinel so the next commit starts fresh.
  rm -f "$__kit_sentinel" 2>/dev/null || true
fi`;
}

/**
 * Install a single git hook
 */
export async function installHook(
  hooksDir: string,
  hookName: string,
  commands: string[],
): Promise<HookInstallResult> {
  const hookPath = safeHookPath(hooksDir, hookName);
  if (!hookPath) {
    return { hookName, action: "failed", detail: `Invalid hook name: ${hookName}` };
  }
  const hookContent = generateHookScript(hookName, commands);

  try {
    // Check if hook already exists
    const state = await hookPathState(hookPath);
    const exists = state === "present";
    if (state === "symlink") {
      return { hookName, action: "failed", detail: `Refusing symbolic-link hook: ${hookPath}` };
    }

    // Never overwrite a hook kit did not generate (e.g. a committed
    // .githooks/pre-push). Clobbering the operator's own gate would silently
    // drop whatever it enforced. Skip and tell them to merge or remove it.
    if (exists) {
      const current = await readFile(hookPath, "utf-8").catch(() => "");
      if (current && !current.includes("Generated by kit")) {
        const missing = missingHookCommands(current, commands);
        if (missing.length === 0) {
          return {
            hookName,
            action: "skipped",
            detail: "externally managed; configured commands already present",
            satisfied: true,
          };
        }
        return {
          hookName,
          action: "skipped",
          detail: `existing non-kit ${hookName} at ${hookPath} — left untouched; add \`${missing.join(" && ")}\` to it manually or remove it, then re-run`,
          satisfied: false,
        };
      }
    }
    const action = exists ? "updated" : "installed";

    // Write hook file
    await writeHookFile(hookPath, hookContent, exists);

    return {
      hookName,
      action,
      detail: `${commands.length} command(s)`,
    };
  } catch (error) {
    return {
      hookName,
      action: "failed",
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Rewrite a leading bare `kit` token to the absolute self-healing wrapper path.
 *
 * Git hooks run in a non-login shell whose PATH may not resolve a bare `kit`.
 * Pointing them at ~/.kit/bin/kit (which restores the tool PATH then exec's the
 * real kit) makes them fire regardless of shell. Because the wrapper is itself
 * named `kit`, the rewritten command still ENDS in `kit <args>`, so
 * check-hooks' `content.includes(cmd)` up-to-date detection keeps working.
 * Non-kit commands (npm, etc.) pass through untouched.
 */
function rewriteKitInvocation(cmd: string, kitBin: string): string {
  if (kitBin === "kit") return cmd; // nothing to rewrite to
  if (cmd === "kit") return kitBin;
  if (cmd.startsWith("kit ")) return `${kitBin}${cmd.slice(3)}`;
  return cmd;
}

/** The kit invocation git hooks should embed: the wrapper when it exists, else
 *  a bare `kit` (the wrapper is created by `kit hooks add` / `kit memory install`). */
function resolveHookKitBin(): string {
  const wrapper = kitWrapperPath();
  return existsSync(wrapper) ? wrapper : "kit";
}

/**
 * Generate hook script content
 */
function generateHookScript(hookName: string, commands: string[]): string {
  const kitBin = resolveHookKitBin();
  return renderHookScript(
    hookName,
    commands.map((cmd) => rewriteKitInvocation(cmd, kitBin)),
  );
}

function renderHookScript(hookName: string, commands: string[]): string {
  const total = commands.length;
  if (hookName === "post-checkout") return postCheckoutScript(commands);

  // Each command is framed as a numbered step with live ▶ / ✓ / ✗ markers and
  // a per-step duration, mirroring the runStep() util used by the CLI
  // (src/output.ts). The raw command text is echoed and executed verbatim so
  // check-hooks' `content.includes(cmd)` up-to-date detection keeps working.
  const steps = commands
    .map((cmd, index) => {
      const n = index + 1;
      return `
__s=$(date +%s)
echo "▶ [${n}/${total}] ${cmd}"
if ${cmd}; then
  echo "✓ [${n}/${total}] ${cmd}  ($(( $(date +%s) - __s ))s)"
else
  echo "✗ ${hookName} step ${n}/${total} failed: ${cmd}"
  exit 1
fi`;
    })
    .join("\n");

  return `#!/bin/sh
# Generated by kit
# Hook: ${hookName}
# Commands: ${total}

set -e

__t0=$(date +%s)
echo "🔍 ${hookName} — running ${total} step(s)…"
${steps}

echo "✅ ${hookName} passed — ${total} step(s) in $(( $(date +%s) - __t0 ))s"
exit 0
`;
}

/** Confirm a generated pre-push snapshot using the same renderer that installed it. */
export function generatedPrePushCommandLines(body: string): { command: string; line: number }[] {
  const normalized = body.replace(/\r\n/g, "\n");
  if (!normalized.startsWith("#!/bin/sh\n# Generated by kit\n# Hook: pre-push\n")) return [];
  // Shell syntax beyond plain words needs its own parser before a physical line can be claimed.
  const condition = /^if ([\p{L}\p{N}_./:\\%+,=@-]+(?:[ \t]+[\p{L}\p{N}_./:\\%+,=@-]+)*); then$/u;
  const steps = normalized.split("\n").flatMap((line, index) => {
    const match = condition.exec(line);
    const command = match?.[1];
    return command && !/\\(?:[ \t]|$)/.test(command) ? [{ command, line: index + 1 }] : [];
  });
  const rendered = renderHookScript(
    "pre-push",
    steps.map(({ command }) => command),
  );
  return normalized === rendered ? steps : [];
}

/**
 * Uninstall git hooks
 */
export async function uninstallHooks(
  hookNames: string[],
  gitDir = ".git",
  cwd = process.cwd(),
): Promise<HookInstallResult[]> {
  if (hookNames.length === 0) return [];

  const { isReadOnlyMode, refuseWrite } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    const refusal = await refuseWrite("uninstall-hooks", { hook_count: hookNames.length }, { cwd });
    return hookNames.map((hookName) => ({
      hookName,
      action: "failed",
      detail: refusal.reason,
    }));
  }

  const results: HookInstallResult[] = [];
  const hooksDir = resolveHooksDir(gitDir, cwd);

  // All-or-nothing: a symlinked hook is managed somewhere kit must not write, and removing
  // only some of an install's hooks would leave the pair inconsistent. Every requested hook is
  // still reported, so the operator sees what stays behind (BH-07).
  const refused = new Map<string, string>();
  for (const hookName of hookNames) {
    const hookPath = safeHookPath(hooksDir, hookName);
    if (hookPath && (await hookPathState(hookPath)) === "symlink") refused.set(hookName, hookPath);
  }
  if (refused.size > 0) {
    return hookNames.map((hookName) => {
      const link = refused.get(hookName);
      return link
        ? { hookName, action: "failed", detail: `Refusing symbolic-link hook: ${link}` }
        : {
            hookName,
            action: "skipped",
            detail: `nothing was removed: uninstall refused because ${[...refused.keys()].join(", ")} is a symbolic link`,
          };
    });
  }

  for (const hookName of hookNames) {
    const hookPath = safeHookPath(hooksDir, hookName);
    if (!hookPath) {
      results.push({ hookName, action: "failed", detail: `Invalid hook name: ${hookName}` });
      continue;
    }

    try {
      const state = await hookPathState(hookPath);
      if (state !== "missing") {
        const current = await readFile(hookPath, "utf-8");
        const sentinelOnly = standaloneSentinelHook(hookName);
        if (current.includes("# Generated by kit") || current === sentinelOnly) {
          await unlink(hookPath);
          results.push({
            hookName,
            action: "installed", // Using "installed" to mean "removed"
            detail: "uninstalled",
          });
          continue;
        }

        const stripped = stripSentinelBlock(current, hookName);
        if (stripped !== null) {
          await writeHookFile(hookPath, stripped, true);
          results.push({
            hookName,
            action: "installed",
            detail: "removed kit-managed sentinel block; externally managed hook preserved",
          });
          continue;
        }

        results.push({
          hookName,
          action: "skipped",
          detail: `externally managed hook at ${hookPath} — left untouched`,
        });
      } else {
        results.push({
          hookName,
          action: "skipped",
          detail: "not found",
        });
      }
    } catch (error) {
      results.push({
        hookName,
        action: "failed",
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }

  return results;
}

function safeHookPath(hooksDir: string, hookName: string): string | null {
  if (!/^[a-z][a-z0-9-]*$/.test(hookName)) return null;
  const hookPath = resolve(hooksDir, hookName);
  const rel = relative(hooksDir, hookPath);
  if (!rel || rel === ".." || rel.startsWith("../") || rel.startsWith("..\\") || isAbsolute(rel)) {
    return null;
  }
  return hookPath;
}

async function writeHookFile(path: string, content: string, replace: boolean): Promise<void> {
  if (!replace) {
    const handle = await open(path, "wx", 0o755);
    try {
      await handle.writeFile(content, "utf8");
      await handle.chmod(0o755);
    } finally {
      await handle.close();
    }
    return;
  }

  const temporary = `${path}.kit-tmp-${process.pid}-${randomBytes(12).toString("hex")}`;
  try {
    await writeFile(temporary, content, { encoding: "utf8", flag: "wx", mode: 0o755 });
    await rename(temporary, path);
  } finally {
    await rm(temporary, { force: true });
  }
}

async function hookPathState(hookPath: string): Promise<"missing" | "present" | "symlink"> {
  try {
    return (await lstat(hookPath)).isSymbolicLink() ? "symlink" : "present";
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return "missing";
    throw error;
  }
}

function sentinelScriptForHook(hookName: string): string | null {
  if (hookName === "pre-commit") return sentinelWriterScript();
  if (hookName === "post-commit") return postCommitDetectorScript();
  return null;
}

function standaloneSentinelHook(hookName: string): string | null {
  const script = sentinelScriptForHook(hookName);
  return script ? renderStandaloneSentinel(script) : null;
}

function renderStandaloneSentinel(script: string): string {
  return `#!/bin/sh\n${script}\nexit 0\n`;
}

function prependSentinel(hook: string, script: string): string {
  const [interpreter, ...body] = hook.split("\n");
  return [interpreter, "", script, ...body].join("\n");
}

/** Recognize the current standalone detector or its built-in secret-scan composition. */
export function matchesGeneratedGitDetectorHook(
  hook: "pre-commit" | "post-commit",
  body: string,
): boolean {
  const script = hook === "pre-commit" ? sentinelWriterScript() : postCommitDetectorScript();
  if (body === renderStandaloneSentinel(script)) return true;
  if (hook !== "pre-commit") return false;
  return ["kit", kitWrapperPath()].some((kit) => {
    const command = rewriteKitInvocation("kit security scan-staged", kit);
    return body === prependSentinel(renderHookScript(hook, [command]), script);
  });
}

function stripSentinelBlock(content: string, hookName: string): string | null {
  const script = sentinelScriptForHook(hookName);
  if (!script) return null;
  const managedBlock = `\n${script}\n`;
  if (!content.includes(managedBlock)) return null;
  return content.replace(managedBlock, "");
}
