/**
 * The strict half of `kit agent-config` for Claude Code: deny rules and the OS sandbox.
 *
 * The PreToolUse gates inspect a command before it runs; these settings are a second layer that
 * Claude Code enforces itself. Every rule below uses only syntax the Claude Code docs confirm:
 *
 * - Read deny rules with `~/` paths and gitignore patterns, and `!` negation that carves a path out
 *   of the `path` rules listed before it in the same file:
 *   https://code.claude.com/docs/en/permissions (Read and Edit; "Special characters and `!` negation").
 * - Bash rules where `*` stands in for any text at any position (`Bash(git * main)`), and deny rules
 *   that apply to any subcommand of a compound command:
 *   https://code.claude.com/docs/en/permissions (Wildcard patterns; Bash). The docs call argument
 *   patterns fragile (`git -C . push` is not matched), which is why these are a second layer only.
 * - `sandbox.enabled` and `sandbox.filesystem.denyRead`, whose paths take `~/` for home:
 *   https://code.claude.com/docs/en/settings-reference (sandbox.enabled, Sandbox path prefixes,
 *   sandbox.filesystem.denyRead). The sandbox runs on macOS, Linux and WSL2, not native Windows:
 *   https://code.claude.com/docs/en/sandboxing (Platform support).
 */
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

/**
 * Credential directories no agent session needs to read. The Azure CLI keeps its token cache in
 * `~/.azure` (`msal_token_cache.*`, `accessTokens.json`), and `src/home-credential-stores.ts`
 * refuses printing those in `gate-bash`; `src/agent-config-strict-stores.test.ts` holds the two
 * lists in step.
 */
export const CREDENTIAL_DIRS = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.config/gcloud", "~/.azure"];

/** Credential files whose directory also holds what tools read freely (`~/.kube/cache`). */
export const CREDENTIAL_FILES = ["~/.kube/config"];

/** Every credential path, for `sandbox.filesystem.denyRead`: the directories, then the files. */
export const CREDENTIAL_PATHS = [...CREDENTIAL_DIRS, ...CREDENTIAL_FILES];

/** `.env` and `.env.*` at any depth, then `.env.example` carved back out (order matters). */
const ENV_DENY_RULES = ["Read(.env)", "Read(.env.*)"];
export const ENV_EXAMPLE_CARVE_OUT = "Read(!.env.example)";

/** Force push (`--force*`, `-f`, a `+refspec`) and `git reset --hard`, wherever the flag sits. */
const GIT_DENY_RULES = [
  "Bash(git push *--force*)",
  "Bash(git push -f*)",
  "Bash(git push * -f*)",
  "Bash(git push * +*)",
  "Bash(git reset *--hard*)",
];

/**
 * kit's own signing key. Read tool only: it is not in `CREDENTIAL_PATHS`, because the sandbox
 * applies those to every process, and a kit command the agent runs signs its audit rows with it.
 * `gate-bash` refuses printing it (`home-credential-stores`).
 */
export const KIT_KEY_FILE = "~/.kit/identity.key";

export const KIT_DENY_RULES: string[] = [
  ...CREDENTIAL_DIRS.map((dir) => `Read(${dir}/**)`),
  ...CREDENTIAL_FILES.map((file) => `Read(${file})`),
  `Read(${KIT_KEY_FILE})`,
  ...ENV_DENY_RULES,
  ENV_EXAMPLE_CARVE_OUT,
  ...GIT_DENY_RULES,
];

/**
 * The `Read(...)` half of `KIT_DENY_RULES`: the secret-read floor. `kit agent-config --user` writes
 * these into `~/.claude/settings.json` too, so a project kit never set up keeps them. The Bash rules
 * stay per project: at user level `gate-bash` already refuses force push and `reset --hard`.
 */
export const KIT_READ_DENY_RULES: string[] = KIT_DENY_RULES.filter((r) => r.startsWith("Read("));

/**
 * Machine-local marker that `kit agent-config` wrote the deny rules here (gitignored `.claude/`,
 * beside the gate marker). The `deny rule liveness` row keys off it, so a checkout whose gates came
 * from `kit setup` or `kit hooks gates`, which write no deny rule, is not failed for lacking them.
 */
export function denyRulesMarkerPath(cwd: string = process.cwd()): string {
  return resolve(cwd, ".claude", ".kit-deny-rules-installed");
}

async function markDenyRules(cwd: string): Promise<void> {
  try {
    await writeFile(denyRulesMarkerPath(cwd), new Date().toISOString() + "\n", "utf-8");
  } catch {
    /* advisory: a failed marker never fails the install */
  }
}

export type SandboxState =
  "enabled" | "already-enabled" | "user-disabled" | "skipped-win32" | "not-written";

export interface StrictResult {
  file: string;
  addedDeny: string[];
  addedDenyRead: string[];
  sandbox: SandboxState;
  action: "created" | "updated" | "unchanged" | "skipped" | "failed";
  detail?: string;
}

interface StrictSettings {
  permissions?: { deny?: string[]; [k: string]: unknown };
  sandbox?: { enabled?: boolean; filesystem?: { denyRead?: string[] }; [k: string]: unknown };
  [k: string]: unknown;
}

/** Append the missing kit deny rules; keep the user's own and their order. Returns what was added. */
export function mergeDenyRules(
  deny: string[],
  rules: readonly string[] = KIT_DENY_RULES,
): { added: string[]; moved: boolean } {
  const added: string[] = [];
  for (const rule of rules) {
    if (deny.includes(rule)) continue;
    deny.push(rule);
    added.push(rule);
  }
  // A `!` rule carves only out of rules listed BEFORE it, so it must follow the .env rules.
  const carve = deny.indexOf(ENV_EXAMPLE_CARVE_OUT);
  const lastEnv = Math.max(...ENV_DENY_RULES.map((r) => deny.indexOf(r)));
  if (carve > lastEnv) return { added, moved: false };
  deny.splice(carve, 1);
  deny.splice(
    deny.indexOf(ENV_DENY_RULES[ENV_DENY_RULES.length - 1]) + 1,
    0,
    ENV_EXAMPLE_CARVE_OUT,
  );
  return { added, moved: true };
}

/** Enable the sandbox (unless the user turned it off) and add the credential read denies. */
function mergeSandbox(
  settings: StrictSettings,
  platform: NodeJS.Platform,
): { state: SandboxState; added: string[] } {
  if (platform === "win32") return { state: "skipped-win32", added: [] };
  const sandbox = (settings.sandbox ??= {});
  let state: SandboxState = "already-enabled";
  if (sandbox.enabled === false) state = "user-disabled";
  else if (sandbox.enabled !== true) {
    sandbox.enabled = true;
    state = "enabled";
  }
  return { state, added: addCredentialDenyRead(sandbox) };
}

/** Append the credential paths missing from `sandbox.filesystem.denyRead`; returns what was added. */
export function addCredentialDenyRead(sandbox: { filesystem?: { denyRead?: string[] } }): string[] {
  const denyRead = ((sandbox.filesystem ??= {}).denyRead ??= []);
  const added = CREDENTIAL_PATHS.filter((path) => !denyRead.includes(path));
  denyRead.push(...added);
  return added;
}

async function readSettings(path: string): Promise<{ settings: StrictSettings; existed: boolean }> {
  try {
    return { settings: JSON.parse(await readFile(path, "utf-8")) as StrictSettings, existed: true };
  } catch {
    return { settings: {}, existed: false }; // absent or unreadable → start fresh
  }
}

/**
 * Merge the deny rules and (off native Windows) the sandbox block into `.claude/settings.json`.
 * Idempotent and non-destructive: the user's own deny rules, sandbox keys and an explicit
 * `sandbox.enabled: false` are kept.
 */
export async function installStrictSettings(
  cwd: string = process.cwd(),
  platform: NodeJS.Platform = process.platform,
): Promise<StrictResult> {
  const file = ".claude/settings.json";
  const path = resolve(cwd, file);
  const empty = { file, addedDeny: [], addedDenyRead: [] };
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    return { ...empty, sandbox: "not-written", action: "skipped", detail: "read-only mode" };
  }
  if (!existsSync(resolve(cwd, ".claude")) && !existsSync(resolve(cwd, "CLAUDE.md"))) {
    const detail = "no Claude Code project detected";
    return { ...empty, sandbox: "not-written", action: "skipped", detail };
  }
  const { settings, existed } = await readSettings(path);
  const deny = ((settings.permissions ??= {}).deny ??= []);
  const merged = mergeDenyRules(deny);
  const sandbox = mergeSandbox(settings, platform);
  const result = { file, addedDeny: merged.added, addedDenyRead: sandbox.added };
  const changed =
    merged.added.length > 0 ||
    merged.moved ||
    sandbox.added.length > 0 ||
    sandbox.state === "enabled";
  if (!changed) {
    await markDenyRules(cwd);
    return { ...result, sandbox: sandbox.state, action: "unchanged" };
  }
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    await markDenyRules(cwd);
    return { ...result, sandbox: sandbox.state, action: existed ? "updated" : "created" };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ...empty, sandbox: sandbox.state, action: "failed", detail };
  }
}

/** One line per outcome for the `kit agent-config` output (no colour; the caller adds it). */
export function describeStrictResult(r: StrictResult): string[] {
  if (r.action === "skipped") return [`· deny rules + sandbox skipped: ${r.detail ?? "skipped"}`];
  if (r.action === "failed") return [`! could not update ${r.file}: ${r.detail}`];
  const lines = [
    r.addedDeny.length > 0
      ? `✓ ${r.addedDeny.length} deny rule(s) (credential dirs, .env*, force push, reset --hard) → ${r.file}`
      : `= deny rules already present in ${r.file}`,
  ];
  const sandbox: Record<SandboxState, string> = {
    enabled: `✓ sandbox enabled, ${r.addedDenyRead.length} credential dir(s) denied to sandboxed reads`,
    "already-enabled": `= sandbox already enabled (${r.addedDenyRead.length} credential dir(s) added to denyRead)`,
    "user-disabled": `! sandbox.enabled is false in ${r.file}; left as set (credential denyRead still written)`,
    "skipped-win32":
      "· sandbox not written: Claude Code's sandbox does not run on native Windows (use WSL2)",
    "not-written": "· sandbox not written",
  };
  lines.push(sandbox[r.sandbox]);
  return lines;
}
