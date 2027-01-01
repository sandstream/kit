/** Shared catalog and isolated CLI fixture for read-only dispatch shards. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export interface CommandCase {
  label: string;
  args: string[];
  operation: string;
}

const mutation = (label: string, operation: string, ...args: string[]): CommandCase => ({
  label,
  args,
  operation,
});

/**
 * Independent review matrix for every CLI form whose declared purpose can mutate durable local
 * or remote state. Incidental caches and audit receipts produced by read commands are not command
 * mutations; their modules remain responsible for honoring read-only mode internally.
 */
export const MUTATING_COMMANDS: readonly CommandCase[] = [
  mutation("add service", "add-service", "add", "stripe/payments"),
  mutation("adr freeze", "adr-freeze", "adr", "freeze"),
  mutation("adr new", "adr-new", "adr", "new", "Sample decision"),
  mutation("agent-config", "agent-config", "agent-config"),
  mutation("analyze --write", "analyze-write", "analyze", "--write"),
  mutation("audit anchor", "audit-anchor", "audit", "anchor"),
  mutation("auth elevate", "auth-elevate", "auth", "elevate"),
  mutation("auth revoke", "auth-revoke", "auth", "revoke"),
  mutation("auth setup-totp", "auth-setup-totp", "auth", "setup-totp"),
  mutation("baseline freeze", "baseline-freeze", "baseline", "freeze"),
  mutation("bootstrap", "bootstrap", "bootstrap"),
  mutation("broker enforce", "broker-enforce", "broker", "enforce"),
  mutation("check --attest", "check-attest", "check", "--attest"),
  mutation(
    "check verify-attestation --pin",
    "check-attestation-pin",
    "check",
    "verify-attestation",
    "receipt.json",
    "--pin",
  ),
  mutation("ci --attest", "ci-attest", "ci", "--attest"),
  mutation("ci --init --write", "ci-init-write", "ci", "--init=gitlab", "--write"),
  mutation("ci gitlab report", "ci-gitlab-report", "ci", "--format=gitlab"),
  mutation("clone", "clone", "clone", "https://example.com/org/repo.git"),
  mutation("config migrate", "config-migrate", "config", "migrate"),
  mutation("context use", "context-use", "context", "use"),
  mutation("create-plugin", "create-plugin", "create-plugin", "demo"),
  mutation("decisions add", "decisions-add", "decisions", "add"),
  mutation("env switch", "env-switch", "env", "switch", "staging"),
  mutation("rig ingest", "rig-write", "rig", "ingest", "findings.jsonl"),
  mutation("rig adjudicate", "rig-write", "rig", "adjudicate"),
  mutation("rig plant", "rig-write", "rig", "plant", "--from-fix", "abc1234", "--split", "tune"),
  mutation("escalate", "escalate", "escalate"),
  mutation("fix", "fix", "fix"),
  mutation("gate-test default issue", "gate-test", "gate-test"),
  mutation("gate-test issue", "gate-test", "gate-test", "issue"),
  mutation(
    "gate-test verify",
    "gate-test",
    "gate-test",
    "verify",
    "kp_0123456789abcdef0123456789abcdef",
  ),
  mutation("guard install", "guard-install", "guard", "install"),
  mutation("guard uninstall", "guard-uninstall", "guard", "uninstall"),
  mutation("heal", "heal", "heal"),
  mutation("hooks default install", "hooks-install", "hooks"),
  mutation("hooks install", "hooks-install", "hooks", "install"),
  mutation("hooks sync", "hooks-install", "hooks", "sync"),
  mutation("hooks add", "hooks-add", "hooks", "add", "secret-scan"),
  mutation("hooks uninstall", "hooks-uninstall", "hooks", "uninstall"),
  mutation("identity init", "identity-init", "identity", "init"),
  mutation("identity migrate", "identity-migrate", "identity", "migrate"),
  mutation("identity rotate", "identity-rotate", "identity", "rotate"),
  mutation("init", "init", "init"),
  mutation("install", "install", "install"),
  mutation("login", "login", "login"),
  mutation("mcp clear", "mcp-clear", "mcp", "clear", "sentry"),
  mutation("mcp set-token", "mcp-set-token", "mcp", "set-token", "sentry"),
  mutation("mcp web", "mcp-web-setup", "mcp", "web"),
  mutation("memory backup", "memory-backup", "memory", "backup", "memory.enc"),
  mutation("memory export", "memory-export", "memory", "export", "--obsidian", "vault"),
  mutation("memory forget", "memory-forget", "memory", "forget", "demo"),
  mutation("memory forget-message", "memory-forget-message", "memory", "forget-message", "uuid"),
  mutation("memory hook", "memory-hook", "memory", "hook", "start"),
  mutation("memory index", "memory-index", "memory", "index"),
  mutation("memory install", "memory-install", "memory", "install"),
  mutation("memory keygen", "memory-keygen", "memory", "keygen"),
  mutation("memory merge", "memory-merge", "memory", "merge", "other.db"),
  mutation("memory project init", "memory-project-init", "memory", "project", "init"),
  mutation("memory pal add", "memory-pal-add", "memory", "pal", "add", "todo"),
  mutation("memory pal claim", "memory-pal-claim", "memory", "pal", "claim", "P1"),
  mutation("memory pal renew", "memory-pal-renew", "memory", "pal", "renew", "P1"),
  mutation("memory pal takeover", "memory-pal-takeover", "memory", "pal", "takeover", "P1"),
  mutation(
    "memory pal configure",
    "memory-pal-configure",
    "memory",
    "pal",
    "configure",
    "P1",
    "--manual",
  ),
  mutation("memory pal done", "memory-pal-done", "memory", "pal", "done", "P1"),
  mutation("memory pal import", "memory-pal-import", "memory", "pal", "import"),
  mutation("memory pal prune", "memory-pal-prune", "memory", "pal", "prune"),
  mutation("memory pal release", "memory-pal-release", "memory", "pal", "release", "P1"),
  mutation("memory pal reopen", "memory-pal-reopen", "memory", "pal", "reopen", "P1"),
  mutation("memory pal snooze", "memory-pal-snooze", "memory", "pal", "snooze", "P1"),
  mutation("memory pal verify", "memory-pal-verify", "memory", "pal", "verify"),
  mutation("memory pull", "memory-pull", "memory", "pull"),
  mutation("memory push", "memory-push", "memory", "push"),
  mutation("memory restore", "memory-restore", "memory", "restore", "memory.enc"),
  mutation("memory save", "memory-save", "memory", "save", "demo"),
  mutation("memory scan quarantine", "memory-scan-quarantine", "memory", "scan", "--quarantine"),
  mutation("memory share", "memory-share", "memory", "share"),
  mutation("memory sync", "memory-sync", "memory", "sync", "other.db"),
  mutation("memory uninstall", "memory-uninstall", "memory", "uninstall"),
  mutation("monkey-test init", "monkey-test-init", "monkey-test", "init"),
  mutation(
    "monkey-test run",
    "monkey-test-run",
    "monkey-test",
    "run",
    "--test-command",
    "touch escaped",
  ),
  mutation("panic", "panic", "panic", "--reason", "test"),
  mutation("pkg", "pkg-install", "pkg", "npm:example"),
  mutation("plugin install", "plugin-install", "plugin", "install", "demo"),
  mutation("plugin uninstall", "plugin-uninstall", "plugin", "uninstall", "demo"),
  mutation("plugin scaffold", "plugin-scaffold", "plugin", "scaffold", "demo"),
  mutation("policy approve", "policy-approve", "policy", "approve", "deploy"),
  mutation("policy init", "policy-init", "policy", "init"),
  mutation("policy pull", "policy-pull", "policy", "pull", "remote"),
  mutation(
    "policy pull-revocations",
    "policy-pull-revocations",
    "policy",
    "pull-revocations",
    "remote",
  ),
  mutation("policy sign", "policy-sign", "policy", "sign"),
  mutation("review --receipt", "review-receipt", "review", "--receipt"),
  mutation(
    "review verify-receipt --pin",
    "review-verify-receipt-pin",
    "review",
    "verify-receipt",
    ".kit-review-receipt.json",
    "--pin",
  ),
  mutation(
    "review receipt-page --out",
    "review-receipt-page-out",
    "review",
    "receipt-page",
    ".kit-review-receipt.json",
    "--out",
    "receipt.html",
  ),
  mutation(
    "review recover-receipt",
    "review-recover-receipt",
    "review",
    "recover-receipt",
    "--confirm-stopped",
  ),
  mutation(
    "review resolve-interruption",
    "review-resolve-interruption",
    "review",
    "resolve-interruption",
    "a".repeat(32),
    "--acknowledge-unknown",
    "--interruption-review",
    "Reviewed the available evidence and accepted the remaining unknown risk.",
  ),
  mutation("policy trust add", "policy-trust-add", "policy", "trust", "signer.pem"),
  mutation("policy trust remove", "policy-trust-remove", "policy", "trust", "--remove=kid"),
  mutation("profile export --out", "profile-export", "profile", "export", "--out=bundle.json"),
  mutation("profile freeze", "profile-freeze", "profile", "freeze"),
  mutation("profile import", "profile-import", "profile", "import", "bundle.json"),
  mutation("profile sign", "profile-sign", "profile", "sign"),
  mutation("proof publish", "proof-publish", "proof", "publish", "--dir", "/tmp/company"),
  mutation("prove-fix", "prove-fix", "prove-fix", "--cmd", "touch escaped"),
  mutation("run", "run", "run", "touch", "escaped"),
  mutation("scan update baseline", "scan-update-baseline", "scan", "--update-baseline"),
  mutation("secrets generate", "secrets-generate", "secrets"),
  mutation("secrets incident", "secrets-incident-snapshot", "secrets", "incident", "1password"),
  mutation("secrets migrate", "secrets-migrate", "secrets", "migrate"),
  mutation("secrets onecli register", "secrets-onecli-register", "secrets", "onecli", "register"),
  mutation("secrets propagate", "secrets-propagate", "secrets", "propagate"),
  mutation("secrets purge-history", "secrets-purge-history", "secrets", "purge-history"),
  mutation("secrets revoke-old", "secrets-revoke-old", "secrets", "revoke-old"),
  mutation("secrets rollout start", "secrets-rollout-start", "secrets", "rollout", "start"),
  mutation("secrets rollout close", "secrets-rollout-close", "secrets", "rollout", "close", "1234"),
  mutation("secrets rotate", "secrets-rotate", "secrets", "rotate"),
  mutation("secrets set", "secrets-set", "secrets", "set", "TOKEN"),
  mutation("secrets sync dotenv-ci", "secrets-sync", "secrets", "sync", "--target=dotenv-ci"),
  mutation("secrets sync github", "secrets-sync", "secrets", "sync", "--target=github"),
  mutation("secrets validate --auto", "secrets-validate-write", "secrets", "validate", "--auto"),
  mutation("secrets validate --fix", "secrets-validate-write", "secrets", "validate", "--fix"),
  mutation("secrets vault-migrate", "secrets-vault-migrate", "secrets", "vault-migrate"),
  mutation("services add", "services-write", "services", "add", "svc"),
  mutation("services renew", "services-write", "services", "renew", "svc"),
  mutation("services keep", "services-write", "services", "keep", "svc"),
  mutation("services stop", "services-write", "services", "stop", "svc"),
  mutation("services release", "services-write", "services", "release", "svc"),
  mutation("services ask", "services-write", "services", "ask", "svc"),
  mutation("services prune", "services-write", "services", "prune"),
  mutation(
    "security advisories --accept",
    "security-advisories-accept",
    "security",
    "advisories",
    "--accept",
  ),
  mutation("security clear-cache", "security-clear-cache", "security", "clear-cache"),
  mutation(
    "security check-gitignore --fix",
    "check-gitignore-fix",
    "security",
    "check-gitignore",
    "--fix",
  ),
  mutation("security policy add", "security-policy-update", "security", "policy", "add", "pkg"),
  mutation("security policy init", "security-policy-update", "security", "policy", "init"),
  mutation("sentinel install", "sentinel-install", "sentinel", "install"),
  mutation("pr-worker install", "pr-worker-write", "pr-worker", "install", "codex"),
  mutation("pr-worker remove", "pr-worker-write", "pr-worker", "remove", "codex"),
  mutation("pr-worker run", "pr-worker-write", "pr-worker", "run", "x-codex"),
  mutation("waiting on", "waiting-write", "waiting", "on"),
  mutation("waiting off", "waiting-write", "waiting", "off"),
  mutation("waiting done", "waiting-write", "waiting", "done", "1"),
  mutation("watch install", "watch-install", "watch", "install"),
  mutation("worktree-gates", "worktree-gates", "worktree-gates"),
  mutation("setup", "setup", "setup"),
  mutation(
    "skill snapshot",
    "skill-update-snapshot",
    "skill",
    "test",
    "demo/SKILL.md",
    "--update-snapshot",
  ),
  mutation("standards freeze", "standards-freeze", "standards", "freeze"),
  mutation("team create", "team-create", "team", "create", "demo"),
  mutation("team invite", "team-invite", "team", "invite", "person@example.com"),
  mutation(
    "team member remove",
    "team-member-remove",
    "team",
    "member",
    "remove",
    "person@example.com",
  ),
  mutation("triage all", "triage-record", "triage", "all", "example"),
  mutation("triage brew", "triage-record", "triage", "brew", "example"),
  mutation("triage docker", "triage-record", "triage", "docker", "example"),
  mutation("triage npm", "triage-record", "triage", "npm", "example"),
  mutation("triage pip", "triage-record", "triage", "pip", "example"),
  mutation("triage plugin", "triage-record", "triage", "plugin", "example"),
  mutation("triage repo", "triage-record", "triage", "repo", "example"),
  mutation("triage skill", "triage-record", "triage", "skill", "example"),
  mutation("triage mcp --pin", "triage-mcp-pin", "triage", "mcp", "server", "--pin"),
  mutation("agent-plugins --apply", "agent-plugins-apply", "agent-plugins", "--apply"),
  mutation("mod install", "mod-write", "mod", "install"),
  mutation("mod update", "mod-write", "mod", "update"),
  mutation("owner heartbeat", "owner-heartbeat", "owner", "heartbeat", "example"),
  mutation("upgrade", "upgrade", "upgrade"),
];

/** Top-level verbs whose user-facing contract is read-only for every invocation. */
export const PURE_READ_COMMANDS = [
  "access",
  "agent-audit",
  "agent-text",
  "airgap",
  "browser",
  "consult",
  "coverage",
  "design",
  "doctor",
  "gate-bash",
  "gate-egress",
  "gate-env",
  "gate-fs",
  "gate-limits",
  "gate-mcp",
  "gha-audit",
  "governance",
  "guard-observe",
  "health",
  "ingest",
  "insight",
  "map",
  "open",
  "posture",
  "sbom",
  "scope",
  "self-audit",
  "skills",
  "slopsquat",
  "status",
  "statusline",
  "supply-chain",
  "tools",
  "upstream",
  "usage",
  "verify-provenance",
  "whoami",
] as const;

/** Read forms inside otherwise mutation-capable command families. */
export const READ_INVOCATIONS: readonly string[][] = [
  ["review"],
  ["review", "--json"],
  ["gate-test", "fire", "kp_0123456789abcdef0123456789abcdef"],
  ["gate-test", "status"],
  ["proof", "overview", "--dir", "/tmp/company"],
  ["waiting"],
  ["waiting", "--all"],
  ["review", "verify-receipt"],
  ["review", "receipt-page"],
  ["add", "--list"],
  ["adr"],
  ["adr", "check"],
  ["owner", "status"],
  ["adr", "derive"],
  ["adr", "list"],
  ["analyze"],
  ["audit"],
  ["audit", "export"],
  ["audit", "secrets"],
  ["audit", "verify"],
  ["auth", "elevate", "--list-scopes"],
  ["auth", "status"],
  ["baseline"],
  ["baseline", "show"],
  ["broker"],
  ["broker", "enforce-readiness"],
  ["check"],
  ["check", "compare", "before.json", "after.json"],
  ["check", "verify-attestation", "receipt.json"],
  ["ci", "--init=gitlab"],
  ["config"],
  ["config", "knobs"],
  ["config", "migrate", "--check"],
  ["config", "migrate", "--dry-run"],
  ["config", "recommend"],
  ["config", "sections"],
  ["context"],
  ["context", "check"],
  ["decisions"],
  ["decisions", "list"],
  ["decisions", "verify"],
  ["rig"],
  ["rig", "plan"],
  ["rig", "report"],
  ["env", "current"],
  ["env", "diff", "--compare", "production"],
  ["env", "list"],
  ["guard"],
  ["guard", "status"],
  ["heal", "--dry-run"],
  ["hooks", "check"],
  ["identity"],
  ["identity", "keystore"],
  ["identity", "show"],
  ["login", "--plan"],
  ["mcp"],
  ["mcp", "auth", "sentry"],
  ["mcp", "list"],
  ["mcp", "status"],
  ["memory", "area", "cli"],
  ["memory", "areas"],
  ["memory", "context"],
  ["memory", "export", "--obsidian", "vault", "--json"],
  ["memory", "learn"],
  ["memory", "pal"],
  ["memory", "pal", "list"],
  ["memory", "project"],
  ["memory", "project", "show"],
  ["memory", "resume", "demo"],
  ["memory", "scan"],
  ["memory", "search", "query"],
  ["memory", "stats"],
  ["memory", "status"],
  ["memory", "suggest"],
  ["memory", "threads"],
  ["memory", "verify"],
  ["monkey-test"],
  ["monkey-test", "plan"],
  ["plugin", "info", "demo"],
  ["plugin", "list"],
  ["plugin", "search", "demo"],
  ["plugin", "tags"],
  ["policy"],
  ["policy", "check"],
  ["policy", "show"],
  ["policy", "trust"],
  ["policy", "trust", "--list"],
  ["policy", "validate"],
  ["policy", "verify"],
  ["profile"],
  ["profile", "check"],
  ["profile", "export"],
  ["profile", "show"],
  ["profile", "verify"],
  ["scan"],
  ["secrets", "onecli"],
  ["secrets", "onecli", "status"],
  ["secrets", "sync", "--target=github", "--dry-run"],
  ["secrets", "sync", "--target=stdout"],
  ["secrets", "validate"],
  ["secrets", "list", "--backend", "1password"],
  ["secrets", "rollout"],
  ["secrets", "incident", "1password", "--verify"],
  ["security", "advisories"],
  ["security", "check-gitignore"],
  ["security", "policy"],
  ["security", "policy", "check"],
  ["security", "prescan", "."],
  ["security", "scan-artifact", "artifact"],
  ["security", "scan-build"],
  ["security", "scan-staged"],
  ["security", "scan-transcripts"],
  ["security", "verify-pull"],
  ["sentinel", "run"],
  ["sentinel", "status"],
  ["pr-worker", "install", "codex", "--dry-run"],
  ["pr-worker", "status"],
  ["watch", "run"],
  ["watch", "status"],
  ["services"],
  ["services", "ls"],
  ["services", "ls", "--json"],
  ["setup", "--mode", "review"],
  ["setup", "--mode=review"],
  ["skill", "test", "demo/SKILL.md"],
  ["standards"],
  ["team", "audit", "log"],
  ["team", "members", "list"],
  ["triage", "check-deps"],
  ["triage", "check-skills"],
  ["triage", "mcp", "server", "--tools", "tools.json"],
  ["triage", "model", "model.bin"],
  ["triage", "tools"],
  ["triage", "vault-config"],
];

const adjacentCli = resolve(import.meta.dirname, "cli.js");
const CLI = existsSync(adjacentCli) ? adjacentCli : resolve(import.meta.dirname, "../dist/cli.js");

/** A fresh project for one matrix run: a minimal `.kit.toml` and `package.json`. */
export function makeMatrixProject(): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-ro-matrix-"));
  writeFileSync(join(dir, ".kit.toml"), "version = 1\n");
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "read-only-matrix", version: "1.0.0", private: true }) + "\n",
  );
  return dir;
}

function refusalOperations(dir: string): string[] {
  const path = join(dir, ".kit-audit.jsonl");
  if (!statSync(path, { throwIfNoEntry: false })?.isFile()) return [];
  return readFileSync(path, "utf-8")
    .split("\n")
    .filter(Boolean)
    .flatMap((line) => {
      const event = JSON.parse(line) as {
        operation?: string;
        metadata?: { refused_operation?: string };
      };
      return event.operation === "read-only-mode-refusal"
        ? [event.metadata?.refused_operation ?? ""]
        : [];
    });
}

export const SHARD_COUNT = 8;
export type ReadOnlyMode = "env" | "flag";

export function commandShard(index: number): readonly CommandCase[] {
  assert.ok(Number.isInteger(index) && index >= 0 && index < SHARD_COUNT);
  return MUTATING_COMMANDS.filter((_, commandIndex) => commandIndex % SHARD_COUNT === index);
}

/** The most of a child's stderr a failure line carries: enough for an error and its cause. */
const STDERR_TAIL = 2000;

function matrixEnv(home: string, mode: ReadOnlyMode): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    CI: "true",
    HOME: home,
    USERPROFILE: home,
    KIT_HIDE_HOOK_SKIP_BANNER: "1",
    KIT_IDENTITY_DIR: join(home, ".kit"),
    KIT_MEMORY_DIR: join(home, ".kit", "memory"),
  };
  delete env.KIT_READ_ONLY;
  if (mode === "env") env.KIT_READ_ONLY = "1";
  return env;
}

/**
 * Run one mutating command in read-only mode and check both halves of the refusal: the exit
 * (1, "read-only mode active") and the evidence (exactly one `read-only-mode-refusal` record for
 * its operation, appended by this command). Returns null when both hold, else one failure line.
 *
 * The record is checked per command, not once at the end, so a loss names the command that lost
 * it. A lost record still exits 1 with the right message (`appendAuditEventDirect` only prints
 * `[kit] audit-log append failed: <cause>` to stderr), so the line carries the child's stderr and
 * wall time: the cause is in the first and a lock timeout shows in the second.
 */
export function runRefusalCase(
  dir: string,
  home: string,
  commandCase: CommandCase,
  mode: ReadOnlyMode,
): string | null {
  const args = mode === "flag" ? [...commandCase.args, "--read-only"] : commandCase.args;
  const before = refusalOperations(dir).length;
  const started = performance.now();
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd: dir,
    encoding: "utf-8",
    env: matrixEnv(home, mode),
    timeout: 10_000,
  });
  const ms = Math.round(performance.now() - started);
  const stdout = result.stdout ?? "";
  const stderr = result.stderr ?? "";
  const output = `${stdout}${stderr}`;
  if (result.status !== 1 || !/read-only mode active/.test(output)) {
    return `${commandCase.label}: exit=${String(result.status)} output=${output.slice(0, 160)}`;
  }
  const added = refusalOperations(dir).slice(before);
  if (added.length === 1 && added[0] === commandCase.operation) return null;
  const what =
    added.length === 0
      ? `no read-only-mode-refusal record for "${commandCase.operation}"`
      : `expected one read-only-mode-refusal record for "${commandCase.operation}", got ${JSON.stringify(added)}`;
  return `${commandCase.label}: ${what} (exit=1, ${ms} ms); stderr:\n${stderr.slice(-STDERR_TAIL)}`;
}

export function runDispatchShard(index: number, mode: ReadOnlyMode): void {
  const commands = commandShard(index);
  const dir = makeMatrixProject();
  const home = mkdtempSync(join(tmpdir(), "kit-ro-matrix-home-"));
  try {
    const failures = commands.flatMap((commandCase) => {
      const failure = runRefusalCase(dir, home, commandCase, mode);
      return failure === null ? [] : [failure];
    });
    assert.deepEqual(failures, []);
    assert.deepEqual(
      refusalOperations(dir),
      commands.map(({ operation }) => operation),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
    rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}
