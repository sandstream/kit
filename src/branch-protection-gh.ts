import type { ContextConfig } from "./config.js";
import { execPinned } from "./vendor-cli-pin.js";

const LIMIT = 1_000_000;

function cliEnvironment(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  // gh normally prefers environment tokens over its stored login. Keep GH_CONFIG_DIR
  // so the user's selected context still applies. Windows treats names case-insensitively.
  for (const key of Object.keys(env)) {
    if (/^(?:GH_TOKEN|GITHUB_TOKEN|GH_DEBUG|GH_HOST|GH_REPO)$/i.test(key)) delete env[key];
  }
  return { ...env, GH_PROMPT_DISABLED: "1", GH_NO_UPDATE_NOTIFIER: "1" };
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateProject(data: unknown, repo: string) {
  if (
    !object(data) ||
    typeof data.full_name !== "string" ||
    data.full_name.toLowerCase() !== repo.toLowerCase() ||
    typeof data.default_branch !== "string" ||
    !data.default_branch ||
    data.default_branch.split("/").some((part) => !part || part === "." || part === "..") ||
    Array.from(data.default_branch).some((c) => c.charCodeAt(0) <= 32 || c.charCodeAt(0) === 127)
  )
    throw new Error("GitHub repository metadata is incomplete or does not match origin");
}

function isRule(value: unknown): boolean {
  if (!object(value) || typeof value.type !== "string" || !value.type.trim()) return false;
  if (value.type !== "required_status_checks") return true;
  const params = value.parameters;
  return (
    object(params) &&
    typeof params.strict_required_status_checks_policy === "boolean" &&
    Array.isArray(params.required_status_checks) &&
    params.required_status_checks.every(
      (check) => object(check) && typeof check.context === "string" && check.context.trim() !== "",
    )
  );
}

/** One audit, one stored gh login. Callers construct API URLs from a validated GitHub origin. */
export async function githubBranchReader(
  root: string,
  repo: string,
  context: ContextConfig["github"],
  run = execPinned,
) {
  if (
    (context?.org && context.org.toLowerCase() !== repo.split("/")[0].toLowerCase()) ||
    (context?.remote && context.remote.toLowerCase() !== "github.com/" + repo.toLowerCase())
  ) {
    throw new Error("GitHub origin does not match the project");
  }
  const base = "repos/" + repo;
  const env = cliEnvironment();
  async function get(path: string): Promise<unknown> {
    const { stdout } = await run(
      "gh",
      [
        "api",
        "--hostname",
        "github.com",
        "--method",
        "GET",
        "-H",
        "X-GitHub-Api-Version: 2022-11-28",
        path,
      ],
      { cwd: root, env, timeout: 10_000, maxBuffer: LIMIT, windowsHide: true },
    );
    if (Buffer.byteLength(stdout) > LIMIT)
      throw new Error("GitHub response exceeds the size limit");
    const data: unknown = JSON.parse(stdout);
    if (path === base) validateProject(data, repo);
    if (
      path.startsWith(base + "/rules/branches/") &&
      (!Array.isArray(data) || !data.every(isRule))
    ) {
      throw new Error("GitHub branch rules are unreadable");
    }
    return data;
  }

  const account = await get("user");
  if (
    !object(account) ||
    typeof account.login !== "string" ||
    !account.login.trim() ||
    (context?.user && account.login.toLowerCase() !== context.user.toLowerCase())
  ) {
    throw new Error("GitHub CLI login is missing or does not match the project");
  }

  // The four checks read the same default branch and rules. Share both successes and
  // failures for this invocation only. A second audit must ask GitHub again.
  const cache = new Map<string, Promise<unknown>>();
  return {
    read(url: string) {
      const prefix = "https://api.github.com/";
      const path = url.slice(prefix.length);
      if (!url.startsWith(prefix) || (path !== base && !path.startsWith(base + "/"))) {
        throw new Error("GitHub request outside origin");
      }
      const result = cache.get(path) ?? get(path);
      cache.set(path, result);
      return result;
    },
  };
}
