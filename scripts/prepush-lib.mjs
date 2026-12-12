// Pure helpers for scripts/prepush.mjs, kept apart so they can be tested without running a build.

/** Declared packages whose installed version differs from package-lock.json. */
export function versionMismatches(pkg, lock, installed) {
  const names = new Set([
    ...Object.keys(pkg.dependencies ?? {}),
    ...Object.keys(pkg.devDependencies ?? {}),
  ]);
  const out = [];
  for (const name of [...names].sort()) {
    const locked = lock.packages?.[`node_modules/${name}`]?.version;
    if (!locked) continue; // a local or workspace package the lockfile does not version
    const have = installed(name);
    if (have !== locked) out.push({ name, installed: have, locked });
  }
  return out;
}

/** Compiled tests to run for the changed files: each changed source's own test, or the test itself. */
export function testsForChanged(changed, exists) {
  const out = [];
  for (const file of changed) {
    const norm = file.split("\\").join("/");
    let test;
    const rootMatch = /^src\/(.+)\.ts$/.exec(norm);
    const pkgMatch = /^packages\/([^/]+)\/src\/(.+)\.ts$/.exec(norm);
    if (rootMatch) {
      if (rootMatch[1].endsWith(".test-support") || rootMatch[1].endsWith(".d")) continue;
      const base = rootMatch[1].endsWith(".test")
        ? rootMatch[1].slice(0, -".test".length)
        : rootMatch[1];
      test = `dist/${base}.test.js`;
    } else if (pkgMatch) {
      const [, pkg, rel] = pkgMatch;
      if (rel.endsWith(".test-support") || rel.endsWith(".d")) continue;
      const base = rel.endsWith(".test") ? rel.slice(0, -".test".length) : rel;
      test = `packages/${pkg}/dist/${base}.test.js`;
    } else {
      continue;
    }
    if (exists(test) && !out.includes(test)) out.push(test);
  }
  return out;
}

/** Failing findings in a `kit review --json` report, minus the checks named as known. Exact names only. */
export function failedChecks(report, allow) {
  const known = new Set(allow);
  const out = [];
  for (const stage of report.stages ?? []) {
    for (const f of stage.findings ?? []) {
      if (f.status === "fail" && !known.has(f.name)) {
        out.push({ stage: stage.stage, name: f.name, detail: f.detail ?? "" });
      }
    }
  }
  return out;
}

export function parseArgs(argv) {
  const out = { allow: [], strict: false, skip: [], semgrepAll: false };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--strict") out.strict = true;
    else if (argv[i] === "--semgrep-all") out.semgrepAll = true;
    else if (argv[i] === "--allow" && argv[i + 1] !== undefined) out.allow.push(argv[++i]);
    else if (argv[i] === "--skip" && argv[i + 1] !== undefined) out.skip.push(argv[++i]);
  }
  return out;
}

/** CLAUDE.md forbids a session URL in public PR text and in commit messages. */
export function sessionUrlIn(text) {
  return /claude\.ai\/code\/session_/.test(text);
}

/** The `git log` format {@link commitsWithSessionUrl} reads: short hash, NUL, message, RS. */
export const COMMIT_LOG_FORMAT = "%h%x00%B%x1e";

/** Short hashes of the commits in `git log --format=COMMIT_LOG_FORMAT` output whose message holds a session URL. */
export function commitsWithSessionUrl(log) {
  const out = [];
  for (const record of log.split("\x1e")) {
    const at = record.indexOf("\0");
    if (at < 0) continue;
    if (sessionUrlIn(record.slice(at + 1))) out.push(record.slice(0, at).trim());
  }
  return out;
}

/** `owner/repo` of a GitHub remote: https, ssh, or a proxy URL whose path ends in owner/repo. */
export function githubRepo(remoteUrl) {
  const m = /[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/.exec(remoteUrl.trim());
  return m ? { owner: m[1], repo: m[2] } : undefined;
}

/**
 * `gh api` arguments that list the open PRs from `branch` over REST (GraphQL, behind `gh pr view`,
 * can be refused). The query goes in `-f` fields, so no `&` reaches a Windows shell.
 */
export function openPrArgs({ owner, repo }, branch) {
  const fields = ["-f", "state=open", "-f", `head=${owner}:${branch}`];
  return ["api", "-X", "GET", `repos/${owner}/${repo}/pulls`, ...fields];
}

/**
 * The PR-text verdict from that lookup. A lookup that failed or returned something other than a
 * list did not check anything, so it is "not run", never a pass.
 */
export function prTextVerdict(lookup) {
  const notRun = {
    notRun: true,
    warn: "  could not look up this branch's PR with `gh api`: the PR text was not checked",
  };
  if (!lookup.ok) return notRun;
  let prs;
  try {
    prs = JSON.parse(lookup.stdout);
  } catch {
    return notRun;
  }
  if (!Array.isArray(prs)) return notRun;
  if (prs.length === 0) return { ok: true, warn: "  no open PR for this branch" };
  const hit = prs.some((pr) => sessionUrlIn(`${pr?.title ?? ""}\n${pr?.body ?? ""}`));
  if (!hit) return { ok: true };
  return {
    ok: false,
    detail: "  the PR title or body holds a session URL: remove it (CLAUDE.md, Public artifacts)",
  };
}

/** The report in `kit review --json` output, which may carry a banner before it and warnings after it. */
export function parseReviewJson(text) {
  const from = text.indexOf("{");
  const to = text.lastIndexOf("}");
  if (from < 0 || to < from) return undefined;
  try {
    return JSON.parse(text.slice(from, to + 1));
  } catch {
    return undefined;
  }
}

/** The Semgrep version CI installs, read from the workflow so the local run cannot drift from it. */
export function pinnedSemgrepVersion(workflow) {
  return /semgrep==(\d+\.\d+\.\d+)/.exec(workflow)?.[1];
}

/** The rule packs CI scans with, read from the `for config in ...; do` loop of the workflow. */
export function semgrepPacks(workflow) {
  const m = /for config in ([^;]+); do/.exec(workflow);
  return m ? m[1].trim().split(/\s+/) : [];
}

/** A `.semgrepignore` glob as a regex over one path segment or, with an inner `/`, a whole path. */
function ignoreGlob(glob) {
  const body = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]");
  return new RegExp(`^${body}$`);
}

/**
 * Whether `.semgrepignore` (gitignore syntax) excludes a repository-relative `/` path. CI scans the
 * repository, so Semgrep applies the file; prepush passes changed files as explicit targets, which
 * Semgrep scans even when ignored. A `.github/` workflow then reached rules CI never runs on it.
 * Covers the forms the file uses: `dir/`, `name`, `*.ext` and anchored `a/b` paths; `!` re-includes
 * are not supported and are skipped, which can only scan more.
 */
export function semgrepIgnored(path, ignoreText) {
  const segments = path.split("/");
  return ignoreText.split("\n").some((raw) => ignoreLineMatches(raw.trim(), segments));
}

/** Whether one `.semgrepignore` line excludes the path given as its `/` segments. */
function ignoreLineMatches(line, segments) {
  if (!line || line.startsWith("#") || line.startsWith("!")) return false;
  const dirOnly = line.endsWith("/");
  const pattern = line.replace(/^\//, "").replace(/\/$/, "");
  const re = ignoreGlob(pattern);
  // A dir-only pattern names a directory, so it never matches the path's own last segment.
  const last = dirOnly ? segments.length - 1 : segments.length;
  if (pattern.includes("/") || line.startsWith("/")) {
    // Anchored: the pattern matches a leading run of segments.
    return segments.slice(0, last).some((_, i) => re.test(segments.slice(0, i + 1).join("/")));
  }
  return segments.slice(0, last).some((segment) => re.test(segment));
}

/** The version in `semgrep --version` output, which may carry an update banner before it. */
export function semgrepVersionFrom(output) {
  const lines = output.split("\n").map((l) => l.trim());
  return lines.reverse().find((l) => /^\d+\.\d+\.\d+$/.test(l));
}

const ANSI = /\u001b\[[0-9;]*m/g;

/** The files listed under the unit-test coverage row of `kit check --category tests` output. */
export function untestedFiles(output) {
  const out = [];
  let inRow = false;
  for (const line of output.replace(ANSI, "").split("\n")) {
    if (line.includes("unit-test coverage")) {
      inRow = true;
      continue;
    }
    if (!inRow) continue;
    const m = /^\s*-\s+(\S+)\s*$/.exec(line);
    if (m) out.push(m[1]);
    else inRow = false;
  }
  return out;
}

/** The failing rules in the output of `kit self-audit --format=github`, one line each. */
export function selfAuditErrors(output) {
  return output
    .split("\n")
    .filter((line) => line.startsWith("::error::"))
    .map((line) => line.slice("::error::".length).trim());
}

/**
 * Run async task thunks with at most `limit` in flight, returning results in input order.
 * @template T
 * @param {readonly (() => Promise<T>)[]} tasks
 * @param {number} limit
 * @returns {Promise<T[]>}
 */
export async function runBounded(tasks, limit) {
  if (tasks.length === 0) return [];
  const cap = Math.max(1, Math.min(limit, tasks.length));
  const out = new Array(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const i = next++;
      out[i] = await tasks[i]();
    }
  };
  await Promise.all(Array.from({ length: cap }, worker));
  return out;
}
