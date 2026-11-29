/**
 * The mise fork loop: an `npm:` tool pinned to `latest` in a mise config while `npm` on PATH is
 * mise's own shim.
 *
 * To resolve `latest` for an `npm:` tool, mise (v2026.6.11, `src/backend/npm.rs`) runs
 * `npm view <pkg> dist-tags --json` with the first `npm` on PATH. When that `npm` is mise's shim,
 * the shim resolves the toolset again, which runs `npm view` again, without bound. Every `npm`
 * command, and every `mise` command that resolves the toolset, can start it. One machine had 4,425
 * orphaned `npm view` processes in under a minute and needed a reboot. Older kit releases wrote
 * such entries (`mise use npm:x@latest`, without `--path`, from the home folder).
 *
 * The `pipx:` backend is not covered: mise reads PyPI over HTTP for it (`src/backend/pipx.rs`),
 * so a `pipx:` tool at `latest` starts no subprocess and cannot loop.
 *
 * The row reads files only. It never runs mise or npm, because either could start the loop.
 * `kit fix` (`pinMiseLatest`) pins each entry to the version installed under mise's data folder.
 */
import { existsSync, lstatSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { scannerEvidence } from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import type { HitlBlock } from "./hitl.js";
import { inspectMiseConfigs, miseConfigLabel, replaceMiseConfig } from "./mise-latest-config.js";
import { reportedPositionOrLabels } from "./reported-source-evidence.js";
import { c } from "./utils/colors.js";
import { identityOf, sameIdentity } from "./utils/same-file.js";

export { globalMiseConfig, latestNpmTools } from "./mise-latest-config.js";

/** Where the check looks. Injected so tests use a temp folder and never the real machine. */
export interface MiseLatestEnv {
  env: NodeJS.ProcessEnv;
  home: string;
  platform: NodeJS.Platform;
}

const defaultEnv = (): MiseLatestEnv => ({
  env: process.env,
  home: homedir(),
  platform: process.platform,
});

const NAME = "mise npm: tools at latest";
const PATTERN = "mise-npm-latest";

/** mise's data folder (installs, shims). */
function miseDataDir(e: MiseLatestEnv): string {
  const set = e.env.MISE_DATA_DIR?.trim();
  if (set) return set;
  if (e.platform === "win32") return join(e.env.LOCALAPPDATA?.trim() || e.home, "mise");
  return join(e.env.XDG_DATA_HOME?.trim() || join(e.home, ".local", "share"), "mise");
}

/**
 * mise's `npm` shim, when it exists and mise's shims folder is on PATH; otherwise null.
 *
 * Not "the first `npm` on PATH": kit usually runs under a node that mise started, and mise puts
 * that node's own bin folder (with a real `npm`) ahead of everything for the child process. Kit's
 * PATH then hides the shim that the user's shell, and mise's own `npm view`, find first. Measured:
 * the shell resolved `npm` to the shim while `node -e` saw the real npm first. So the check asks
 * whether the shim exists and its folder is on PATH at all.
 */
function miseNpmShim(e: MiseLatestEnv): string | null {
  const shims = join(miseDataDir(e), "shims");
  const shimsId = identityOf(shims);
  const onPath = (e.env.PATH ?? e.env.Path ?? "")
    .split(delimiter)
    .filter(Boolean)
    .some((dir) => sameIdentity(identityOf(dir), shimsId));
  if (!onPath) return null;
  const names = e.platform === "win32" ? ["npm.cmd", "npm.exe", "npm"] : ["npm"];
  for (const name of names) {
    const path = join(shims, name);
    if (existsSync(path)) return path;
  }
  return null;
}

/** The folder name mise installs a tool under: `npm:@scope/pkg` → `npm-scope-pkg`. */
function installFolder(tool: string): string {
  return tool.replace(/@/g, "").replace(/[:/\\]/g, "-");
}

function semverParts(v: string): number[] {
  return v.split(/[.+-]/).map((p) => Number.parseInt(p, 10) || 0);
}

/** The newest version installed under mise's data folder, skipping mise's alias links. */
export function installedMiseVersion(dataDir: string, tool: string): string | null {
  const dir = join(dataDir, "installs", installFolder(tool));
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return null;
  }
  const real = entries.filter((v) => {
    if (!/^\d+\.\d+\.\d+$/.test(v)) return false;
    try {
      const info = lstatSync(join(dir, v));
      return info.isDirectory() && !info.isSymbolicLink();
    } catch {
      return false;
    }
  });
  real.sort((a, b) => {
    const [x, y] = [semverParts(a), semverParts(b)];
    for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return y[i] - x[i];
    return 0;
  });
  return real[0] ?? null;
}

/** The `kit check` row (security dimension, category supply-chain). Reads files only. */
export function checkMiseLatest(
  cwd: string,
  e: MiseLatestEnv = defaultEnv(),
): SecurityCheckResult[] {
  const base = { category: "supply-chain", name: NAME } as const;
  const { hits: found, gap } = inspectMiseConfigs(cwd, e.env, e.home);
  if (found.length === 0) {
    return [
      scannerEvidence(
        { ...base, status: "pass", detail: "no mise config in scope pins an npm: tool to latest" },
        0,
        gap,
      ),
    ];
  }
  const label = (file: string) => miseConfigLabel(file, cwd, e.home);
  const list = found.map((h) => `${h.tool} in ${label(h.file)}`).join(", ");
  const shim = miseNpmShim(e);
  if (!shim) {
    return [
      scannerEvidence(
        {
          ...base,
          status: "pass",
          detail: `${list} at latest, but mise has no npm shim on PATH here, so mise cannot loop on it`,
        },
        0,
        gap,
      ),
    ];
  }
  const data = miseDataDir(e);
  const pins = found.map((h) => {
    const v = installedMiseVersion(data, h.tool);
    return v ? `${h.tool} → ${v}` : `${h.tool} (not installed: pin an exact version by hand)`;
  });
  const findingSources = found.map(({ file, line }) => ({
    severity: "high" as const,
    evidence: reportedPositionOrLabels(label(file), line, PATTERN),
  }));
  const locationGap = findingSources.some(({ evidence }) => evidence.status !== "located");
  return [
    scannerEvidence(
      {
        ...base,
        status: "warn",
        severity: "high",
        hasFindings: true,
        detail:
          `${list} at "latest" while mise's npm shim (${label(shim)}) is on PATH. ` +
          "To resolve latest, mise runs `npm view <pkg> dist-tags --json` through that shim, which " +
          "resolves the toolset again: a fork loop that can start thousands of processes when the " +
          "network is slow",
        suggestion: `Run \`kit fix\` to pin each to its installed version (${pins.join(", ")}).`,
        findingSources,
      },
      found.length,
      gap ??
        (locationGap
          ? { status: "partial", reason: "could not verify every active version location" }
          : undefined),
    ),
  ];
}

export type PinOutcome =
  { file: string; tool: string; to: string } | { file: string; tool: string; reason: string };

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

type ConfigHit = ReturnType<typeof inspectMiseConfigs>["hits"][number];

function pinMiseTool(hit: ConfigHit, lines: string[], data: string, label: string): PinOutcome {
  const { file, tool, line } = hit;
  const version = installedMiseVersion(data, tool);
  if (!version)
    return { file, tool, reason: `${tool} is not installed; set an exact version in ${label}` };
  const index = (line ?? 0) - 1;
  const before = lines[index] ?? "";
  const pattern = new RegExp(
    `^([ \\t]*(["'])${escapeRe(tool)}\\2[ \\t]*=[ \\t]*)(["'])latest\\3(?=[ \\t]*(?:#|\\r?$))`,
  );
  const after = before.replace(
    pattern,
    (_m, head: string, _q: string, quote: string) => `${head}${quote}${version}${quote}`,
  );
  if (before === after)
    return {
      file,
      tool,
      reason: `${tool} is not a plain "latest" string; set ${version} in ${label} by hand`,
    };
  lines[index] = after;
  return { file, tool, to: version };
}

function pinMiseFile(hits: ConfigHit[], data: string, label: string): PinOutcome[] {
  const { source, text } = hits[0];
  const lines = text.split("\n");
  const outcomes = hits.map((hit) => pinMiseTool(hit, lines, data, label));
  if (!outcomes.some((outcome) => "to" in outcome) || replaceMiseConfig(source, lines.join("\n")))
    return outcomes;
  return outcomes.map((outcome) =>
    "to" in outcome
      ? {
          file: outcome.file,
          tool: outcome.tool,
          reason: "could not replace the observed configuration",
        }
      : outcome,
  );
}

/**
 * Pin each `npm:` tool at `latest` to its installed version, in place. Only the plain string form
 * (`"npm:x" = "latest"`) is rewritten; a table or list form is reported for a hand edit. Comments
 * and every other line stay as they are. Refused in read-only mode.
 */
export async function pinMiseLatest(
  cwd: string,
  e: MiseLatestEnv = defaultEnv(),
): Promise<PinOutcome[]> {
  const { hits: found } = inspectMiseConfigs(cwd, e.env, e.home);
  if (found.length === 0) return [];
  const { isReadOnlyMode, refuseWrite } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    const refusal = await refuseWrite("mise-pin-latest", { tools: found.map((h) => h.tool) });
    return [
      { file: found[0].file, tool: found.map((h) => h.tool).join(", "), reason: refusal.reason },
    ];
  }
  const data = miseDataDir(e);
  const byFile = new Map<string, typeof found>();
  for (const hit of found) byFile.set(hit.file, [...(byFile.get(hit.file) ?? []), hit]);
  return [...byFile].flatMap(([file, tools]) =>
    pinMiseFile(tools, data, miseConfigLabel(file, cwd, e.home)),
  );
}

/** What `kit fix` prints and records for a confirmed fork loop risk. */
export async function migrateMiseLatest(
  cwd: string,
  e: MiseLatestEnv = defaultEnv(),
): Promise<{ lines: string[]; fixed: number; manual: Omit<HitlBlock, "owner">[] }> {
  const out = { lines: [] as string[], fixed: 0, manual: [] as Omit<HitlBlock, "owner">[] };
  if (!checkMiseLatest(cwd, e)[0]?.hasFindings) return out;
  for (const o of await pinMiseLatest(cwd, e)) {
    if ("to" in o) {
      out.fixed++;
      out.lines.push(`  ${c.green}✓${c.reset} ${o.tool}  pinned  latest → ${o.to} in ${o.file}`);
      continue;
    }
    out.lines.push(`  ${c.red}✗${c.reset} ${o.tool}  ${o.reason}`);
    out.manual.push({
      blocker: `${o.tool} is pinned to latest in a mise config while mise's npm shim is on PATH`,
      reason: "mise resolves npm: latest by running npm view through its own shim, which loops",
      steps: [o.reason, "Run `kit check --category security`."],
      respondWith: `${o.tool} pinned to an exact version`,
      agentContinuesWith: "kit check --category security",
    });
  }
  return out;
}
