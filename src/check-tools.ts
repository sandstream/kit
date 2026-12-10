import type { ToolConfig } from "./config.js";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve as resolvePath } from "node:path";
import { exec } from "./utils/exec.js";
import { resolveToolBin } from "./utils/resolveTool.js";
import { isBatchFile, parseNpmShim, shimTargetPath } from "./utils/win-npm-shim.js";
import { resolveBinary } from "./upstream-runtimes.js";
import { classifyToolPath, type ToolSource } from "./tool-provenance.js";
import { blockedByTriageNote } from "./tool-blocked.js";
import { isPresencePin, probeName, versionSatisfies } from "./tool-inventory.js";

export { isPresencePin };
import type { DriftVerdict } from "./tool-latest.js";

/** Resolve a tool name to its executable path (mise-first), or null. */
export type ToolResolver = (tool: string) => Promise<string | null>;

export interface ToolStatus {
  name: string;
  required: string;
  installed: string | null;
  /** Satisfies the declared pin. Unchanged meaning — every existing consumer reads this. */
  ok: boolean;
  /**
   * Set when the tool is missing AND `kit install` would refuse it: a bare name has no triage
   * path. "not installed" alone reads as a forgotten install, not as a refused one.
   */
  blockedByTriage?: string;
  /** Resolved executable path, when known. */
  path?: string;
  /** Which installer owns that path (measured, never assumed). */
  source?: ToolSource;
  /**
   * Set when the tool was found but mise does not manage it (mise absent, or mise does not know
   * the tool): the version came from the binary on PATH, so nothing enforces the pin. Before this,
   * such a tool read `not installed` whenever kit's PATH lookup failed (#43's Windows runner has
   * no mise; a PATH without `which`/`where` did the same on Linux).
   */
  unmanaged?: string;
  /**
   * Currency, for a pin that promises it (`latest`). `undefined` when the pin does not ask:
   * an exact pin is about matching, not about being newest.
   *
   * `behind` is a WARNING, not a failure — the tool works, it is just old. But it must be
   * visible: `✓ vercel 53.1.1 (need latest)` was printed for six majors of drift (#500).
   * `unknown` carries the reason the lookup could not answer, and never reads as current.
   */
  currency?: DriftVerdict;
}

/** How a `latest` pin gets its answer. Injected so `checkTools` stays offline in tests. */
export type CurrencyChecker = (
  tool: string,
  source: ToolSource,
  installed: string | null,
  path?: string | null,
) => Promise<DriftVerdict>;

/** What `checkTools` reads besides the resolver. Injected so tests run with or without mise. */
export interface CheckToolsOptions {
  /** The project root: a binary inside it is never run (a planted `node_modules/.bin/node`). */
  cwd?: string;
  /** The environment whose PATH the fallback walks. */
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  /** mise's project-pinned version of a tool, or null when mise is absent or does not pin it. */
  miseCurrent?: (tool: string) => Promise<string | null>;
}

async function defaultMiseCurrent(tool: string): Promise<string | null> {
  // `mise current` gives the project-pinned version directly when the tool is declared in the
  // project's mise config. Absent mise and an unpinned tool both land in the catch.
  try {
    const { stdout } = await exec("mise", ["current", tool], { timeout: 10_000 });
    return stdout.trim().split(/\s+/)[0] || null;
  } catch {
    return null;
  }
}

function isInside(child: string, parent: string): boolean {
  const rel = relative(resolvePath(parent), resolvePath(child));
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * How to run `bin` without a shell. A Windows `.cmd`/`.bat` shim cannot be `execFile`d (EINVAL,
 * CVE-2024-27980), so kit reads the shim and runs the file it starts (`utils/win-npm-shim.ts`),
 * a JS entry under kit's own `process.execPath`. A shim kit cannot read is not run: null.
 */
function launchFor(
  bin: string,
  platform: NodeJS.Platform,
): { file: string; prefix: string[] } | null {
  if (platform !== "win32" || !isBatchFile(bin)) return { file: bin, prefix: [] };
  let text: string;
  try {
    text = readFileSync(bin, "utf8");
  } catch {
    return null;
  }
  const parsed = parseNpmShim(text);
  if (!parsed.ok) return null;
  const target = shimTargetPath(parsed.target, dirname(bin), join);
  return parsed.target.runner === "node"
    ? { file: process.execPath, prefix: [target] }
    : { file: target, prefix: [] };
}

/** `<bin> --version`, first version token. Null when it did not run; "unknown" when it printed none. */
async function readVersion(bin: string, platform: NodeJS.Platform): Promise<string | null> {
  const launch = launchFor(bin, platform);
  if (!launch) return null;
  try {
    const { stdout, stderr } = await exec(launch.file, [...launch.prefix, "--version"], {
      timeout: 10_000,
    });
    const match = `${stdout}\n${stderr}`.match(/(\d+[\d.]*)/);
    return match ? match[1] : "unknown";
  } catch {
    return null;
  }
}

/**
 * Where a declared tool is: the resolver's answer (`resolveToolBin`: `mise which`, then
 * `which`/`where`), else kit's own PATH walk (`resolveBinary`), which spawns no finder, so a host
 * without `which`/`where` on PATH (or without mise) still finds the binary. Neither answer may lie
 * inside the project: a binary planted in the repository is never the one that runs.
 */
async function locateTool(
  probe: string,
  resolver: ToolResolver,
  cwd: string,
  env: NodeJS.ProcessEnv,
): Promise<string | null> {
  const viaResolver = await resolver(probe);
  if (viaResolver && !isInside(viaResolver, cwd)) return viaResolver;
  return resolveBinary(probe, env.PATH ?? env.Path, cwd);
}

/** The warning for a tool found on PATH that mise does not manage. */
function unmanagedNote(name: string, installed: string): string {
  return `${name} ${installed} found on PATH, not managed by mise; the pin is not enforced`;
}

/** Where a tool was found and what it reported, before the pin is applied. */
interface Located {
  pinned: string | null;
  path?: string;
  installed: string | null;
}

async function locateAndRead(
  name: string,
  resolve: ToolResolver,
  options: CheckToolsOptions,
): Promise<Located> {
  const pinned = await (options.miseCurrent ?? defaultMiseCurrent)(name);
  // The executable, not the declaration: `aqua:aquasecurity/trivy` resolves as `trivy`. The
  // version read used the raw declaration, so a backend-prefixed tool on PATH read
  // "not installed" while its path (and source) were printed beside it.
  const cwd = options.cwd ?? process.cwd();
  const path =
    (await locateTool(probeName(name), resolve, cwd, options.env ?? process.env)) ?? undefined;
  const platform = options.platform ?? process.platform;
  const installed = pinned ?? (path ? await readVersion(path, platform) : null);
  return { pinned, path, installed };
}

export async function checkTools(
  tools: ToolConfig,
  resolve: ToolResolver = resolveToolBin,
  currency?: CurrencyChecker,
  options: CheckToolsOptions = {},
): Promise<ToolStatus[]> {
  const results: ToolStatus[] = [];

  for (const [name, required] of Object.entries(tools)) {
    const { pinned, path, installed } = await locateAndRead(name, resolve, options);
    const ok = installed !== null && versionSatisfies(installed, required);
    const source = path ? classifyToolPath(path, { home: homedir() }).source : undefined;
    // mise manages the tool when it pins it, or when the binary is mise's own. A version that
    // misses the pin fails exactly as a mise mismatch does, so only a satisfied pin warns here.
    const unmanaged =
      ok && installed !== null && pinned === null && source !== "mise"
        ? unmanagedNote(name, installed)
        : undefined;
    // Only a pin that PROMISES currency pays for a lookup. An exact pin says nothing about
    // being newest, and asking anyway would put the network on the gate's critical path.
    const drift =
      currency && required === "latest"
        ? await currency(name, source ?? "unknown", installed, path ?? null)
        : undefined;
    results.push({
      name,
      required,
      installed,
      ok,
      path,
      source,
      ...(unmanaged ? { unmanaged } : {}),
      currency: drift,
      blockedByTriage: blockedByTriageNote(name, installed),
    });
  }

  return results;
}
