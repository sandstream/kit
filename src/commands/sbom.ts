// `kit sbom` command — extracted from cli.ts (incremental split).
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { c } from "../utils/colors.js";
import { flagValue, hasFlag } from "../utils/flags.js";
import type { Component } from "../sbom.js";
import type { CryptoUse } from "../crypto-inventory.js";

const USAGE = "usage: kit sbom [--format cyclonedx|spdx] [--agent] [--cbom]";

/** Library components from `package-lock.json`; null when there is none to read. */
async function lockfileComponents(cwd: string): Promise<Component[] | null> {
  const { lockComponents } = await import("../sbom.js");
  const { parseLockPkgs } = await import("../supply-chain.js");
  let lock: Parameters<typeof parseLockPkgs>[0];
  try {
    lock = JSON.parse(readFileSync(resolve(cwd, "package-lock.json"), "utf8"));
  } catch {
    return null;
  }
  return lockComponents(parseLockPkgs(lock));
}

/**
 * `--cbom`: the crypto inventory `kit check` uses. An incomplete walk still prints what it
 * found, says what it missed on stderr and exits 1, so a partial CBOM never reads as complete.
 */
async function cryptoUses(cwd: string): Promise<CryptoUse[]> {
  const { inventoryCrypto } = await import("../check-crypto-inventory.js");
  const inv = inventoryCrypto(cwd);
  if (inv.oversized.length)
    console.error(
      `${c.yellow}cbom: ${inv.oversized.length} file(s) over the size bound were not read: ${inv.oversized.join(", ")}${c.reset}`,
    );
  if (inv.gaps.length) {
    console.error(`${c.red}cbom: incomplete inventory: ${inv.gaps.join("; ")}${c.reset}`);
    process.exitCode = 1;
  }
  return inv.uses;
}

export async function cmdSbom(): Promise<boolean> {
  const fmt = (flagValue(process.argv, "--format") ?? "cyclonedx").toLowerCase();
  const cbom = hasFlag(process.argv, "--cbom");
  if ((fmt !== "cyclonedx" && fmt !== "spdx") || (cbom && fmt === "spdx")) {
    const why = cbom && fmt === "spdx" ? " (--cbom writes CycloneDX 1.6 only)" : "";
    console.error(`${c.red}${USAGE}${why}${c.reset}`);
    process.exitCode = 1;
    return false;
  }
  const { toCycloneDX, toSpdx } = await import("../sbom.js");
  const cwd = process.cwd();
  const fromLock = await lockfileComponents(cwd);
  if (!fromLock && !cbom) {
    console.error(`${c.red}no package-lock.json found — SBOM needs a committed lockfile${c.reset}`);
    process.exitCode = 1;
    return false;
  }
  // A CBOM of a project without an npm lockfile (Python, Go, Java) still lists its algorithms.
  if (!fromLock)
    console.error(`${c.yellow}cbom: no package-lock.json; no library components${c.reset}`);
  const components: Component[] = fromLock ?? [];

  // --agent (G5): also inventory the agent toolchain — skills, MCP servers, plugins —
  // which no lockfile lists. Opt-in so the default BOM is unchanged. Discovery is
  // shared with `kit insight` (agent-sbom.discoverAgentToolchain) so both see the
  // same loaded set.
  if (hasFlag(process.argv, "--agent")) {
    const { agentToolchainComponents, discoverAgentToolchain } = await import("../agent-sbom.js");
    const { liveMcpMounts, mountDetail, MOUNT_WARNING } = await import("../mcp-mounts.js");
    // Live MCP filesystem mounts (Linux only): each is a component, and its warning goes to stderr.
    const live = liveMcpMounts();
    const mcpMounts = live.mounts.map((m) => ({ name: m.mountPoint, source: mountDetail(m) }));
    components.push(...agentToolchainComponents({ ...discoverAgentToolchain(cwd), mcpMounts }));
    for (const m of live.mounts)
      console.error(
        `${c.yellow}sbom --agent: MCP mount at ${m.mountPoint}: ${MOUNT_WARNING}${c.reset}`,
      );
    if (live.gap) console.error(`${c.dim}sbom --agent: ${live.gap}${c.reset}`);
  }

  const crypto = cbom ? await cryptoUses(cwd) : undefined;
  console.log(
    JSON.stringify(fmt === "spdx" ? toSpdx(components) : toCycloneDX(components, crypto), null, 2),
  );
  return true;
}
