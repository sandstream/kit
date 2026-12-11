// `kit sbom` command — extracted from cli.ts (incremental split).
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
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
    const { agentToolchainComponents, discoverAgentToolchain, discoverUserMcpServers } =
      await import("../agent-sbom.js");
    const { sbomMountInputs } = await import("../mcp-mounts.js");
    const project = discoverAgentToolchain(cwd);
    // User-level MCP servers (`~/.claude.json`, `$CODEX_HOME/config.toml`) run in this project
    // too; they are listed with `kit:scope` `user` or `local`, read as `kit agent-audit` reads them.
    const user = discoverUserMcpServers(cwd, homedir(), process.env);
    // Live MCP filesystem mounts (Linux only) are components; their warnings go to stderr.
    const mcpMounts = sbomMountInputs((line, warn) =>
      console.error(`${warn ? c.yellow : c.dim}sbom --agent: ${line}${c.reset}`),
    );
    components.push(
      ...agentToolchainComponents({
        ...project,
        mcpServers: [...project.mcpServers, ...user],
        mcpMounts,
      }),
    );
  }

  const crypto = cbom ? await cryptoUses(cwd) : undefined;
  console.log(
    JSON.stringify(fmt === "spdx" ? toSpdx(components) : toCycloneDX(components, crypto), null, 2),
  );
  return true;
}
