/**
 * `kit upgrade` command + self-upgrade helpers — extracted from cli.ts
 * (5.0-alpha god-module split).
 *
 * `cmdUpgrade` is the top-level entry (COMMANDS dispatch table). `selfUpgrade`
 * is also invoked from cli.ts's default auto-update flow, and the two npm-error
 * helpers are re-exported from cli.ts for upgrade-self-error.test.ts — so all
 * four are exported. Imports only sibling core modules, never cli.ts.
 */
import { c } from "../utils/colors.js";
import { hasFlag, unknownFlags, GLOBAL_FLAGS } from "../utils/flags.js";
import { loadConfig } from "../config.js";
import { resolveConfigPath } from "../cli-shared.js";
import { readkitMeta, updateSkillsLock, updateCliLock } from "../lock.js";
import { isLockMismatchError, resolveLockEntries } from "../tool-inventory.js";

/**
 * Detect the npm global-install permission failure (EACCES / EPERM writing into
 * a root-owned prefix). This is the #1 cause of `npm i -g` failures and the raw
 * "Command failed" message gives no hint, so we sniff the combined message +
 * stderr for the well-known signatures.
 */
export function isNpmPermissionError(text: string): boolean {
  return /\bEACCES\b|\bEPERM\b|permission denied|operation not permitted|EACCES: permission/i.test(
    text,
  );
}

/**
 * The documented remediation for an `npm -g` EACCES: switch to a user-owned
 * prefix instead of `sudo` (sudo-installed globals leave root-owned files that
 * break every later install). Returns ready-to-print lines.
 */
export function npmPermissionRemediation(): string[] {
  return [
    `${c.yellow}This is an npm permission error (EACCES) — npm cannot write to its global prefix.${c.reset}`,
    `${c.dim}Do NOT use sudo. Point npm at a user-owned prefix, then re-run the upgrade:${c.reset}`,
    `  ${c.bold}npm config set prefix ~/.npm-global${c.reset}`,
    `  ${c.bold}export PATH=~/.npm-global/bin:$PATH${c.reset}  ${c.dim}# add to your ~/.zshrc or ~/.bashrc${c.reset}`,
    `  ${c.bold}kit upgrade --self${c.reset}`,
  ];
}

/**
 * Governed self-upgrade: kit triages its OWN npm package before installing a new
 * version of itself. WATERTIGHT — an untriaged kit is never installed; offline /
 * triage-unavailable → blocked (fail-closed). The raw `npm i -g sandstream-kit`
 * is still available to the user, but that path is outside kit's governance.
 */
export async function selfUpgrade(): Promise<boolean> {
  const { gateInstall } = await import("../triage-gate.js");
  console.log(`${c.dim}Triaging sandstream-kit before upgrading itself…${c.reset}`);
  const verdict = await gateInstall("npm:sandstream-kit");
  if (verdict.decision === "blocked") {
    const signed = await signedReleaseVersion(gateInstall);
    if (signed) return await installKit(`sandstream-kit@${signed}`);
    console.error(`${c.red}✗ self-upgrade blocked: ${verdict.reason}${c.reset}`);
    console.error(
      `${c.dim}kit will not install an untriaged version of itself. Get online with the triage skill installed, then retry.${c.reset}`,
    );
    return false;
  }
  console.log(`${c.green}✓${c.reset} ${verdict.reason} — upgrading…\n`);
  return await installKit("sandstream-kit@latest");
}

/**
 * The version a signed release lets through the cooling period, or null. Only for a user who lists
 * a trusted tag signer in ~/.kit/defaults.toml (src/self-upgrade-release.ts). Triage still runs on
 * that exact version, with cooling as the only check turned off.
 */
async function signedReleaseVersion(
  gate: (tool: string) => Promise<{ decision: "pass" | "blocked"; reason: string }>,
): Promise<string | null> {
  const release = await import("../self-upgrade-release.js");
  const signers = release.loadTrustedTagSigners();
  if (signers.length === 0) return null;
  const version = await release.latestPublishedVersion();
  if (!version) return null;
  console.log(
    `${c.dim}Checking whether ${version} is a release signed by a trusted key…${c.reset}`,
  );
  const proof = await release.verifySignedRelease(version, signers);
  if (!proof.ok) {
    console.error(`${c.yellow}! signed release not accepted: ${proof.reason}${c.reset}`);
    return null;
  }
  console.log(
    `${c.green}✓${c.reset} tag v${version} is signed by ${proof.signer}, and its npm provenance names that tag: cooling waived for ${version}`,
  );
  const verdict = await release.withoutCooling(() => gate(`npm:sandstream-kit@${version}`));
  if (verdict.decision === "blocked") {
    console.error(`${c.red}✗ triage of the signed release failed: ${verdict.reason}${c.reset}`);
    return null;
  }
  return version;
}

/**
 * The new kit brings its Claude Code mod (`kit mod update`, src/bundled-mod.ts). It runs the NEW
 * binary: this process is still the old kit. A mod that is not installed stays so; a failure here
 * leaves the upgrade itself standing.
 */
async function updateMod(exec: typeof import("../utils/exec.js").exec): Promise<void> {
  try {
    // npm replaced the files under this script's path, so they are the new kit's; Node runs them
    // directly, which also works on Windows, where `kit` is a .cmd shim execFile cannot start.
    const cli = process.argv[1] ?? "";
    const { stdout } = await exec(process.execPath, [cli, "mod", "update"], { timeout: 180_000 });
    if (stdout.trim()) console.log(stdout.trimEnd());
  } catch {
    console.log(`${c.dim}The mod was not updated; run kit mod update.${c.reset}`);
  }
}

async function refreshWrapper(): Promise<void> {
  try {
    const { existsSync } = await import("node:fs");
    const { ensureKitWrapper, kitWrapperPath } = await import("../kit-wrapper.js");
    if (!existsSync(kitWrapperPath())) return;
    const res = ensureKitWrapper();
    if (res.action === "updated" || res.action === "written") {
      console.log(`${c.dim}✓ managed kit wrapper refreshed (${res.path})${c.reset}`);
    }
  } catch {
    console.log(
      `${c.dim}The managed kit wrapper was not refreshed; run kit agent-config.${c.reset}`,
    );
  }
}

async function installKit(spec: string): Promise<boolean> {
  try {
    const { exec } = await import("../utils/exec.js");
    await exec("npm", ["install", "-g", spec], {
      timeout: 180_000,
      env: { ...process.env },
    });
    console.log(
      `\n${c.green}${c.bold}✓ kit upgraded${c.reset} — run ${c.bold}kit --version${c.reset} to confirm.`,
    );
    // The RUNNING process is still the old version — without this, the exit
    // banner would announce "Update available: old → new" right after a
    // successful upgrade, reading as "the upgrade didn't take".
    const { suppressUpdateNotice } = await import("../update-check.js");
    suppressUpdateNotice();
    await refreshWrapper();
    await updateMod(exec);
    return true;
  } catch (err: unknown) {
    const { redactSecrets } = await import("../utils/redactSecrets.js");
    const msg = err instanceof Error ? err.message : String(err);
    // promisified execFile attaches the child's stderr to the error object
    const stderr =
      typeof (err as { stderr?: unknown })?.stderr === "string"
        ? (err as { stderr: string }).stderr
        : "";
    const combined = `${msg}\n${stderr}`;
    console.error(`${c.red}✗ npm install failed: ${redactSecrets(msg.split("\n")[0])}${c.reset}`);
    if (stderr.trim()) {
      console.error(`${c.dim}${redactSecrets(stderr.trim())}${c.reset}`);
    }
    if (isNpmPermissionError(combined)) {
      console.error();
      for (const line of npmPermissionRemediation()) console.error(line);
    } else {
      console.error(
        `${c.dim}If this persists, install manually: ${c.reset}${c.bold}npm install -g sandstream-kit@latest${c.reset}`,
      );
    }
    return false;
  }
}

/**
 * Every flag `kit upgrade` honors. `--self` is the only one the command reads;
 * the globals are honored by cli.ts / config.ts for every command.
 */
const UPGRADE_FLAGS = ["--self", ...GLOBAL_FLAGS] as const;

export async function cmdUpgrade(): Promise<boolean> {
  console.log(`${c.bold}${c.cyan}kit upgrade${c.reset}`);
  console.log(`${c.dim}${"─".repeat(50)}${c.reset}\n`);

  // A typo'd flag must not silently become a DIFFERENT operation. `kit upgrade
  // --self.` (trailing period) missed the exact-match in hasFlag, fell through
  // to the lock-file path, and rewrote every `installedAt` in .kit/cli-lock.json
  // to "now" while installing nothing — reported as a successful upgrade.
  const bad = unknownFlags(process.argv, UPGRADE_FLAGS);
  if (bad.length > 0) {
    const plural = bad.length > 1 ? "s" : "";
    console.error(`${c.red}unknown flag${plural} for kit upgrade: ${bad.join(", ")}${c.reset}`);
    console.error(`${c.dim}accepted: ${UPGRADE_FLAGS.join(" ")}${c.reset}`);
    return false;
  }

  if (hasFlag(process.argv, "--self")) {
    return await selfUpgrade();
  }

  const config = await loadConfig(resolveConfigPath());

  // Lock what is actually installed. A declared `latest` and an assumed mise
  // source are requests, not provenance evidence.
  let tools: Awaited<ReturnType<typeof resolveLockEntries>>;
  try {
    tools = config.tools ? await resolveLockEntries(config.tools) : {};
  } catch (err) {
    if (!isLockMismatchError(err)) throw err;
    for (const m of err.mismatches) {
      console.error(
        `${c.red}✗ ${m.name}: installed ${m.installed} does not satisfy ${m.required}${c.reset}`,
      );
    }
    console.error(`${c.dim}Lock files not written. Run kit install, then kit upgrade.${c.reset}`);
    return false;
  }
  // Skills lock only after the tool lock is known to be writable: a refusal writes nothing.
  const skills: Record<string, string> = {};
  if (config.skills?.required) {
    Object.assign(skills, config.skills.required);
  }
  if (config.skills?.optional) {
    Object.assign(skills, config.skills.optional);
  }

  const kitMeta = await readkitMeta();
  await updateSkillsLock(skills, kitMeta?.name ? `${kitMeta.name}@${kitMeta.version}` : undefined);

  await updateCliLock(tools);

  console.log(`${c.green}✓${c.reset} Updated lock files from .kit.toml\n`);

  console.log(
    `${c.dim}Run ${c.reset}${c.bold}kit install${c.reset}${c.dim} to install updated tools${c.reset}`,
  );
  console.log(
    `${c.dim}Run ${c.reset}${c.bold}kit skills${c.reset}${c.dim} to check skill status${c.reset}\n`,
  );

  return true;
}
