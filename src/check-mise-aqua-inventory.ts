import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";

import type { ScannerGap } from "./check-scanner-evidence.js";
import { readRegularFileDigest, sameFileObservation } from "./regular-file-digest.js";

const VERSION = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const SHA256 = /^[a-f0-9]{64}$/;
const COMPONENT = /^[a-z0-9]+(?:-[a-z0-9]+)*$/u;
const MAX_BINARY_BYTES = 256 * 1024 * 1024;
const unavailable: ScannerGap = {
  status: "unavailable",
  reason: "the pinned mise Aqua installation could not be read or changed during observation",
};

type Roots = { home: string; env: NodeJS.ProcessEnv };
type Pin = { version: string; size: number; sha256: string };
type Layout = { directory: string; executable: string };
type Directory = { path: string; stat: BigIntStats };
type Observation =
  | { kind: "match"; path: string; unchanged: () => boolean }
  | { kind: "mismatch" }
  | { kind: "gap"; gap: ScannerGap };

class InstallationGap extends Error {
  constructor(readonly gap: ScannerGap) {
    super(gap.reason);
  }
}

function fail(status: ScannerGap["status"], reason: string): never {
  throw new InstallationGap({ status, reason });
}

function absoluteDirectoryPath(path: string): string {
  if (!isAbsolute(path) || path.split(sep).includes("..")) {
    fail("unsupported", "the mise installs directory does not have a supported absolute path");
  }
  // Removing the trailing separator ensures lstat observes a final symlink.
  return resolve(path);
}

function installRoot({ home, env }: Roots): string {
  if (env.MISE_INSTALLS_DIR) return absoluteDirectoryPath(env.MISE_INSTALLS_DIR);
  if (env.MISE_DATA_DIR) return join(absoluteDirectoryPath(env.MISE_DATA_DIR), "installs");
  const data = env.XDG_DATA_HOME || join(absoluteDirectoryPath(home), ".local", "share");
  return join(absoluteDirectoryPath(data), "mise", "installs");
}

function physicalDirectory(path: string): Directory {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat) fail("missing", "the pinned mise Aqua installation was not found");
  if (!stat.isDirectory()) {
    fail("unsupported", "the pinned mise Aqua installation uses a nonphysical directory");
  }
  return { path, stat };
}

function physicalBinary(path: string): BigIntStats {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat) fail("missing", "the pinned mise Aqua binary was not found");
  if (!stat.isFile() || stat.nlink !== 1n) {
    fail("unsupported", "the pinned mise Aqua binary is not a singly linked regular file");
  }
  return stat;
}

function hasEntry(path: string): boolean {
  return lstatSync(path, { throwIfNoEntry: false }) !== undefined;
}

function validPin(pin: Pin): boolean {
  return (
    pin.version.length <= 64 &&
    VERSION.test(pin.version) &&
    Number.isSafeInteger(pin.size) &&
    pin.size > 0 &&
    pin.size <= MAX_BINARY_BYTES &&
    SHA256.test(pin.sha256)
  );
}

function verifyInput(pin: Pin, { directory, executable }: Layout): void {
  if (process.platform === "win32") {
    fail("unsupported", "the pinned mise Aqua layout is only supported on POSIX");
  }
  if (!validPin(pin)) fail("unsupported", "the mise Aqua release pin is not supported");
  if (
    directory.length > 96 ||
    !directory.startsWith("aqua-") ||
    !COMPONENT.test(directory) ||
    executable.length > 64 ||
    !COMPONENT.test(executable)
  ) {
    fail("unsupported", "the pinned mise Aqua installation uses unsupported path components");
  }
}

/** Observe one physical installation from a release pin without resolving or invoking a tool. */
export function observeMiseAquaInstallation(pin: Pin, roots: Roots, layout: Layout): Observation {
  try {
    verifyInput(pin, layout);
    const requested = physicalDirectory(installRoot(roots));
    const canonical = physicalDirectory(realpathSync.native(requested.path));
    if (!sameFileObservation(requested.stat, canonical.stat)) {
      return { kind: "gap", gap: unavailable };
    }
    const tool = physicalDirectory(join(canonical.path, layout.directory));
    const slot = physicalDirectory(join(tool.path, pin.version));
    const directories = [requested, canonical, tool, slot];
    const incomplete = join(slot.path, "incomplete");
    const alternateBins = join(slot.path, ".mise-bins");
    if (hasEntry(incomplete)) {
      fail("partial", "the pinned mise Aqua installation is marked incomplete");
    }
    if (hasEntry(alternateBins)) {
      fail("unsupported", "the pinned mise Aqua installation uses an alternate bin layout");
    }

    const path = join(slot.path, layout.executable);
    const stat = physicalBinary(path);

    const unchanged = (): boolean => {
      try {
        return (
          realpathSync.native(requested.path) === canonical.path &&
          directories.every(({ path, stat }) =>
            sameFileObservation(stat, physicalDirectory(path).stat),
          ) &&
          !hasEntry(incomplete) &&
          !hasEntry(alternateBins) &&
          sameFileObservation(stat, lstatSync(path, { bigint: true }))
        );
      } catch {
        return false;
      }
    };
    if (!unchanged()) return { kind: "gap", gap: unavailable };
    const executable = (stat.mode & 0o111n) !== 0n;
    // An attested binary must be unprivileged and writable only by its owner.
    const unsafeMode = (stat.mode & 0o6022n) !== 0n;
    const matches =
      executable &&
      !unsafeMode &&
      stat.size === BigInt(pin.size) &&
      readRegularFileDigest(path, stat, pin.size).sha256 === pin.sha256;
    if (!unchanged()) return { kind: "gap", gap: unavailable };
    return matches ? { kind: "match", path, unchanged } : { kind: "mismatch" };
  } catch (error) {
    return { kind: "gap", gap: error instanceof InstallationGap ? error.gap : unavailable };
  }
}
