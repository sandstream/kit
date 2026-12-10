import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { ejectReadOnlyImage } from "./sealed-image-macos.js";
import { imageOwnerPaths, readImageMessage } from "./sealed-image-owner.js";

function probeNativeImageTool(): boolean {
  if (process.platform !== "darwin") return false;
  const help = spawnSync("/usr/sbin/diskutil", ["image", "create", "from", "--help"], {
    encoding: "utf8",
    timeout: 2000,
  });
  if (help.stdout?.includes("diskutil image create from") !== true) return false;
  // Hosted macOS VMs (e.g. GitHub Actions macos-15 under Virtualization.framework) ship the
  // diskutil CLI subcommand but fail UDRO creation with "The disk image format is not supported
  // by this OS". Probe an actual empty UDRO image once so unsupported VM guests skip honestly.
  const dir = mkdtempSync(join(tmpdir(), "kit-dmg-probe-"));
  try {
    const src = join(dir, "src");
    const dmg = join(dir, "probe.dmg");
    mkdirSync(src, { mode: 0o700 });
    const wait = new Int32Array(new SharedArrayBuffer(4));
    for (const delay of [100, 300, 0]) {
      const created = spawnSync(
        "/usr/sbin/diskutil",
        ["image", "create", "from", "--format", "UDRO", src, dmg],
        { encoding: "utf8", timeout: 15_000 },
      );
      if (created.status === 0) return true;
      const out = `${created.stderr ?? ""}\n${created.stdout ?? ""}`;
      const dissent =
        /com\.apple\.DiskImages2\.ErrorDomain (?:error |Code=)156\b|Dissented with status 0xC010\b/i.test(
          out,
        );
      if (!dissent || delay === 0) return false;
      rmSync(dmg, { force: true });
      Atomics.wait(wait, 0, 0, delay);
    }
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A supported OS can still have an older diskutil, or run in a VM guest that forbids UDRO images. */
export const hasNativeImageTool = probeNativeImageTool();

export function fixtureImageOwnerPid(work: string): number | undefined {
  const pid = readImageMessage(imageOwnerPaths(work).ownerPid);
  return pid && /^[1-9]\d*$/.test(pid) ? Number(pid) : undefined;
}

function ownerIsRunning(work: string): boolean {
  const pid = fixtureImageOwnerPid(work);
  if (!pid) return false;
  const result = spawnSync("/bin/ps", ["-o", "state=,args=", "-p", String(pid)], {
    encoding: "utf8",
    timeout: 2000,
  });
  if (result.error) throw result.error;
  const line = result.stdout.trim();
  return (
    !line.startsWith("Z") && line.includes("sealed-image-owner-worker.js") && line.includes(work)
  );
}

export function fixtureImageIsAttaching(work: string): boolean {
  const owner = fixtureImageOwnerPid(work);
  if (!owner) return false;
  const rows = execFileSync("/bin/ps", ["-ax", "-o", "ppid=,args="], { encoding: "utf8" });
  return rows.split("\n").some((row) => {
    const fields = row.trim().split(/\s+/, 5);
    return (
      Number(fields[0]) === owner &&
      fields[1] === "/usr/sbin/diskutil" &&
      fields[2] === "image" &&
      fields[3] === "attach" &&
      row.endsWith(imageOwnerPaths(work).image)
    );
  });
}

async function rescueFixtureImage(work: string): Promise<void> {
  const limit = AbortSignal.timeout(25_000);
  while (ownerIsRunning(work)) await pause(50, undefined, { signal: limit });
  const { image } = imageOwnerPaths(work);
  if (existsSync(image)) ejectReadOnlyImage(image, work);
}

/** Rescue only images created under this test's own private temporary root. */
export async function ejectFixtureImages(scratch: string): Promise<void> {
  const workspaces = readdirSync(scratch)
    .filter((name) => /^kit-incoming-sealed-[a-zA-Z0-9]+$/.test(name))
    .map((name) => join(scratch, name));
  const results = await Promise.allSettled(workspaces.map(rescueFixtureImage));
  const failures = results.flatMap((result) =>
    result.status === "rejected" ? [result.reason] : [],
  );
  if (failures.length) throw new AggregateError(failures, "Could not eject test images");
}
