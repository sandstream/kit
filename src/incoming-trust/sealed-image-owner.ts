import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { lstatSync, readFileSync, renameSync, writeFileSync, type BigIntStats } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { ReadOnlyImageOptions } from "./sealed-image-macos.js";

export interface ImageOwnerRequest {
  workspace: string;
  claim: string;
  device: string;
  inode: string;
  parent: number;
}

export type ImageMountRequest = ReadOnlyImageOptions & { source: string };

const cleanupSteps = [
  "verify-workspace",
  "detach-image",
  "inspect-mount",
  "remove-workspace",
] as const;
export type ImageCleanupStep = (typeof cleanupSteps)[number];

export class ImageCleanupFailure extends Error {
  constructor(readonly cleanupStep: ImageCleanupStep) {
    super(`Disk image cleanup failed (${cleanupStep})`);
  }
}

function assertCleanupStatus(status: string | undefined): void {
  const step = cleanupSteps.find((value) => status === `cleanup-failed:${value}`);
  if (step) throw new ImageCleanupFailure(step);
  if (status?.startsWith("cleanup-failed")) throw new Error("Disk image cleanup failed");
}

export function imageOwnerPaths(workspace: string) {
  return {
    claim: join(workspace, "image-claim"),
    image: join(workspace, "candidate.dmg"),
    mount: join(workspace, "mounted"),
    ownerPid: join(workspace, "image-owner-pid"),
    status: join(workspace, "image-status"),
    request: join(workspace, "image-request"),
  };
}

export function ownedWorkspace(request: ImageOwnerRequest): BigIntStats | undefined {
  const info = lstatSync(request.workspace, { bigint: true, throwIfNoEntry: false });
  if (
    info &&
    (!info.isDirectory() ||
      info.ino.toString() !== request.inode ||
      info.dev.toString() !== request.device)
  )
    throw new Error("Disk image workspace changed");
  return info;
}

function childRunning(pid: number): boolean {
  try {
    const answer = execFileSync("/bin/ps", ["-o", "ppid=,state=", "-p", String(pid)], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      env: { LC_ALL: "C" },
      timeout: 2000,
    });
    const [parent, state] = answer.trim().split(/\s+/);
    return Number(parent) === process.pid && !!state && !state.startsWith("Z");
  } catch {
    return false;
  }
}

function waitForOwner<T>(pid: number, read: () => T | undefined): T {
  const wait = new Int32Array(new SharedArrayBuffer(4));
  const expires = performance.now() + 120_000;
  for (;;) {
    for (let attempts = 0; attempts < 5; attempts++) {
      const value = read();
      if (value !== undefined) return value;
      Atomics.wait(wait, 0, 0, 50);
    }
    if (performance.now() >= expires || !childRunning(pid)) {
      const last = read();
      if (last !== undefined) return last;
      throw new Error("Disk image owner unavailable");
    }
  }
}

export function readImageMessage(path: string): string | undefined {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return undefined;
  }
}

export function publishImageMessage(path: string, value: string): void {
  const temporary = path + ".tmp";
  writeFileSync(temporary, value, { flag: "wx", mode: 0o600 });
  renameSync(temporary, path);
}

/** The child owns every native operation for this workspace, including recovery after Kit exits. */
export function startImageOwner(workspace: string, identity: BigIntStats, hostExecutable: string) {
  const request: ImageOwnerRequest = {
    workspace,
    claim: randomBytes(32).toString("hex"),
    device: identity.dev.toString(),
    inode: identity.ino.toString(),
    parent: process.pid,
  };
  const paths = imageOwnerPaths(workspace);
  writeFileSync(paths.claim, request.claim, { flag: "wx", mode: 0o600 });
  const worker = fileURLToPath(new URL("./sealed-image-owner-worker.js", import.meta.url));
  const child = spawn(hostExecutable, [worker, JSON.stringify(request)], {
    env: { PATH: "/usr/bin:/bin", LANG: "C" },
    stdio: ["pipe", "ignore", "ignore"],
    detached: true,
  });
  child.on("error", () => {});
  child.stdin.on("error", () => {});
  child.unref();
  const pid = child.pid;
  if (pid === undefined) {
    child.stdin.destroy();
    throw new Error("Could not start disk image owner");
  }
  return {
    awaitReady: () =>
      waitForOwner(pid, () => {
        const recorded = readImageMessage(paths.ownerPid);
        if (recorded === undefined) return undefined;
        if (recorded !== String(pid)) throw new Error("Disk image owner identity changed");
        return true;
      }),
    mount: (mount: ImageMountRequest) => {
      publishImageMessage(paths.request, JSON.stringify(mount));
      return waitForOwner(pid, () => {
        if (!ownedWorkspace(request)) throw new Error("Disk image owner could not mount image");
        const volume = readImageMessage(paths.status);
        if (volume === undefined || volume === "attaching") return undefined;
        if (!/^disk\d+s\d+$/.test(volume)) throw new Error("Disk image owner refused mount");
        return volume;
      });
    },
    assertRunning: () => {
      if (!childRunning(pid)) throw new Error("Disk image owner stopped");
    },
    release: () => {
      // Closing the pipe signals release without writing into a workspace the child may be removing.
      child.stdin.destroy();
      waitForOwner(pid, () => {
        if (!ownedWorkspace(request)) return true;
        assertCleanupStatus(readImageMessage(paths.status));
        return undefined;
      });
    },
  };
}
