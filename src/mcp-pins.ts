import { constants, lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { open, rename, unlink } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { isReadOnlyMode } from "./read-only-mode.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { writeFileExclusive } from "./utils/exclusive-file.js";
import { parseJsonObject } from "./utils/json-object.js";
import { sameIdentity } from "./utils/same-file.js";

const PIN_FILE = ".kit-mcp-pins.json";
const LIMIT = 8 * 1024 * 1024;
const ATTEMPTS = 50;
const WINDOWS_REPLACE_ERRORS = process.platform === "win32" ? ["EPERM", "EACCES", "EBUSY"] : [];

export interface McpPin {
  hash: string;
  toolCount: number;
  pinnedAt: string;
  instructionsHash?: string;
}

type PinSnapshot = { pins: Map<string, McpPin>; stat?: BigIntStats };

function validPin(value: unknown): value is McpPin {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const { hash, toolCount, pinnedAt, instructionsHash } = value as Partial<McpPin>;
  return (
    typeof hash === "string" &&
    /^[a-f0-9]{64}$/.test(hash) &&
    typeof toolCount === "number" &&
    Number.isSafeInteger(toolCount) &&
    toolCount >= 0 &&
    typeof pinnedAt === "string" &&
    (instructionsHash === undefined ||
      (typeof instructionsHash === "string" && /^[a-f0-9]{64}$/.test(instructionsHash)))
  );
}

function readPins(path: string): PinSnapshot {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  const pins = new Map<string, McpPin>();
  if (!stat) return { pins };
  if (!stat.isFile() || stat.nlink !== 1n)
    throw new Error("The MCP pin file is not a regular private copy.");
  const bytes = readRegularFileBytesIfPresent(path, LIMIT, stat);
  if (!bytes) throw new Error("The MCP pin file changed during the read.");
  const parsed = parseJsonObject(bytes, LIMIT);
  if ("issues" in parsed) throw new Error("The MCP pin file is malformed.");
  for (const [server, value] of Object.entries(parsed.value)) {
    if (!validPin(value)) throw new Error("The MCP pin file contains a malformed record.");
    pins.set(server, value);
  }
  return { pins, stat };
}

export function readMcpPin(root: string, server: string): McpPin | undefined {
  return readPins(join(root, PIN_FILE)).pins.get(server);
}

function samePin(before: McpPin | undefined, after: McpPin | undefined): boolean {
  return (
    before?.hash === after?.hash &&
    before?.toolCount === after?.toolCount &&
    before?.pinnedAt === after?.pinnedAt &&
    before?.instructionsHash === after?.instructionsHash
  );
}

async function retryFileOperation(
  operation: () => Promise<void>,
  retryOn: readonly string[],
): Promise<void> {
  for (let attempt = 1; ; attempt++) {
    try {
      await operation();
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (!code || !retryOn.includes(code) || attempt >= ATTEMPTS) throw error;
    }
    await delay(20);
  }
}

function assertDestination(path: string, before?: BigIntStats): void {
  const after = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!before && !after) return;
  if (!before || !after || !sameFileObservation(before, after)) {
    throw new Error("The MCP pin file changed before replacement.");
  }
}

async function fillStage(path: string, owner: BigIntStats, content: string): Promise<BigIntStats> {
  const flags = constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const handle = await open(path, flags);
  try {
    if (!sameFileObservation(owner, await handle.stat({ bigint: true }))) {
      throw new Error("The MCP pin stage was replaced.");
    }
    assertDestination(path, owner);
    await handle.writeFile(content, "utf8");
    await handle.sync();
    return await handle.stat({ bigint: true });
  } finally {
    await handle.close();
  }
}

/** Serialize cooperating writers and publish a complete pin file by renaming within one filesystem. */
export async function saveMcpPin(
  root: string,
  server: string,
  expected: McpPin | undefined,
  pin: McpPin,
): Promise<void> {
  if (isReadOnlyMode()) throw new Error("Read-only mode refuses to update MCP pins.");
  if (!validPin(pin)) throw new Error("The proposed MCP pin record is malformed.");
  const path = join(realpathSync(root), PIN_FILE);
  // The staged file is also the exclusive writer lease. Rename publishes it and releases
  // the lease in the same operation. Leave an interrupted lease for inspection.
  const stage = path + ".pending";
  await retryFileOperation(() => writeFileExclusive(stage, "", 0o600), ["EEXIST"]);
  const owner = lstatSync(stage, { bigint: true });
  if (!owner.isFile() || owner.nlink !== 1n || owner.size !== 0n)
    throw new Error("The MCP pin stage was replaced.");
  let published = false;
  try {
    const { pins, stat } = readPins(path);
    if (!samePin(expected, pins.get(server)))
      throw new Error("This server's MCP pin changed. Retry triage.");
    pins.set(server, pin);
    const json = JSON.stringify(Object.fromEntries(pins), null, 2) + "\n";
    if (Buffer.byteLength(json) > LIMIT)
      throw new Error("The MCP pin file exceeds its size limit.");
    const entry = await fillStage(stage, owner, json);
    await retryFileOperation(async () => {
      assertDestination(path, stat);
      assertDestination(stage, entry);
      await rename(stage, path);
    }, WINDOWS_REPLACE_ERRORS);
    published = true;
  } finally {
    if (!published) {
      await retryFileOperation(async () => {
        if (sameIdentity(owner, lstatSync(stage, { bigint: true, throwIfNoEntry: false })))
          await unlink(stage);
      }, WINDOWS_REPLACE_ERRORS);
    }
  }
}
