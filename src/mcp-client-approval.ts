/**
 * Per-client approval registry for remote `kit mcp` connections.
 *
 * Stores explicitly approved and revoked remote MCP client IDs in `~/.kit/mcp-clients.json`
 * (`0o600`). Fail-closed: an unknown, empty, or revoked client is always refused, and an
 * approved client carrying `allowedTools` may only invoke listed tools.
 */
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { secureFile } from "./utils/secure-perms.js";

interface ApprovedMcpClient {
  id: string;
  approvedAt: string;
  allowedTools?: string[];
  revokedAt?: string;
}

interface McpClientStore {
  version: 1;
  clients: Record<string, ApprovedMcpClient>;
}

interface StoreOptions {
  storePath?: string;
  nowIso?: string;
}

const CLIENT_ID_RE = /^[A-Za-z0-9._:@/-]{1,128}$/;

function defaultStorePath(): string {
  return join(homedir(), ".kit", "mcp-clients.json");
}

function normalizeClientId(raw: string): string | null {
  const id = raw.trim();
  return CLIENT_ID_RE.test(id) ? id : null;
}

async function readStore(storePath: string): Promise<McpClientStore> {
  try {
    const raw = await readFile(storePath, "utf-8");
    const parsed = JSON.parse(raw) as Partial<McpClientStore>;
    if (parsed && typeof parsed.clients === "object" && parsed.clients !== null) {
      return { version: 1, clients: { ...parsed.clients } };
    }
  } catch {
    /* missing or unreadable store starts empty (fail-closed) */
  }
  return { version: 1, clients: {} };
}

async function writeStore(storePath: string, store: McpClientStore): Promise<void> {
  await mkdir(dirname(storePath), { recursive: true, mode: 0o700 });
  await writeFile(storePath, `${JSON.stringify(store, null, 2)}\n`, {
    encoding: "utf-8",
    mode: 0o600,
  });
  secureFile(storePath);
}

/** Approve a remote MCP client ID with optional tool allowlist. */
export async function approveMcpClient(
  clientId: string,
  opts: StoreOptions & { allowedTools?: readonly string[] } = {},
): Promise<ApprovedMcpClient> {
  const id = normalizeClientId(clientId);
  if (!id) throw new Error(`invalid MCP client id '${clientId}'`);
  const path = opts.storePath ?? defaultStorePath();
  const store = await readStore(path);
  const tools = opts.allowedTools?.map((t) => t.trim()).filter(Boolean);
  const entry: ApprovedMcpClient = {
    id,
    approvedAt: opts.nowIso ?? new Date().toISOString(),
    ...(tools && tools.length > 0 ? { allowedTools: [...new Set(tools)].sort() } : {}),
  };
  store.clients[id] = entry;
  await writeStore(path, store);
  return entry;
}

/** Revoke a previously approved remote MCP client ID (persisted so replays stay denied). */
export async function revokeMcpClient(
  clientId: string,
  opts: StoreOptions = {},
): Promise<ApprovedMcpClient | null> {
  const id = normalizeClientId(clientId);
  if (!id) return null;
  const path = opts.storePath ?? defaultStorePath();
  const store = await readStore(path);
  const existing = store.clients[id];
  if (!existing) return null;
  const revoked: ApprovedMcpClient = {
    ...existing,
    revokedAt: opts.nowIso ?? new Date().toISOString(),
  };
  store.clients[id] = revoked;
  await writeStore(path, store);
  return revoked;
}

/** List all approved and revoked remote MCP clients sorted by id. */
export async function listMcpClients(opts: StoreOptions = {}): Promise<ApprovedMcpClient[]> {
  const store = await readStore(opts.storePath ?? defaultStorePath());
  return Object.values(store.clients).sort((a, b) => a.id.localeCompare(b.id));
}

/** Fail-closed check: true ONLY when `clientId` is approved, not revoked, and permitted for `toolName`. */
export async function checkMcpClientApproval(
  clientId: string,
  toolName?: string,
  opts: StoreOptions = {},
): Promise<{ allowed: boolean; reason: string }> {
  const id = normalizeClientId(clientId);
  if (!id) return { allowed: false, reason: "missing or invalid MCP client id" };
  const store = await readStore(opts.storePath ?? defaultStorePath());
  const entry = store.clients[id];
  if (!entry) {
    return {
      allowed: false,
      reason: `MCP client '${id}' is not approved (run: kit mcp approve-client ${id})`,
    };
  }
  if (entry.revokedAt) {
    return { allowed: false, reason: `MCP client '${id}' was revoked at ${entry.revokedAt}` };
  }
  if (toolName && entry.allowedTools && !entry.allowedTools.includes(toolName)) {
    return {
      allowed: false,
      reason: `MCP client '${id}' is not approved for tool '${toolName}'`,
    };
  }
  return { allowed: true, reason: `approved MCP client '${id}'` };
}
