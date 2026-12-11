/**
 * Live MCP filesystem mounts, read from Linux's `/proc/self/mountinfo` (kit-research `mcpfs-vs-kit`).
 *
 * A tool such as `openai/mcpfs` mounts an MCP server as a filesystem: resources become files under
 * `resources/`, and each MCP tool becomes an executable under `tools/` that calls the server when
 * run. The harness then sees a shell command on a path, never an `mcp__<server>__<tool>` call, so
 * kit's MCP-name refusals and matchers do not see the tool, `kit sbom --agent` listed no server,
 * and the network leaves from the mount daemon, not from a tool call.
 *
 * A mount is listed when:
 * - its source or filesystem type names a known MCP mount tool (`MCP_MOUNT_TOOLS`), or
 * - its mount point holds a `tools/` directory with at least one executable file next to a
 *   `resources/` directory (the mcpfs layout), whatever program serves it.
 *
 * mountinfo is read with `fs`, never through a shell. The layout probe stats two directories per
 * mount and reads at most `MAX_TOOL_ENTRIES` names; pseudo and network filesystems are not probed,
 * so a stalled network share cannot hang the audit.
 *
 * **Linux only.** macOS and Windows have no `/proc/self/mountinfo`; on them the reader returns a
 * named gap instead of an empty list, and nothing is claimed about their mounts.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";

/** Programs that mount MCP servers as a filesystem, matched in a mount's source or type. */
const MCP_MOUNT_TOOLS: readonly string[] = ["mcpfs"];

/** How many entries of a `tools/` directory are looked at. */
const MAX_TOOL_ENTRIES = 256;

/** Filesystems whose mount points are not probed for the layout: kernel pseudo-fs and network shares. */
const NOT_PROBED = new Set([
  "proc",
  "sysfs",
  "cgroup",
  "cgroup2",
  "devpts",
  "devtmpfs",
  "mqueue",
  "securityfs",
  "debugfs",
  "tracefs",
  "pstore",
  "bpf",
  "configfs",
  "fusectl",
  "hugetlbfs",
  "binfmt_misc",
  "autofs",
  "rpc_pipefs",
  "nsfs",
  "nfs",
  "nfs4",
  "cifs",
  "smb3",
  "9p",
  "ceph",
  "fuse.sshfs",
  "fuse.rclone",
  "fuse.s3fs",
  "fuse.gcsfuse",
]);

export interface MountEntry {
  mountPoint: string;
  fsType: string;
  source: string;
}

/** `\040` and the other octal escapes mountinfo uses for space, tab, newline and backslash. */
function unescape(field: string): string {
  return field.replace(/\\([0-7]{3})/g, (_, oct: string) => String.fromCharCode(parseInt(oct, 8)));
}

/**
 * The mounts in `/proc/<pid>/mountinfo` text. Each line is `id parent major:minor root mountpoint
 * options [optional fields…] - fstype source superoptions` (proc(5)). A malformed line is skipped.
 */
export function parseMountinfo(text: string): MountEntry[] {
  const out: MountEntry[] = [];
  for (const line of text.split("\n")) {
    const fields = line.trim().split(" ");
    const dash = fields.indexOf("-");
    if (dash < 6 || fields.length < dash + 3) continue;
    out.push({
      mountPoint: unescape(fields[4]!),
      fsType: fields[dash + 1]!,
      source: unescape(fields[dash + 2]!),
    });
  }
  return out;
}

export interface McpMount extends MountEntry {
  /** `tool`: the source or type names a known MCP mount tool; `layout`: `tools/` next to `resources/`. */
  why: "tool" | "layout";
  /** Executable files seen in `tools/` (up to `MAX_TOOL_ENTRIES`); 0 when not looked at. */
  tools: number;
}

/** The known MCP mount tool a mount's source or type names, if any. */
function namedTool(m: MountEntry): string | undefined {
  const hay = `${m.source} ${m.fsType}`.toLowerCase();
  return MCP_MOUNT_TOOLS.find((t) => hay.includes(t));
}

/** Executable files in `<mountPoint>/tools` when `resources/` sits next to it; null otherwise. */
export function mcpLayoutTools(mountPoint: string): number | null {
  const isDir = (p: string) => {
    try {
      return statSync(p).isDirectory();
    } catch {
      return false;
    }
  };
  const tools = join(mountPoint, "tools");
  if (!isDir(tools) || !isDir(join(mountPoint, "resources"))) return null;
  let names: string[];
  try {
    names = readdirSync(tools).slice(0, MAX_TOOL_ENTRIES);
  } catch {
    return null;
  }
  let n = 0;
  for (const name of names) {
    try {
      const st = statSync(join(tools, name));
      if (st.isFile() && (st.mode & 0o111) !== 0) n++;
    } catch {
      /* gone or unreadable: not counted */
    }
  }
  return n > 0 ? n : null;
}

/**
 * The MCP mounts among `entries`. `probe` gives the executable count of a mount point in the mcpfs
 * layout, or null; it is not called for pseudo and network filesystems. Pure given `probe`.
 */
export function findMcpMounts(
  entries: readonly MountEntry[],
  probe: (mountPoint: string) => number | null = mcpLayoutTools,
): McpMount[] {
  const out: McpMount[] = [];
  for (const m of entries) {
    const named = namedTool(m) !== undefined;
    const tools = NOT_PROBED.has(m.fsType) ? null : probe(m.mountPoint);
    if (named) out.push({ ...m, why: "tool", tools: tools ?? 0 });
    else if (tools !== null) out.push({ ...m, why: "layout", tools });
  }
  return out;
}

export interface LiveMcpMounts {
  mounts: McpMount[];
  /** Set when mounts could not be read: another platform, or mountinfo unreadable. */
  gap?: string;
}

/** The gap named on a platform without `/proc/self/mountinfo`. */
function platformGap(platform: string): string {
  return `live MCP filesystem mounts are read on Linux only (/proc/self/mountinfo); ${platform} mounts are not covered`;
}

/** The live MCP mounts of this process's mount namespace. Linux only; elsewhere a named gap. */
export function liveMcpMounts(
  platform: string = process.platform,
  read: () => string = () => readFileSync("/proc/self/mountinfo", "utf8"),
  probe?: (mountPoint: string) => number | null,
): LiveMcpMounts {
  if (platform !== "linux") return { mounts: [], gap: platformGap(platform) };
  let text: string;
  try {
    text = read();
  } catch {
    return { mounts: [], gap: "/proc/self/mountinfo could not be read; live MCP mounts unknown" };
  }
  return { mounts: findMcpMounts(parseMountinfo(text), probe) };
}

/** How a mount is described: type, source and tool count. */
export function mountDetail(m: McpMount): string {
  const tools = m.tools > 0 ? `, ${m.tools} executable tool(s) in tools/` : "";
  const why = m.why === "tool" ? `${namedTool(m)} mount` : "MCP filesystem layout";
  return `${why} (${m.fsType} from ${m.source}${tools})`;
}

/** The warning every mount carries: its tools are plain executables to the harness and to kit. */
export const MOUNT_WARNING =
  "MCP tools there run as plain executables, so MCP-name gates (kit's mcp__ refusals and matchers, a harness's MCP permission rules) do not see them, and the server's network calls leave from the mount daemon";

/** `kit agent-audit` rows: one warning per mount, or a skip naming the platform gap. */
export function mcpMountRows(live: LiveMcpMounts = liveMcpMounts()): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = live.mounts.map((m) => ({
    category: "exposure",
    status: "warn",
    severity: "medium",
    name: `live MCP mount at ${m.mountPoint}`,
    detail: `${mountDetail(m)}: ${MOUNT_WARNING}`,
    suggestion:
      "unmount it when no agent needs it; gate its tools by path (Bash rules on the mount point), not by MCP name",
  }));
  if (live.gap)
    rows.push({
      category: "exposure",
      status: "skip",
      name: "live MCP mounts not read",
      detail: live.gap,
    });
  return rows;
}

/**
 * `kit sbom --agent` inputs: one component per live mount, named by its mount point. Each mount's
 * warning and any gap go to `note` (stderr), so the BOM on stdout stays machine-readable.
 */
export function sbomMountInputs(
  note: (line: string, warn: boolean) => void,
  live: LiveMcpMounts = liveMcpMounts(),
): { name: string; source: string }[] {
  for (const m of live.mounts) note(`MCP mount at ${m.mountPoint}: ${MOUNT_WARNING}`, true);
  if (live.gap) note(live.gap, false);
  return live.mounts.map((m) => ({ name: m.mountPoint, source: mountDetail(m) }));
}
