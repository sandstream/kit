import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import { exec } from "./utils/exec.js";

const WORKFLOW = ".github/workflows/agent-review-gate.yml";
const SCRIPT = "scripts/agent-review-gate.mjs";
const MAX_WORKFLOW_BYTES = 64 * 1024;
const MAX_SCRIPT_BYTES = 128 * 1024;
const OBJECT_ID = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const ENTRY = /^([0-7]{6}) (blob|tree|commit) ([0-9a-f]+)\t(.+)$/;

// SHA-256 of the known workflow at 6cdc5575, with LF line endings. Unknown templates require review.
const WORKFLOW_TEMPLATE_SHA256 = "a6bb57bbd461ce4615d2c4dac4cba13152698b359d92d9da719d96845b558fef";

export type LocalReviewGateReason =
  | "read-only"
  | "observation-unavailable"
  | "revision-unavailable"
  | "tree-unavailable"
  | "workflow-unavailable"
  | "workflow-unrecognized"
  | "script-missing"
  | "script-unavailable";

export type LocalReviewGateEvidence =
  | { status: "absent"; revision: string; declarationPresent: false }
  | { status: "declared"; revision: string; declarationPresent: true }
  | {
      status: "unverified";
      revision?: string;
      declarationPresent: boolean;
      reason: LocalReviewGateReason;
    };

export type ReviewGateEvidence = LocalReviewGateEvidence & { enforcement: "unverified" };

type GitRead = (args: string[], maxBuffer: number) => Promise<Buffer | undefined>;
type TreeEntry = { regular: boolean; id: string };

function localGit(root: string): GitRead {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^git_/i.test(key)),
  );
  return async (args, maxBuffer) => {
    try {
      const { stdout, stderr } = await exec(
        "git",
        ["--no-replace-objects", "--literal-pathspecs", ...args],
        {
          cwd: root,
          encoding: "buffer",
          maxBuffer,
          timeout: 5_000,
          windowsHide: true,
          env: {
            ...env,
            GIT_OPTIONAL_LOCKS: "0",
            GIT_NO_LAZY_FETCH: "1",
            GIT_ALLOW_PROTOCOL: "",
            GIT_TERMINAL_PROMPT: "0",
          },
        },
      );
      if (stderr.length === 0) return stdout;
    } catch {
      // A missing object or unavailable Git cannot support a local observation.
    }
    return undefined;
  };
}

function gateEntries(listing?: Buffer): Map<string, TreeEntry> | undefined {
  if (!listing || !isUtf8(listing) || (listing.length && listing.at(-1) !== 0)) return undefined;
  const entries = new Map<string, TreeEntry>();
  for (const row of listing.toString("utf8").split("\0").slice(0, -1)) {
    const entry = ENTRY.exec(row);
    if (!entry) return undefined;
    const [, mode, type, id, path] = entry;
    if (!OBJECT_ID.test(id) || (path !== WORKFLOW && path !== SCRIPT) || entries.has(path))
      return undefined;
    const regular = (mode === "100644" || mode === "100755") && type === "blob";
    entries.set(path, { regular, id });
  }
  return entries;
}

async function readRegularBlob(
  git: GitRead,
  entry: TreeEntry,
  limit: number,
): Promise<string | undefined> {
  if (!entry.regular) return undefined;
  const bytes = await git(["cat-file", "blob", entry.id], limit);
  if (!bytes || bytes.length > limit || !isUtf8(bytes)) return undefined;
  return bytes.toString("utf8");
}

function knownWorkflow(text: string): boolean {
  const digest = createHash("sha256").update(text.replaceAll("\r\n", "\n"), "utf8").digest("hex");
  return digest === WORKFLOW_TEMPLATE_SHA256;
}

function unverified(
  reason: LocalReviewGateReason,
  revision?: string,
  declarationPresent = false,
): LocalReviewGateEvidence {
  return { status: "unverified", ...(revision && { revision }), declarationPresent, reason };
}

/** Observe the known local workflow template and its script path at one committed revision. */
export async function observeLocalReviewGate(root: string): Promise<LocalReviewGateEvidence> {
  const git = localGit(root);
  const revision = (await git(["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"], 4096))
    ?.toString("utf8")
    .trim();
  if (!revision || !OBJECT_ID.test(revision)) return unverified("revision-unavailable");
  const listing = await git(
    ["ls-tree", "-z", "--full-tree", revision, "--", WORKFLOW, SCRIPT],
    4096,
  );
  const entries = gateEntries(listing);
  if (!entries) return unverified("tree-unavailable", revision);
  const workflow = entries.get(WORKFLOW);
  if (!workflow) return { status: "absent", revision, declarationPresent: false };
  const source = await readRegularBlob(git, workflow, MAX_WORKFLOW_BYTES);
  if (source === undefined) return unverified("workflow-unavailable", revision, true);
  if (!knownWorkflow(source)) return unverified("workflow-unrecognized", revision, true);
  const script = entries.get(SCRIPT);
  if (!script) return unverified("script-missing", revision, true);
  const body = await readRegularBlob(git, script, MAX_SCRIPT_BYTES);
  if (!body?.trim() || body.includes("\0")) return unverified("script-unavailable", revision, true);
  // The declaration gives no evidence that GitHub ran the workflow or that its decision held.
  return { status: "declared", revision, declarationPresent: true };
}
