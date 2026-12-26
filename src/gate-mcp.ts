/**
 * What `kit gate-mcp` refuses: an MCP tool call that carries a secret out, or that merges or
 * approves a pull request. The commands such a call carries are read by `gate-mcp-commands.ts`.
 *
 * An MCP call goes through no shell, so `gate-bash` never read it: a private key in a tool argument
 * and `mcp__github__merge_pull_request` both passed (kit-research `ai-security-fundamentals-vs-kit`,
 * and ADR-0012's list of what kit does not enforce). The owner decided on 2026-12-21 that kit gates
 * MCP calls in Claude Code and Codex.
 *
 * Both harnesses send an MCP call to PreToolUse as `mcp__<server>__<tool>` with the arguments as
 * `tool_input` (https://code.claude.com/docs/en/hooks "Match MCP tools";
 * https://learn.chatgpt.com/docs/hooks "Tool coverage": "MCP tools called by the model: Yes").
 *
 * Refused:
 *   - Key material: a private key block (`scanCryptoMaterial`) or a provider's token
 *     (`providerSecretLabels`), the detectors `kit check` runs over tracked files. No pattern is
 *     written here. A documentation page shows keys too: a key block whose body holds no key is
 *     skipped here, and those detectors skip documented examples and tokens with a wrong checksum.
 *   - A merge or an armed auto-merge, and an approval, by the tool's own name after the server's, so
 *     a renamed server changes nothing. `_`, `-` and capitals do not count.
 *   - A call kit cannot read (no tool name, no `tool_input`): fail closed.
 *
 * Not covered: a secret with no provider prefix (an opaque bearer token, a password), a JWT and a
 * Google `AIza` key (both are public by design in client code), a secret that is encoded or split
 * over several arguments, a forge tool of another name, a merge through a generic tool (GraphQL, an
 * HTTP client), and what an MCP server returns.
 *
 * Pure.
 */
import { scanCryptoMaterial } from "./crypto-material.js";
import { tableDecision } from "./gate-mcp-commands.js";
import { providerSecretLabels } from "./tracked-secret-shapes.js";

const PR_REVIEW_OK = new Set(["COMMENT", "REQUEST_CHANGES", "PENDING"]);
const MERGES = "merges a pull request, or arms its auto-merge";
const APPROVES = "approves a pull request";

/**
 * Forge tools refused by name, folded by `fold`:
 * - GitHub's server (github/github-mcp-server, README and docs/feature-flags.md): `merge_pull_request`
 *   and `enable_pull_request_auto_merge`; `enable_pr_auto_merge` is a hosted server's name for the
 *   second, in no document kit can cite.
 * - GitLab's server (docs.gitlab.com/user/model_context_protocol/mcp_server_tools_merge_requests):
 *   `accept_merge_request` "merges a merge request, or schedules it to merge automatically".
 * - zereight/gitlab-mcp (README): `merge_merge_request` and `approve_merge_request`.
 */
const REFUSED_TOOLS = new Map([
  ["mergepullrequest", MERGES],
  ["enablepullrequestautomerge", MERGES],
  ["enableprautomerge", MERGES],
  ["acceptmergerequest", MERGES],
  ["mergemergerequest", MERGES],
  ["approvemergerequest", APPROVES],
]);

/**
 * GitHub's review tools, whose `event` decides: `pull_request_review_write`,
 * `create_pull_request_review`, `submit_pending_pull_request_review` and the older
 * `create_and_submit_pull_request_review`. Without an event the review is a pending draft.
 */
const GITHUB_REVIEW = /pullrequestreview(write)?$/;
/** GitLab's review tool, whose `method` decides ("approve: Approves the merge request"). */
const GITLAB_REVIEW = "savemergerequestreview";

const fold = (name: string): string => name.replace(/[^A-Za-z0-9]/g, "").toLowerCase();

type Fields = Record<string, unknown>;

/** The arguments as an object. Codex sends arguments it could not parse as text; null is unread. */
function fieldsOf(input: unknown): Fields | null {
  let value = input;
  if (typeof input === "string") {
    try {
      value = JSON.parse(input);
    } catch {
      return null;
    }
  }
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Fields)
    : null;
}

/** Whether a review tool's arguments approve, or hold a review kit cannot read. */
function reviewApproves(tool: string, input: unknown): boolean {
  const gitlab = tool === GITLAB_REVIEW;
  if (!gitlab && !GITHUB_REVIEW.test(tool)) return false;
  const fields = fieldsOf(input);
  if (fields === null) return true;
  if (gitlab) return typeof fields.method !== "string" || fold(fields.method) === "approve";
  const { event } = fields;
  if (event === undefined || event === null || event === "") return false;
  return typeof event !== "string" || !PR_REVIEW_OK.has(event.trim().toUpperCase());
}

/** What a forge tool does that the person decides on, or null. */
function forgeAction(toolName: string, input: unknown): string | null {
  // A server's name may hold `__` itself, so the tool is the text after the last one.
  const tool = fold(toolName.slice(toolName.lastIndexOf("__") + 2));
  return REFUSED_TOOLS.get(tool) ?? (reviewApproves(tool, input) ? APPROVES : null);
}

/** Every string in a JSON value, keys too, in order. Iterative: a deep value cannot overflow. */
function stringsIn(value: unknown): string[] {
  const out: string[] = [];
  const todo: unknown[] = [value];
  while (todo.length > 0) {
    const v = todo.pop();
    if (typeof v === "string") out.push(v);
    else if (Array.isArray(v)) for (let i = v.length - 1; i >= 0; i--) todo.push(v[i]);
    else if (typeof v === "object" && v !== null) {
      for (const [key, item] of Object.entries(v).reverse()) todo.push(item, key);
    }
  }
  return out;
}

const BEGIN = "-----BEGIN ";
const END = "-----END ";
/** The shortest private key body in use, base64: an Ed25519 PKCS#8 key is 64 characters. */
const KEY_BODY = /[A-Za-z0-9+/=]{48}/;

/**
 * `text` without the key blocks whose body holds no key (`...`, `<your key>`), and without a
 * `BEGIN` that opens nothing: the detectors look for its end again from every one, which took
 * seconds on a megabyte of them. Linear.
 */
function withoutPlaceholderBlocks(text: string): string {
  if (!text.includes("PRIVATE KEY")) return text;
  const out: string[] = [];
  let from = 0;
  for (;;) {
    const begin = text.indexOf(BEGIN, from);
    const end = begin < 0 ? -1 : text.indexOf(END, begin);
    if (end < 0) return out.concat(text.slice(from).replaceAll(BEGIN, "")).join("");
    out.push(text.slice(from, begin));
    // Of the headers before one end, the first and the last can open its block.
    const last = text.lastIndexOf(BEGIN, end);
    const block = [text.slice(begin, last).slice(BEGIN.length), text.slice(last, end)];
    if (last > begin) block[0] = BEGIN + block[0]!.replaceAll(BEGIN, "");
    if (KEY_BODY.test(block.join("").replace(/\\[nr]|\s/g, ""))) out.push(...block);
    from = end;
  }
}

/** The kinds of secret in an MCP call's arguments; never a value. */
export function mcpInputSecrets(input: unknown): string[] {
  // The leading newline keeps the first argument from being read as a file header.
  const text = withoutPlaceholderBlocks(`\n${stringsIn(input).join("\n")}`);
  const labels = new Set(providerSecretLabels(text));
  if (
    text.includes("PRIVATE KEY") &&
    scanCryptoMaterial(Buffer.from(text), "").some((m) => m.risk === "private")
  ) {
    labels.add("private key");
    labels.delete("pem-private-key");
  }
  return [...labels].sort();
}

/** A tool name as printed: a plain name, or none when it is not one. */
const shown = (name: string): string =>
  /^[\w.:/-]{1,200}$/.test(name) ? name : "an MCP tool with an unprintable name";

/** Why `kit gate-mcp` refuses this PreToolUse payload, or null. Never holds a value from the input. */
export function mcpGateRefusal(payload: unknown): string | null {
  const p = (typeof payload === "object" ? payload : null) as Fields | null;
  const tool = p?.tool_name;
  if (typeof tool !== "string" || tool === "")
    return "kit cannot read this tool call (no tool name), so it is refused (fail-closed)";
  if (!tool.startsWith("mcp__")) return null;
  const input = p?.tool_input;
  const action = forgeAction(tool, input) ?? tableDecision(tool, input);
  if (action) {
    return (
      `${shown(tool)} ${action}. That is the person's decision, not the agent's, as with ` +
      "`gh pr merge`. Leave the pull request open, say what you found in a comment, and report " +
      "that it is ready"
    );
  }
  if (input === undefined)
    return `kit cannot read the arguments of ${shown(tool)} (no tool_input), so it is refused (fail-closed)`;
  const secrets = mcpInputSecrets(input);
  if (secrets.length === 0) return null;
  return (
    `the arguments of ${shown(tool)} hold a secret (${secrets.join(", ")}), which would leave the ` +
    "session through the MCP server. Send the call without the value: name the variable or the " +
    "vault entry instead. If the server needs the credential, the person puts it in the server's " +
    "own configuration"
  );
}
