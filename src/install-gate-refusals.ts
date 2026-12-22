import { inScriptFile, warnsOnly } from "./install-gate-script-rule.js";
import type { Refusal } from "./install-gate-next-step.js";

/*
 * Each refusal here names what kit cannot read; what the agent does instead is its class's next
 * step (`install-gate-next-step`), which `gate-bash` prints after the reason.
 */

/** A decoded or downloaded payload that an interpreter would run (install-gate-pipe-interp). */
function explainPiped(tokens: readonly string[]): Refusal | null {
  const piped = tokens.filter((t) => t.startsWith("piped-payload:"));
  if (piped.length === 0) return null;
  return {
    reason:
      `UNVERIFIED COMMAND: ${piped.map((t) => t.slice("piped-payload:".length)).join(", ")} runs ` +
      "decoded or downloaded text as a program, and kit cannot read that text before it runs " +
      "(fail-closed).",
    refusal: "piped payload",
  };
}

/** Explain unresolved commands without suggesting a package triage that cannot resolve them. */
function explainCarrier(tokens: readonly string[]): Refusal | null {
  const wrapper = tokens.find(
    (token) => token.startsWith("wrapper-command:") || token.startsWith("wrapper-option:"),
  );
  if (wrapper) {
    return {
      reason: `UNVERIFIED COMMAND: ${wrapper}. Kit cannot determine the command that this option runs.`,
      refusal: "wrapper option",
    };
  }
  const config = tokens.find(
    (token) =>
      token.endsWith(" source-configuration") ||
      /^alt-registry:(--config-file|--config|-c|--pip-args)$/.test(token),
  );
  if (config) {
    return {
      reason:
        `UNVERIFIED SOURCE: ${config}. Kit cannot verify installs with this option. ` +
        `Package triage does not verify the unread configuration.`,
      refusal: "source configuration",
    };
  }
  return null;
}

/** A cargo, go, brew or zig install from somewhere other than a triaged default registry. */
function explainForeignSource(tokens: readonly string[]): Refusal | null {
  const sources = tokens
    .filter((t) => /^(cargo|go|brew|zig)-source:/.test(t))
    .map((t) => t.slice(t.indexOf(":") + 1));
  if (sources.length === 0) return null;
  return {
    reason:
      `UNVERIFIED SOURCE: ${sources.join(", ")}. This install fetches from a source other than the ` +
      "default registry (crates.io, proxy.golang.org, Homebrew), which package triage does not read. " +
      "Triage the source repository with `kit triage repo <url>` and have a person run the install: " +
      "kit refuses it here (fail-closed).",
    refusal: "foreign source",
  };
}

/** A Nix install from a source that is neither GitHub, nixpkgs nor a local path (install-gate-nix). */
function explainNixSource(tokens: readonly string[]): Refusal | null {
  const sources = tokens
    .filter((t) => t.startsWith("nix-source:"))
    .map((t) => t.slice("nix-source:".length));
  if (sources.length === 0) return null;
  return {
    reason:
      `UNVERIFIED SOURCE: ${sources.join(", ")}. kit triages a Nix install from GitHub ` +
      "(`github:owner/repo`, a github.com git or archive URL) as its repository and notes one from " +
      "nixpkgs; it cannot read this source (another host, a flake registry name other than " +
      "`nixpkgs`, or a Nix expression). Name the flake as `github:owner/repo`, or triage the " +
      "source with `kit triage repo <url>` and have a person run the install: kit refuses it here " +
      "(fail-closed).",
    refusal: "foreign source",
  };
}

/**
 * Explain an `indirect-bin:` refusal in terms of the HAZARD, not the machinery.
 *
 * The generic wording ("cannot reduce to a triage target … run `kit triage`") is accurate about
 * kit's internals and useless about the command, and it was read as a false positive: a
 * `git commit -m "… \`deployment:env:view\` …"` was blocked, and the operator concluded the gate
 * had mis-parsed a commit message. It had not. Backticks inside DOUBLE quotes are command
 * substitution, so that command never commits that text — the shell runs the backticked token
 * and splices its output in, silently deleting the words:
 *
 *     $ bash -c 'echo "... the permission `deployment:env:view` ..."'
 *     bash: deployment:env:view: command not found
 *     ... the permission  ...
 *
 * The gate caught a real silent corruption and got distrusted for it, because the message
 * described a triage target instead of the substitution. `kit triage` / `kit pkg` are nonsense
 * advice for this command, and following the workaround (write the message to a file, use `-F`)
 * hides the defect rather than fixing it. So: name it, and give the fix.
 */
export function explainUnverifiable(tokens: readonly string[]): Refusal | null {
  const mcp = tokens.find((t) => /^\w+-mcp-add(?:-json)?:/.test(t));
  if (mcp?.endsWith(":<remote>")) {
    // A remote server has no launch command, so the step for an unreadable one ("give the command
    // after `--` so its package can be triaged") cannot be followed (kit-research
    // linkedin-batch-2026-12-12-vs-kit).
    return {
      reason:
        `REMOTE MCP SERVER: ${mcp}. It runs on another machine: there is no launch command or ` +
        "package for kit to triage, and its tools and what the agent sends them stay outside every " +
        "hook. `kit triage mcp <name> --tools <file>` reads a tool list exported from it. kit " +
        "refuses the add here (fail-closed): have a person run it.",
      refusal: "remote MCP server",
    };
  }
  if (mcp) {
    return {
      reason:
        `UNVERIFIED MCP SERVER: ${mcp}. The agent would run this server's launch command at every ` +
        "start, and kit cannot read it (fail-closed).",
      refusal: "unreadable MCP server",
    };
  }
  const piped = explainPiped(tokens);
  if (piped) return piped;
  const carrier =
    explainCarrier(tokens) ?? explainForeignSource(tokens) ?? explainNixSource(tokens);
  if (carrier) return carrier;
  const sources = tokens.filter((t) => t.startsWith("repo-source:"));
  if (sources.length > 0) {
    return {
      reason:
        `unsupported repository source: ${sources.map((t) => t.slice("repo-source:".length)).join(", ")}. ` +
        "The gate can verify only unambiguous GitHub repository sources. Refusing this install (fail-closed).",
      refusal: "unsupported repository source",
    };
  }
  const substitution = tokens.find(
    (t) => t.startsWith("indirect-bin:`") || t.startsWith("indirect-bin:$("),
  );
  if (!substitution) return null;
  const tok = substitution.slice("indirect-bin:".length);
  const backtick = tok.startsWith("`");
  return {
    reason:
      `${tok} is COMMAND SUBSTITUTION, not text: the shell runs it and splices its output into ` +
      `the argument, so the characters you typed never reach the command` +
      (backtick
        ? ` (backticks substitute inside double quotes too — single quotes are literal).`
        : `.`),
    refusal: "command substitution",
  };
}

/**
 * The refusal of install targets kit cannot reduce to something it can triage. In a script file each
 * is judged on its own, and only warned of unless it names an action (`install-gate-script-rule`).
 */
export function unverifiableRefusal(tokens: readonly string[]): Refusal | null {
  if (!inScriptFile()) return tokens.length > 0 ? unverifiable(tokens) : null;
  return tokens.map((t) => unverifiable([t])).find((r) => !warnsOnly(r)) ?? null;
}

// A refusal that misdescribes what it caught trains people to route around the gate, so a hazard is
// named for what the shell would do (#501); the rest are install targets kit cannot resolve.
const unverifiable = (tokens: readonly string[]): Refusal =>
  explainUnverifiable(tokens) ?? {
    reason: `cannot reduce to a triage target: ${tokens.join(", ")} — run \`kit triage\` manually, or install via \`kit pkg\` (fail-closed)`,
    refusal: "untriaged code",
    unread: true,
  };
