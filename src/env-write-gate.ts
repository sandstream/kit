/**
 * Env-write-gate — make "never write secrets to .env* in plaintext" true even in
 * agent auto-mode.
 *
 * The rules-file line only ADVISES; an agent in auto/bypass mode can Write/Edit a
 * real credential straight into `.env` and it sits there in plaintext (and one
 * `git add -A` later, in history). kit's plaintext scan catches it AFTER the fact;
 * this PreToolUse hook is the *prevention* layer: it inspects the content of any
 * Write/Edit aimed at an env file BEFORE it lands, and blocks when the content
 * matches kit's secret patterns (the same detector `kit check` scans with, so the
 * two layers can never disagree about what a secret looks like).
 *
 * Deliberately narrow to keep false blocks near zero:
 *   - Only fires on env-shaped filenames (.env, .env.local, .envrc, …) — never on
 *     source files.
 *   - Template/example files (.env.example/.sample/.template/.dist) hold placeholders, so there
 *     only a key in a vendor's own format that does not look like a placeholder blocks (the owner,
 *     2026-12-26). The full detector stops 17 of 21 public projects' templates; this stops none.
 *   - Only blocks when the written TEXT actually contains a secret-pattern match
 *     (findSecrets) — writing `API_KEY=` or `API_KEY=changeme` stays allowed.
 *
 * Pure decision logic (unit-tested); the CLI wrapper (`kit gate-env`) does stdin
 * parsing + the exit-2 PreToolUse deny, mirroring `kit gate-bash`.
 */
import { basename } from "node:path";
import { findSecretMatches, findSecrets } from "./utils/redactSecrets.js";

/** Env-shaped filenames the gate watches. `.env`, `.env.<anything>`, `.envrc`. */
const ENV_FILE_RE = /^\.env(\..+)?$|^\.envrc$/i;

/** Template/example variants where placeholder values are the point — exempt. */
const TEMPLATE_RE = /\.(example|sample|template|dist|defaults)$/i;

/** True when `filePath` names a real (non-template) env file. */
export function isEnvFile(filePath: string): boolean {
  const name = basename(filePath);
  return ENV_FILE_RE.test(name) && !TEMPLATE_RE.test(name);
}

const isTemplate = (name: string): boolean => ENV_FILE_RE.test(name) && TEMPLATE_RE.test(name);

/** Detector labels that name one vendor's key format, not a guess from the variable's name. */
const VENDOR_KEY =
  /^(stripe-key|stripe-webhook-secret|github-.*|aws-access-key|aws-secret-key|gcp-private-key|pem-private-key|google-api-key|slack-token|slack-app-token|ai-api-key|openai-key|resend-key|azure-account-key|sendgrid-key|npm-token)$/;
/** Publishable Stripe keys, the storage emulator's public key, and what people write for "your key". */
const NOT_A_REAL_KEY =
  /(?:^pk_)|Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1|x{4}|0{6}|12345|abcdef|your|example|change.?me|replace|placeholder|dummy|fake|\.\.\.|[<>]/i;

/** The labels of the real keys in a template's text. */
function realKeys(text: string): { label: string }[] {
  return findSecretMatches(text).filter(({ label, offset }) => {
    const rest = text.slice(offset);
    const value = label.endsWith("private-key")
      ? (/[A-Za-z0-9+/]{40,}/.exec(rest.split("-----END", 1)[0]!)?.[0] ?? "")
      : /^[^\s"'`]*/.exec(rest.replace(/^\w+\s*=\s*["']?/, ""))![0];
    return VENDOR_KEY.test(label) && !NOT_A_REAL_KEY.test(value) && new Set(value).size >= 10;
  });
}

export interface EnvWriteGateVerdict {
  block: boolean;
  reason?: string;
}

/**
 * Decide whether a Write/Edit of `text` into `filePath` should be blocked.
 * Blocks a secret-pattern hit inside a real env file, and a real key in a template; the rest passes.
 * Pure + deterministic.
 */
export function decideEnvWriteGate(filePath: string, text: string): EnvWriteGateVerdict {
  if (!filePath || !text) return { block: false };
  const template = isTemplate(basename(filePath));
  if (!template && !isEnvFile(filePath)) return { block: false };
  const findings = template ? realKeys(text) : findSecrets(text);
  if (findings.length === 0) return { block: false };
  const labels = [...new Set(findings.map((f) => f.label))].slice(0, 3).join(", ");
  return {
    block: true,
    reason: `plaintext secret (${labels}) written to ${basename(filePath)}`,
  };
}

/**
 * Extract the file path + written text from a PreToolUse hook payload for the
 * file-writing tools. Claude Code shapes:
 *   Write        → tool_input.file_path + tool_input.content
 *   Edit         → tool_input.file_path + tool_input.new_string
 *   NotebookEdit → tool_input.notebook_path + tool_input.new_source
 * Returns null when the payload isn't a file write (→ allow). Pure.
 */
export function extractWriteFromHookPayload(
  payload: unknown,
): { filePath: string; text: string } | null {
  const p = (payload ?? {}) as Record<string, unknown>;
  const input = (p.tool_input ?? {}) as Record<string, unknown>;
  const filePath =
    (typeof input.file_path === "string" && input.file_path) ||
    (typeof input.notebook_path === "string" && input.notebook_path) ||
    "";
  if (!filePath) return null;
  const parts: string[] = [];
  for (const key of ["content", "new_string", "new_source"]) {
    if (typeof input[key] === "string") parts.push(input[key] as string);
  }
  // MultiEdit-style payloads: edits[] of { new_string }.
  if (Array.isArray(input.edits)) {
    for (const e of input.edits) {
      const ns = (e as Record<string, unknown>)?.new_string;
      if (typeof ns === "string") parts.push(ns);
    }
  }
  if (parts.length === 0) return null;
  return { filePath, text: parts.join("\n") };
}
