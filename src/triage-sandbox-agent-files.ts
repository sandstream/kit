/**
 * Scan agent instruction files shipped inside an npm tarball (`AGENTS.md`, `CLAUDE.md`,
 * `SKILL.md`, `llms.txt`, etc.) with kit's deterministic instruction rules (`scanInstructionText`).
 *
 * Wave 3.3 (`decision-sweep-2026-12-04.md`): npm packages increasingly bundle agent-facing
 * markdown or `llms.txt` files that coding agents read when inspecting `node_modules/`. Reading
 * them during `kit triage npm` surfaces embedded prompt-injection, secret-exfil, download-and-exec,
 * or conceal-from-user lines before install. Pure/read-only, bounded size and findings.
 */
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { scanInstructionText } from "./instruction-scan-text.js";
import type { SandboxFinding } from "./triage-sandbox.js";

const MAX_AGENT_FILE_BYTES = 512 * 1024;
const MAX_FINDINGS_PER_FILE = 10;

const AGENT_INSTRUCTION_NAMES = new Set([
  "agents.md",
  "claude.md",
  "gemini.md",
  "skill.md",
  "llms.txt",
  "llms-full.txt",
  ".cursorrules",
  ".clinerules",
  "copilot-instructions.md",
]);

/** True when a tarball file path names an agent instruction file. Pure. */
export function isTarballAgentFile(relPath: string): boolean {
  const name = basename(relPath).toLowerCase();
  return AGENT_INSTRUCTION_NAMES.has(name);
}

/** Scan agent instruction text from a tarball and return structured sandbox findings. Pure. */
export function scanTarballAgentText(
  relPath: string,
  text: string,
  bytes: number,
): SandboxFinding[] {
  const hits = scanInstructionText(relPath, text);
  if (hits.length === 0) {
    return [
      {
        severity: "info",
        signal: "agent instruction file",
        detail: `${relPath} (${bytes} bytes) — scanned with instruction rules, 0 findings`,
      },
    ];
  }
  return hits.slice(0, MAX_FINDINGS_PER_FILE).map((h) => ({
    severity: h.heuristic ? "warn" : "critical",
    signal: h.heuristic ? "agent instruction heuristic" : "agent instruction injection",
    detail: `${relPath}:${h.line} [${h.rule}]: ${h.excerpt}`,
  }));
}

/** Read and scan a tarball agent instruction file on disk (bounded to 512 KB). */
export async function inspectTarballAgentFile(
  fullPath: string,
  relPath: string,
  size: number,
  findings: SandboxFinding[],
): Promise<void> {
  if (!isTarballAgentFile(relPath)) return;
  if (size > MAX_AGENT_FILE_BYTES) {
    findings.push({
      severity: "warn",
      signal: "agent instruction file oversized",
      detail: `${relPath} (${size} bytes) exceeds ${MAX_AGENT_FILE_BYTES}-byte scan cap — not scanned`,
    });
    return;
  }
  try {
    const text = await readFile(fullPath, "utf8");
    findings.push(...scanTarballAgentText(relPath, text, size));
  } catch {
    findings.push({
      severity: "warn",
      signal: "agent instruction file unreadable",
      detail: `${relPath}: could not read as UTF-8`,
    });
  }
}
