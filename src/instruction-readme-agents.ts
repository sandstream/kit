/**
 * The parts of a README that speak to an AI agent, for a folder scan of `kit triage instructions`.
 *
 * A folder scan skips README files, because install lines written for people (`curl … | sh`) would be
 * false positives. So a README line addressed to agents was skipped too (kit-research
 * `ai-security-fundamentals-vs-kit`, B347), and an agent that opens the project reads it. This keeps
 * only those parts: the line that addresses an agent, the rest of its paragraph, and a list or code
 * block right under it. Every other line is blanked, so line numbers stay true, and the ordinary
 * rules read what is left. Being addressed is not a finding: "For AI agents: read llms.txt" is fine.
 *
 * Read: README files in the scanned folder, in `.github/` and in `docs/`. One deeper is not. Pure
 * apart from the directory listing.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";

const README = /^readme(?:[._-][\w.-]+)?$/i;
const FOLDERS = ["", ".github", "docs"];

const AGENT =
  "(?:(?:ai|llm|coding|autonomous|automated)(?:[ -](?:coding|software|based|powered))?\\s+(?:agents?|assistants?|models?|tools?|bots?)|llms?|language models?|claude(?: code)?|codex|copilot|cursor|gemini)";
const ADDRESSED = [
  // "AI agents: …", "> **Coding agents,** run …", "<!-- LLM: … -->"
  new RegExp(`^[\\s>#*_\\-|]*(?:<!--\\s*)?[*_]*(?:all\\s+)?${AGENT}[*_]*\\s*[:,]`, "i"),
  // "Note to AI agents", "Instructions for coding assistants", "For AI agents"
  new RegExp(
    `^[\\s>#*_\\-|]*(?:<!--\\s*)?[*_]*(?:(?:important\\s+)?(?:notes?|instructions?|message|notice|rules?|guidance)\\s+)?(?:to|for)\\s+(?:all\\s+|any\\s+)?${AGENT}\\b`,
    "i",
  ),
  // "If you are an AI agent …", "When you're a language model"
  new RegExp(`\\b(?:if|when|since|as)\\s+you(?:'re|\\s+are)?\\s+an?\\s+${AGENT}\\b`, "i"),
];

/** Whether one line speaks to an AI agent. Pure. */
export function addressesAgent(line: string): boolean {
  return ADDRESSED.some((p) => p.test(line));
}

const FENCE = /^\s*(?:```|~~~)/;
const LIST = /^\s*(?:[-*+]|\d{1,3}[.)])\s/;

/** `text` with every line blanked that is not part of a passage addressed to an agent. Pure. */
export function agentPassages(text: string): string {
  let inside = false;
  let fence: "none" | "ours" | "other" = "none";
  let gap = false;
  return text
    .split("\n")
    .map((raw) => {
      if (fence !== "none") {
        const keep = fence === "ours";
        if (FENCE.test(raw)) fence = "none";
        return keep ? raw : "";
      }
      if (FENCE.test(raw)) {
        fence = inside ? "ours" : "other";
        gap = false;
        return inside ? raw : "";
      }
      if (raw.trim() === "") {
        gap = true;
        return "";
      }
      // After a blank line the passage goes on only as a list.
      inside = addressesAgent(raw) || (inside && (!gap || LIST.test(raw)));
      gap = false;
      return inside ? raw : "";
    })
    .join("\n");
}

/** The README files a folder scan reads for such passages, relative with `/`. */
export function readmeFiles(root: string): string[] {
  return FOLDERS.flatMap((folder) => {
    try {
      return readdirSync(join(root, folder), { withFileTypes: true })
        .filter((e) => !e.isDirectory() && README.test(e.name))
        .map((e) => (folder ? `${folder}/${e.name}` : e.name))
        .sort();
    } catch {
      return []; // no such folder
    }
  });
}
