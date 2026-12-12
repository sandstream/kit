/**
 * `kit scope --ai-share`: the share of lines added on the branch by commits whose message carries
 * a `Co-Authored-By:` trailer naming a known AI tool (src/ai-coauthors.json).
 *
 * A lower bound, and labelled one: only commits that declare a co-author count. A person who
 * pastes model output, or a tool with its trailer turned off, leaves no trace here. A trailer is
 * a claim, not proof. Only git plumbing through execFile; no model (ADR-0001).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

export const AI_SHARE_LABEL = "lower bound: only commits that declare a co-author";

interface CoauthorTool {
  name: string;
  patterns: string[];
  source: string;
}

export interface AiShare {
  label: string;
  /** Lines added by non-merge commits base..head. */
  linesAdded: number;
  /** Of those, lines added by commits with an AI co-author trailer. */
  aiLinesAdded: number;
  /** aiLinesAdded ÷ linesAdded; null when nothing was added. */
  share: number | null;
  commits: number;
  aiCommits: number;
  /** Lines added per tool; a commit naming two tools counts for each. */
  byTool: Record<string, number>;
}

/** The tool list shipped beside this module (the build copies it into `dist/`). */
export function readCoauthorTools(dir: string = import.meta.dirname): CoauthorTool[] {
  const data = JSON.parse(readFileSync(join(dir, "ai-coauthors.json"), "utf8")) as {
    tools: CoauthorTool[];
  };
  return data.tools;
}

/** The tools one trailer value (`Name <address>`) names. */
export function toolsNamed(value: string, tools: CoauthorTool[]): string[] {
  const text = value.trim();
  return tools
    .filter((tool) => tool.patterns.some((pattern) => new RegExp(pattern, "i").test(text)))
    .map((tool) => tool.name);
}

const COMMIT = "\u001d";
const FIELD = "\u001f";

/** Per commit: the co-author trailer values and the lines it added (binary files add none). */
function parseLog(text: string): { coauthors: string[]; added: number }[] {
  return text
    .split(COMMIT)
    .slice(1)
    .map((block) => {
      const [, trailers = "", stats = ""] = block.split(FIELD);
      let added = 0;
      for (const line of stats.split("\n")) {
        const match = /^(\d+)\t\d+\t/.exec(line);
        if (match) added += Number(match[1]);
      }
      const coauthors = trailers.split("\n").filter((value) => value.trim());
      return { coauthors, added };
    });
}

function aiShareOf(
  commits: { coauthors: string[]; added: number }[],
  tools: CoauthorTool[],
): AiShare {
  const result: AiShare = {
    label: AI_SHARE_LABEL,
    linesAdded: 0,
    aiLinesAdded: 0,
    share: null,
    commits: commits.length,
    aiCommits: 0,
    byTool: {},
  };
  for (const commit of commits) {
    result.linesAdded += commit.added;
    const named = new Set(commit.coauthors.flatMap((value) => toolsNamed(value, tools)));
    if (named.size === 0) continue;
    result.aiCommits++;
    result.aiLinesAdded += commit.added;
    for (const name of named) result.byTool[name] = (result.byTool[name] ?? 0) + commit.added;
  }
  result.share = result.linesAdded > 0 ? result.aiLinesAdded / result.linesAdded : null;
  return result;
}

/** Measure base..head of the repository at `cwd`. */
export async function measureAiShare(cwd: string, base: string, head: string): Promise<AiShare> {
  const r = await execFileNoThrow(
    "git",
    [
      "log",
      "--no-merges",
      "--numstat",
      "--no-renames",
      "--format=%x1d%H%x1f%(trailers:key=Co-authored-by,valueonly,separator=%x0a)%x1f",
      `${base}..${head}`,
    ],
    { cwd, timeout: 60_000, maxBuffer: 256 * 1024 * 1024 },
  );
  if (!r.ok) throw new Error(`git log failed: ${r.stderr.trim()}`);
  return aiShareOf(parseLog(r.stdout), readCoauthorTools());
}
