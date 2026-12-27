/**
 * An accepted ADR that names a file the repository no longer has (the owner's decision of 2026-12-26;
 * kit-research `kodsnack-736-patterns-intent-debt-vs-kit`). The decision still reads as true while the
 * code it describes is gone.
 *
 * It uses the evidence rule of the instruction-file scan (`instruction-constraints-repo.ts`): a
 * backticked path counts only when git history has it and the tree does not, so a path that was never
 * here (`.codex/config.toml` in an example) is no finding. A warning: `kit adr check` prints it and
 * its exit code does not change, since only a person can say whether the text or the code is right.
 *
 * Not seen: a path outside backticks or in a fenced block, a deletion a shallow clone has no history
 * of, and a file that was replaced by another with the same name.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Adr } from "./adr.js";
import { classifyToken, type ConstraintRef } from "./instruction-constraints.js";
import { danglingPaths, openLookup } from "./instruction-constraints-repo.js";

export interface AdrDrift {
  adrId: string;
  file: string;
  line: number;
  /** The path as the ADR writes it. */
  path: string;
}

/** Every backticked path outside fenced blocks. Pure. */
function pathRefs(file: string, text: string): ConstraintRef[] {
  let fenced = false;
  return text.split(/\r?\n/).flatMap((line, i) => {
    if (/^\s*(```|~~~)/.test(line)) fenced = !fenced;
    if (fenced) return [];
    return [...line.matchAll(/`([^`]+)`/g)].flatMap((m) => {
      const token = classifyToken(m[1]!);
      // `prohibitive` asks for the strict evidence: deleted in git history, not merely absent.
      return token?.kind === "path" ? [{ ...token, file, line: i + 1, prohibitive: true }] : [];
    });
  });
}

/** The deleted files that accepted ADRs in `adrs` still name, one row per ADR and path. */
export function adrDrift(cwd: string, adrs: { adr: Adr; file: string }[]): AdrDrift[] {
  const accepted = adrs.filter(({ adr }) => adr.status === "accepted");
  const refs = accepted.flatMap(({ adr, file }) => {
    const shown = file.replaceAll("\\", "/");
    return pathRefs(shown, readFileSync(join(cwd, file), "utf-8")).map((ref) => ({ ref, adr }));
  });
  if (refs.length === 0) return [];
  const owner = new Map(refs.map(({ ref, adr }) => [ref.file, adr.id]));
  const seen = new Set<string>();
  return danglingPaths(
    refs.map(({ ref }) => ref),
    openLookup(cwd),
  ).flatMap(({ file, line, token }) => {
    const key = `${file}\0${token}`;
    if (seen.has(key)) return [];
    seen.add(key);
    return [{ adrId: owner.get(file)!, file, line, path: token }];
  });
}
