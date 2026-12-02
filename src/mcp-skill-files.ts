/**
 * The file manifests of an MCP server's skills, pinned per file.
 *
 * In the MCP Skills extension (`io.modelcontextprotocol/skills`, SEP-2640) each `skills/list` entry
 * carries `resources`: "The complete file manifest, or "dynamic" for generated content. A manifest
 * MUST include SKILL.md and every supporting file, with each file's URI, SHA-256 digest, and byte
 * size" (modelcontextprotocol.io/extensions/skills/overview). The spec also says "Hosts MUST NOT
 * retrieve files ahead of need" and "Approval binds to the manifest without requiring file
 * retrieval". So `kit triage mcp` pins the manifest, path → digest and size, and names the file
 * that changed, without fetching any file (kit-research mcp-shipped-skills-vs-kit). Pure.
 */

/** One skill's files, file path within the skill → `sha256:<hex> <size>`, or "dynamic". */
export type SkillFiles = Record<string, string> | "dynamic";
/** Skill URI (its identity on the server, per the spec) → its files. */
export type SkillManifests = Record<string, SkillFiles>;

const DIGEST = /^sha256:[0-9a-f]{64}$/;

const asRecord = (v: unknown): Record<string, unknown> | undefined =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

/** A file URI relative to the skill's root, the directory of its SKILL.md. */
function relPath(skillUri: string, fileUri: string): string {
  const root = skillUri.slice(0, skillUri.lastIndexOf("/") + 1);
  return root && fileUri.startsWith(root) ? fileUri.slice(root.length) : fileUri;
}

/** One skill's `resources` as pinned values. A malformed entry pins as `invalid`. */
function filesOf(skillUri: string, resources: unknown): SkillFiles {
  if (resources === "dynamic") return "dynamic";
  const files: Record<string, string> = {};
  for (const raw of Array.isArray(resources) ? resources : []) {
    const r = asRecord(raw);
    if (!r || typeof r.uri !== "string") continue;
    const ok = typeof r.digest === "string" && DIGEST.test(r.digest) && Number.isInteger(r.size);
    files[relPath(skillUri, r.uri)] = ok ? `${r.digest} ${r.size}` : "invalid";
  }
  return files;
}

/** The manifests of every skill in a `skills/list` list, keyed by skill URI. */
export function skillManifests(skills: unknown[]): SkillManifests {
  const out: SkillManifests = {};
  for (const raw of skills) {
    const s = asRecord(raw);
    if (s && typeof s.uri === "string") out[s.uri] = filesOf(s.uri, s.resources);
  }
  return out;
}

export interface SkillFileChange {
  skill: string;
  /** The file path within the skill; empty for a change to the whole skill. */
  file: string;
  change: "skill added" | "skill removed" | "added" | "removed" | "changed" | "now dynamic";
  detail?: string;
}

/** `sha256:abcd… 9` → `sha256:abcd…, 9 bytes`. */
function short(v: string): string {
  const [digest, size] = v.split(" ");
  return size === undefined ? v : `${digest.slice(0, 15)}…, ${size} bytes`;
}

function fileChanges(skill: string, before: SkillFiles, now: SkillFiles): SkillFileChange[] {
  if (now === "dynamic" || before === "dynamic") {
    return now === before ? [] : [{ skill, file: "", change: "now dynamic" }];
  }
  const out: SkillFileChange[] = [];
  for (const [file, v] of Object.entries(now)) {
    if (!(file in before)) out.push({ skill, file, change: "added", detail: short(v) });
    else if (before[file] !== v) {
      out.push({ skill, file, change: "changed", detail: `${short(before[file])} → ${short(v)}` });
    }
  }
  for (const file of Object.keys(before)) {
    if (!(file in now)) out.push({ skill, file, change: "removed" });
  }
  return out;
}

/** Every skill and file that differs between the pin and now. Order: as listed now, then removed. */
export function diffSkillManifests(pinned: SkillManifests, now: SkillManifests): SkillFileChange[] {
  const out: SkillFileChange[] = [];
  for (const [skill, files] of Object.entries(now)) {
    const before = pinned[skill];
    if (before === undefined) out.push({ skill, file: "", change: "skill added" });
    else out.push(...fileChanges(skill, before, files));
  }
  for (const skill of Object.keys(pinned)) {
    if (!(skill in now)) out.push({ skill, file: "", change: "skill removed" });
  }
  return out;
}

/** The skills whose content kit cannot pin: "dynamic", or a manifest entry without a valid digest. */
export function unpinnableSkills(now: SkillManifests): { skill: string; why: string }[] {
  const out: { skill: string; why: string }[] = [];
  for (const [skill, files] of Object.entries(now)) {
    if (files === "dynamic") out.push({ skill, why: "dynamic content, no file digests" });
    else if (Object.keys(files).length === 0) out.push({ skill, why: "empty file manifest" });
    else {
      const bad = Object.keys(files).filter((f) => files[f] === "invalid");
      if (bad.length) out.push({ skill, why: `no valid sha256 digest for ${bad.join(", ")}` });
    }
  }
  return out;
}
