/**
 * Phase 4 of docs/plans/2026-11-01-node-runtime-policy.md: warn when a Dockerfile pins a base
 * image by digest (`FROM image@sha256:...`) and neither Dependabot's `docker` ecosystem nor a
 * Renovate config exists to update it. Never fails the gate (always `warn`, `pass`, or `skip`).
 */
import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { discoverDockerfiles } from "./image-scan.js";
import { dependabotEcosystems } from "./upstream-updates.js";
import { sanitizeDisplayText } from "./display-text.js";

const CHECK_NAME = "frozen base images";
const RENOVATE_FILES = [
  "renovate.json",
  "renovate.json5",
  ".renovaterc",
  ".renovaterc.json",
  ".github/renovate.json",
  ".github/renovate.json5",
];

export interface DockerfileInput {
  file: string;
  content: string;
}

export interface FrozenBaseImageFinding {
  file: string;
  image: string;
}

function readIfPresent(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

/** True when Dependabot configures `package-ecosystem: docker` or any Renovate config exists. */
export function hasDockerUpdater(root: string): boolean {
  const dependabot =
    readIfPresent(join(root, ".github", "dependabot.yml")) ??
    readIfPresent(join(root, ".github", "dependabot.yaml"));
  if (dependabot && dependabotEcosystems(dependabot).has("docker")) return true;
  return RENOVATE_FILES.some((rel) => readIfPresent(join(root, rel)) !== null);
}

/** Extract digest-pinned base images from `FROM` lines, ignoring `scratch` and stage aliases. */
export function digestPinnedImages(content: string): string[] {
  const stages = new Set<string>();
  const pinned: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = /^FROM\s+(?:--\S+\s+)*([^\s]+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (!match) continue;
    const image = match[1]!;
    const alias = match[2];
    const lower = image.toLowerCase();
    if (lower !== "scratch" && !stages.has(lower) && /@sha256:[0-9a-f]{64}$/i.test(image)) {
      pinned.push(image);
    }
    if (alias) stages.add(alias.toLowerCase());
  }
  return pinned;
}

/** Pure check: digest-pinned base images with no automated updater. */
export function findFrozenBaseImages(
  files: readonly DockerfileInput[],
  updaterConfigured: boolean,
): FrozenBaseImageFinding[] {
  if (updaterConfigured) return [];
  const findings: FrozenBaseImageFinding[] = [];
  for (const { file, content } of files) {
    for (const image of digestPinnedImages(content)) {
      findings.push({ file, image });
    }
  }
  return findings;
}

function shortImage(image: string): string {
  const idx = image.indexOf("@sha256:");
  return idx < 0 ? image : `${image.slice(0, idx + 20)}...`;
}

export async function checkFrozenBaseImages(root: string): Promise<SecurityCheckResult> {
  const base = { category: "exposure" as const, name: CHECK_NAME };
  const inventory = discoverDockerfiles(root);
  if (inventory.files.length === 0) {
    return { ...base, status: "skip", detail: "no Dockerfiles found" };
  }
  const files: DockerfileInput[] = [];
  for (const absPath of inventory.files) {
    const content = readIfPresent(absPath);
    if (content === null) continue;
    files.push({ file: relative(root, absPath).replaceAll("\\", "/"), content });
  }
  const updater = hasDockerUpdater(root);
  const findings = findFrozenBaseImages(files, updater);
  if (findings.length === 0) {
    return {
      ...base,
      status: "pass",
      detail: updater
        ? "automated Docker base-image updater configured"
        : "no digest-pinned base images found",
    };
  }
  const first = findings[0]!;
  const more = findings.length > 1 ? ` (+${findings.length - 1} more)` : "";
  return {
    ...base,
    status: "warn",
    detail: sanitizeDisplayText(
      `${first.file}: ${shortImage(first.image)}${more} is pinned by digest and nothing updates it, so security patches to the base image never arrive`,
    ),
    suggestion:
      "Add a `docker` package-ecosystem entry to .github/dependabot.yml (or configure Renovate) so base-image digests receive security patches.",
  };
}
