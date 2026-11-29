/**
 * GitLab CI / Bitbucket Pipelines hardening — static YAML lint (#145).
 *
 * The git-host parity to `gha-audit` (which is GitHub-Actions-only). Deterministic,
 * local-first, no network, no YAML dep (line-scan). Flags the highest-signal
 * CI supply-chain footguns that apply to both `.gitlab-ci.yml` and
 * `bitbucket-pipelines.yml`:
 *   - unpinned container images: `image: node:latest` / `image: node` (mutable
 *     tag → non-reproducible build, the image can change under you). A digest pin
 *     (`@sha256:…`) or a concrete version tag is fine.
 *   - remote `include:` (GitLab): pulling CI config from an external URL — the
 *     remote can change and inject steps (supply-chain trust).
 *   - pipe-to-shell in a `script:` step: `curl … | sh` (download-and-run).
 *
 * Pure analyzers (text → findings); `runCiAudit` reads the two CI files.
 */
import { resolve } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import { runGhaAudit } from "./gha-audit.js";
import { hasCiDocumentContent } from "./gha-workflow-triggers.js";
import { auditCiCoverage, auditDeploymentImageTags } from "./ci-coverage-audit.js";
import { collectSourceEvidence, reportedSourcePosition } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const IMAGE_RULE = {
  id: "CWE-1104",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/1104.html",
  title: "Use of Unmaintained Third Party Components",
};
const REMOTE_INCLUDE_RULE = {
  id: "OWASP-A08",
  source: "owasp" as const,
  ref: "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
  title: "Software and Data Integrity Failures",
};
const PIPE_TO_SHELL_RULE = {
  id: "CWE-494",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/494.html",
  title: "Download of Code Without Integrity Check",
};

/** The image ref's tag, or "" if untagged. Handles registry:port/name:tag. */
function imageTag(ref: string): string {
  const lastSegment = ref.split("/").pop() ?? ref; // drop registry/host[:port]/path
  const colon = lastSegment.lastIndexOf(":");
  return colon === -1 ? "" : lastSegment.slice(colon + 1);
}

/** A digest-pinned image (`name@sha256:…`) is reproducible. */
function isDigestPinned(ref: string): boolean {
  return /@sha256:[0-9a-f]{64}/i.test(ref);
}

type LineAt = (offset: number) => number;

function lineReader(text: string): LineAt {
  const starts = [0, ...Array.from(text.matchAll(/\n/g), ({ index }) => index + 1)];
  return (offset) => {
    let low = 0;
    let high = starts.length;
    while (low + 1 < high) {
      const mid = Math.floor((low + high) / 2);
      if (starts[mid] <= offset) low = mid;
      else high = mid;
    }
    return low + 1;
  };
}

function ciSources(file: string, pattern: string, lines: number[]) {
  const evidence = collectSourceEvidence(
    lines.map((line) => reportedSourcePosition(file, line, pattern)),
  );
  return [{ severity: "medium" as const, evidence }];
}

function auditCiImages(content: string, file: string, lineAt: LineAt): SecurityCheckResult[] {
  const images = new Map<string, number[]>();
  // image: <ref>  and  name: <ref>  (services / Bitbucket image.name). Capture the
  // key so a bare `name:` label (a Bitbucket step name, a job/stage name) isn't
  // mistaken for an image — only treat a `name:` value as an image when it is
  // image-shaped (has a registry path `/`, a tag `:`, or a digest `@`). `image:`
  // is unambiguous, so an untagged `image: node` is still flagged.
  const imageRe = /(?:^|\n)\s*(image|[-\s]?name):\s*['"]?([A-Za-z0-9][\w./:@-]+)/g;
  for (const m of content.matchAll(imageRe)) {
    const isNameKey = m[1].trim().endsWith("name");
    const ref = m[2];
    if (isNameKey && !/[:/@]/.test(ref)) continue; // bare `name:` label, not an image
    if (isDigestPinned(ref)) continue;
    const tag = imageTag(ref);
    if (tag && tag !== "latest") continue; // a concrete version tag is acceptable
    const keyOffset = m.index + m[0].length - m[0].trimStart().length;
    const line = lineAt(keyOffset);
    const existing = images.get(ref);
    if (existing) existing.push(line);
    else images.set(ref, [line]);
  }
  return Array.from(images, ([ref, lines]) => ({
    category: "supply-chain",
    name: `unpinned image ${ref} (${file})`,
    status: "warn",
    detail: `'${ref}' uses ${imageTag(ref) === "latest" ? "the mutable :latest tag" : "no tag"} — pin a concrete version or @sha256 digest for reproducible, tamper-evident builds`,
    severity: "medium",
    suggestion: `pin ${ref} to a version tag or a @sha256:… digest`,
    rule: IMAGE_RULE,
    findingSources: ciSources(file, "ci-unpinned-image", lines),
  }));
}

/** Lint one CI YAML file's text. Pure. */
export function auditCiYaml(content: string, file: string): SecurityCheckResult[] {
  const lineAt = lineReader(content);
  const out = auditCiImages(content, file, lineAt);
  // GitLab: include a remote CI config from an external URL.
  const remoteIncludeRe = /remote:\s*['"]?(https?:\/\/[^\s'"]+)/gi;
  for (const m of content.matchAll(remoteIncludeRe)) {
    out.push({
      category: "exposure",
      name: `remote CI include (${file})`,
      status: "warn",
      detail: `includes CI config from ${m[1]} — a remote include can change and inject pipeline steps`,
      severity: "medium",
      suggestion: "vendor the included config, or pin the remote to an immutable ref",
      rule: REMOTE_INCLUDE_RULE,
      findingSources: ciSources(file, "ci-remote-include", [lineAt(m.index)]),
    });
  }

  // Pipe-to-shell in a script step.
  const pipeToShell = Array.from(
    content.matchAll(/(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh)\b/gi),
    (match) => lineAt(match.index),
  );
  if (pipeToShell.length) {
    out.push({
      category: "supply-chain",
      name: `pipe-to-shell in ${file}`,
      status: "warn",
      detail: "a script pipes a download straight into a shell (curl … | sh) — no integrity check",
      severity: "medium",
      suggestion: "download to a file, verify a checksum/signature, then execute",
      rule: PIPE_TO_SHELL_RULE,
      findingSources: ciSources(file, "ci-pipe-to-shell", pipeToShell),
    });
  }

  return out;
}

/** Audit GitLab CI + Bitbucket Pipelines files under `cwd`. Read-only. */
export function runCiAudit(cwd: string): SecurityCheckResult[] {
  const files = [".gitlab-ci.yml", "bitbucket-pipelines.yml"];
  const out: SecurityCheckResult[] = [];
  const unreadable: string[] = [];
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let scanned = 0;
  for (const f of files) {
    try {
      const bytes = readRegularFileBytesIfPresent(resolve(cwd, f), 256 * 1024);
      if (!bytes) continue;
      const content = decoder.decode(bytes);
      if (!hasCiDocumentContent(content)) {
        unreadable.push(f);
        continue;
      }
      out.push(...auditCiYaml(content, f));
      scanned++;
    } catch {
      unreadable.push(f);
    }
  }
  if (unreadable.length)
    return [
      ...out,
      {
        category: "supply-chain",
        name: "ci-audit",
        status: "warn",
        severity: "medium",
        detail: `${unreadable.length} CI file(s) could not be scanned`,
        files: unreadable,
        evidenceStatus: scanned ? "partial" : "unavailable",
        didNotRun: true,
        scanIncomplete: true,
      },
    ];
  if (scanned === 0) {
    return [
      {
        category: "supply-chain",
        name: "ci-audit",
        status: "skip",
        detail: "no .gitlab-ci.yml or bitbucket-pipelines.yml",
      },
    ];
  }
  if (out.length === 0) {
    out.push({
      category: "supply-chain",
      name: "ci-audit",
      status: "pass",
      detail: `${scanned} CI file(s): images pinned, no remote include, no pipe-to-shell`,
      evidenceStatus: "complete-empty",
    });
  }
  return out;
}

/** All local pipeline evidence, including gate presence and deployment tag usage. */
export function runPipelineAudit(cwd: string): SecurityCheckResult[] {
  return [
    ...runGhaAudit(cwd),
    ...runCiAudit(cwd),
    ...auditCiCoverage(cwd),
    ...auditDeploymentImageTags(cwd),
  ];
}
