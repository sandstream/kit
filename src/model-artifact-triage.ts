/**
 * kit — untrusted AI-artifact triage (model weights / eval datasets).
 *
 * A locally-run model file is an UNTRUSTED artifact like any dependency: the
 * OpenAI×HuggingFace eval-escape (2026-07) entered via a malicious dataset with
 * code-execution in the data pipeline, and llama.cpp GGUF loaders have shipped
 * heap-overflow RCEs on crafted `.gguf` files. "Runs locally" is not "runs safely".
 * This is the deterministic, zero-LLM triage of a model/dataset artifact BEFORE you
 * load it into an inference runtime.
 *
 * Pure + deterministic: classification is by file extension + optional size, with an
 * honest UNKNOWN when the format can't be classified. Confidence is "high" only for
 * the pickle/deserialization family (documented arbitrary-code-execution on load);
 * everything else is "heuristic" advisory. No network, no LLM.
 *
 * A model FOLDER (what `hf download --local-dir` or a hub clone leaves) is triaged file by
 * file: `walkModelFolder` lists it (bounded, symlinks never followed) and the pure
 * `triageModelFolder` classifies each name with the same extension sets as a single file.
 */
import { readdirSync, statSync } from "node:fs";
import { basename, extname, join } from "node:path";

export type ArtifactFormatRisk = "code-exec" | "loader-hardening" | "data-only" | "unknown";

export interface ModelArtifactFinding {
  label: string;
  rationale: string;
  confidence: "high" | "heuristic";
}

export interface ModelArtifactTriage {
  artifact: string;
  ext: string;
  formatRisk: ArtifactFormatRisk;
  findings: ModelArtifactFinding[];
  /** No high-confidence (code-exec-on-load) finding. Loader-hardening/unknown stay advisory. */
  passed: boolean;
}

/**
 * Deserialization/code-exec-on-load family: loading these can run arbitrary code
 * (Python `pickle` and formats that wrap it). The single high-confidence class.
 */
const CODE_EXEC_EXTS = new Set([
  ".pkl",
  ".pickle",
  ".pt",
  ".pth",
  ".bin",
  ".ckpt",
  ".joblib",
  ".dill",
  ".npy",
  ".npz",
  ".h5",
  ".pb",
  ".model",
]);

/** Formats with no pickle exec but whose LOADERS have had memory-safety CVEs (verify source + integrity). */
const LOADER_HARDENING_EXTS = new Set([".gguf", ".ggml", ".onnx"]);

/** Formats designed to carry data only (no code exec) — still untrusted DATA, verify integrity/provenance. */
const DATA_ONLY_EXTS = new Set([
  ".safetensors",
  ".parquet",
  ".arrow",
  ".jsonl",
  ".csv",
  ".tfrecord",
]);

interface ModelArtifactOptions {
  sizeBytes?: number;
  provenanceVerified?: boolean;
  /** A `.sha256` sidecar exists and does not match the file: why. A high-confidence failure. */
  checksumMismatch?: string;
  /** A `.sig` sidecar exists. kit does not verify it, so it never counts as provenance. */
  signaturePresent?: boolean;
}

/** What the sidecars say: a checksum mismatch (fails), a signature kit did not verify, no provenance. */
function provenanceFindings(opts: ModelArtifactOptions): ModelArtifactFinding[] {
  const out: ModelArtifactFinding[] = [];
  if (opts.checksumMismatch !== undefined) {
    out.push({
      label: "checksum mismatch",
      rationale: `The .sha256 next to this artifact does not vouch for it (${opts.checksumMismatch}). The file is not the one the checksum describes: a corrupted or swapped download. Do not load it.`,
      confidence: "high",
    });
  }

  if (opts.signaturePresent === true) {
    out.push({
      label: "signature present, not verified",
      rationale:
        "A .sig file sits next to this artifact, but kit did not verify it: a signature nobody checked proves nothing. Verify it with the publisher's key (kit triage release <file> --minisign-key|--cosign-key, or the signer's own tool).",
      confidence: "heuristic",
    });
  }

  if (opts.provenanceVerified !== true) {
    out.push({
      label: "unverified provenance",
      rationale:
        "No verified known-good hash for this artifact. 'Expert-approved' or 'popular' is not 'verified on your machine' — pin and verify a hash before loading.",
      confidence: "heuristic",
    });
  }
  return out;
}

/**
 * Triage a single model/dataset artifact by name (and optional size / known-good hash
 * state). Pure — the caller supplies the facts; this never touches disk or network.
 */
export function triageModelArtifact(
  fileName: string,
  opts: ModelArtifactOptions = {},
): ModelArtifactTriage {
  const artifact = basename(fileName);
  const ext = extname(artifact).toLowerCase();
  const findings: ModelArtifactFinding[] = [];

  let formatRisk: ArtifactFormatRisk;
  if (CODE_EXEC_EXTS.has(ext)) {
    formatRisk = "code-exec";
    findings.push({
      label: `code-execution-on-load format (${ext})`,
      rationale:
        "This format can execute arbitrary code when deserialized (Python pickle family). Do not load untrusted files; prefer .safetensors, or load in a sandbox with weights-only/trusted-source guarantees.",
      confidence: "high",
    });
  } else if (LOADER_HARDENING_EXTS.has(ext)) {
    formatRisk = "loader-hardening";
    findings.push({
      label: `loader-hardening-sensitive format (${ext})`,
      rationale:
        "No pickle code-exec, but the loaders for this format have shipped memory-safety CVEs (e.g. crafted .gguf → heap overflow in llama.cpp). Verify the source and integrity, and keep the runtime patched.",
      confidence: "heuristic",
    });
  } else if (DATA_ONLY_EXTS.has(ext)) {
    formatRisk = "data-only";
    findings.push({
      label: `data-only format (${ext})`,
      rationale:
        "Designed to carry data without code execution — but it is still UNTRUSTED input. A malicious dataset can exploit the pipeline that processes it (the OpenAI eval-escape entry vector). Verify integrity/provenance and process in a sandbox.",
      confidence: "heuristic",
    });
  } else {
    formatRisk = "unknown";
    findings.push({
      label: ext ? `unclassified artifact format (${ext})` : "no file extension",
      rationale:
        "Cannot classify this artifact's format, so its load-time behavior is unknown. Treat as untrusted: identify the format, prefer a code-exec-free container, and load in a sandbox.",
      confidence: "heuristic",
    });
  }

  findings.push(...provenanceFindings(opts));

  if (opts.sizeBytes === 0) {
    findings.push({
      label: "zero-byte artifact",
      rationale: "The file is empty — a truncated/failed download or a placeholder; do not load.",
      confidence: "heuristic",
    });
  }

  const passed = !findings.some((f) => f.confidence === "high");
  return { artifact, ext, formatRisk, findings, passed };
}

/** What `walkModelFolder` saw: file paths relative to the folder, always with `/`. */
export interface ModelFolderListing {
  files: string[];
  /** The walk stopped at a limit, so some files were never classified. */
  truncated: boolean;
  /** Symlinked directories, named but not descended (relative, with `/`). */
  skippedLinks: string[];
}

const MODEL_FOLDER_LIMITS = { maxFiles: 10_000, maxDepth: 8 } as const;

/**
 * List a model folder for triage. Bounded by file count and depth. Never descends through a
 * symlink: a symlinked file is listed under its own name (classification is by name, and a hub
 * cache snapshot is symlinks to blobs), a symlinked directory is named in `skippedLinks`. `.git` is not
 * descended: no runtime loads from it, and an LFS store would only eat the file budget.
 */
export function walkModelFolder(
  dir: string,
  limits: { maxFiles: number; maxDepth: number } = MODEL_FOLDER_LIMITS,
): ModelFolderListing {
  const files: string[] = [];
  const skippedLinks: string[] = [];
  let truncated = false;
  const visit = (abs: string, rel: string[], depth: number): void => {
    let entries;
    try {
      entries = readdirSync(abs, { withFileTypes: true });
    } catch {
      truncated = true; // an unreadable folder is files we did not classify
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (truncated && files.length >= limits.maxFiles) return;
      const relPath = [...rel, e.name];
      if (e.isDirectory()) {
        if (e.name === ".git") continue;
        if (depth + 1 > limits.maxDepth) {
          truncated = true;
          continue;
        }
        visit(join(abs, e.name), relPath, depth + 1);
      } else if (e.isSymbolicLink() || e.isFile()) {
        if (files.length >= limits.maxFiles) {
          truncated = true;
          return;
        }
        if (e.isSymbolicLink() && linksToFolder(join(abs, e.name))) {
          skippedLinks.push(relPath.join("/"));
          continue;
        }
        files.push(relPath.join("/"));
      }
    }
  };
  visit(dir, [], 0);
  return { files, truncated, skippedLinks };
}

/** Whether a symlink points at a folder. Only stats the target; never descends into it. */
function linksToFolder(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false; // a dangling link is listed, and classified, by its own name
  }
}

const RISK_ORDER: ArtifactFormatRisk[] = ["code-exec", "loader-hardening", "data-only"];

/**
 * Triage a model folder from its listing. Pure. Every code-exec file is a high-confidence
 * finding of its own, so `pytorch_model.bin` fails the folder as it fails on its own. The
 * folder's format risk is the riskiest class found; non-model files (config, tokenizer, README)
 * do not make it `unknown` unless no file has a model format. A truncated walk fails closed.
 */
export function triageModelFolder(
  dir: string,
  listing: ModelFolderListing,
  opts: { provenanceVerified?: boolean } = {},
): ModelArtifactTriage {
  const artifact = `${basename(dir)}/`;
  const byRisk = new Map<ArtifactFormatRisk, string[]>();
  for (const f of listing.files) {
    const r = triageModelArtifact(f, { provenanceVerified: true }).formatRisk;
    byRisk.set(r, [...(byRisk.get(r) ?? []), f]);
  }
  const findings: ModelArtifactFinding[] = [];
  for (const f of byRisk.get("code-exec") ?? []) {
    findings.push({
      label: `code-execution-on-load format (${extname(f).toLowerCase()}): ${f}`,
      rationale:
        "This file can execute arbitrary code when deserialized (Python pickle family). Do not load an untrusted folder that holds it; prefer a .safetensors build, or load in a sandbox with weights-only/trusted-source guarantees.",
      confidence: "high",
    });
  }
  const loader = byRisk.get("loader-hardening") ?? [];
  if (loader.length > 0) {
    findings.push({
      label: `loader-hardening-sensitive format: ${loader.join(", ")}`,
      rationale:
        "No pickle code-exec, but the loaders for this format have shipped memory-safety CVEs (e.g. crafted .gguf → heap overflow in llama.cpp). Verify the source and integrity, and keep the runtime patched.",
      confidence: "heuristic",
    });
  }
  const data = byRisk.get("data-only") ?? [];
  if (data.length > 0) {
    findings.push({
      label: `data-only format: ${data.join(", ")}`,
      rationale:
        "Designed to carry data without code execution — but still UNTRUSTED input. Verify integrity/provenance and process in a sandbox.",
      confidence: "heuristic",
    });
  }
  const formatRisk = RISK_ORDER.find((r) => byRisk.has(r)) ?? "unknown";
  if (formatRisk === "unknown") {
    findings.push({
      label: `no model file found in ${listing.files.length} file(s)`,
      rationale:
        "No file in this folder has a recognised model or dataset extension, so its load-time behavior is unknown. Identify the format before loading it.",
      confidence: "heuristic",
    });
  }
  if (listing.truncated) {
    findings.push({
      label: `folder not fully read (limit ${MODEL_FOLDER_LIMITS.maxFiles} files, depth ${MODEL_FOLDER_LIMITS.maxDepth}, or an unreadable subfolder)`,
      rationale:
        "kit stopped before classifying every file, so a code-exec file could sit in the part it did not read. Triage the model files directly.",
      confidence: "high",
    });
  }
  if (listing.skippedLinks.length > 0) {
    findings.push({
      label: `symlink(s) not followed: ${listing.skippedLinks.join(", ")}`,
      rationale:
        "kit does not follow links out of the folder. Triage what they point at separately.",
      confidence: "heuristic",
    });
  }
  if (opts.provenanceVerified !== true) {
    findings.push({
      label: "unverified provenance",
      rationale:
        "No verified source/signature/known-good hash for this folder. Pin and verify the hashes of its files before loading.",
      confidence: "heuristic",
    });
  }
  const passed = !findings.some((f) => f.confidence === "high");
  return { artifact, ext: "", formatRisk, findings, passed };
}
