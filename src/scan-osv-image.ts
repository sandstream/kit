import { lstat, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { scannerObject, scannerRecord } from "./check-scanner-evidence.js";
import { isSafeImageRef } from "./image-scan.js";
import { runOsvSourceScan } from "./osv-source-check.js";
import type { ScannerEvidence, ScannerProcess } from "./scan-result.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

type Run = (args: string[], cwd: string) => Promise<ExecResult>;
type Image = { id: string; layers: string[] };

const DIGEST = /^sha256:[a-f0-9]{64}$/;

function digest(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value);
}

function fullImageId(ref: string): string | undefined {
  if (digest(ref)) return ref;
  const id = "sha256:" + ref;
  return digest(id) ? id : undefined;
}

function canonicalRef(ref: string): string {
  const slash = ref.indexOf("/");
  const first = slash === -1 ? "" : ref.slice(0, slash);
  const qualified = first === "localhost" || first.includes(".") || first.includes(":");
  const registry = qualified ? first : "docker.io";
  let name = qualified ? ref.slice(slash + 1) : ref;
  const host = registry === "index.docker.io" ? "docker.io" : registry;
  if (host === "docker.io" && !name.includes("/")) name = "library/" + name;
  return (
    host +
    "/" +
    (name.includes("@") || name.split("/").at(-1)?.includes(":") ? name : name + ":latest")
  );
}

function matchesReference(image: Record<string, unknown>, ref: string): boolean {
  const id = fullImageId(ref);
  if (id) return image.Id === id;
  const references = ref.includes("@") ? image.RepoDigests : image.RepoTags;
  return (
    Array.isArray(references) &&
    references.some(
      (candidate) => typeof candidate === "string" && canonicalRef(candidate) === canonicalRef(ref),
    )
  );
}

function readImage(stdout: string, ref: string): Image | undefined {
  let rows: unknown;
  try {
    rows = JSON.parse(stdout);
  } catch {
    return undefined;
  }
  if (!Array.isArray(rows) || rows.length !== 1) return undefined;
  const image: unknown = rows[0];
  if (!scannerRecord(image) || !digest(image.Id) || !scannerRecord(image.RootFS)) return undefined;
  if (!matchesReference(image, ref)) return undefined;
  const { Type, Layers } = image.RootFS;
  if (Type !== "layers") return undefined;
  if (Layers === null) return { id: image.Id, layers: [] };
  if (!Array.isArray(Layers) || !Layers.every(digest)) return undefined;
  return { id: image.Id, layers: Layers };
}

async function inspectImage(ref: string, cwd: string, docker: Run): Promise<Image | undefined> {
  const args = ["image", "inspect", "--", ref];
  const first = await docker(args, cwd);
  if (first.ok) return readImage(first.stdout, ref);
  if (fullImageId(ref) || first.didNotStart || first.timedOut || first.noNumericExitStatus)
    return undefined;
  const pull = await docker(["image", "pull", "--", ref], cwd);
  if (!pull.ok) return undefined;
  const inspected = await docker(args, cwd);
  return inspected.ok ? readImage(inspected.stdout, ref) : undefined;
}

function reportedLayers(metadata: unknown): string[] | undefined {
  if (!scannerRecord(metadata) || !Array.isArray(metadata.layer_metadata)) return undefined;
  const layers: string[] = [];
  for (const row of metadata.layer_metadata) {
    if (!scannerRecord(row) || typeof row.is_empty !== "boolean") return undefined;
    if (row.is_empty) continue;
    if (!digest(row.diff_id)) return undefined;
    layers.push(row.diff_id);
  }
  return layers;
}

function imageEvidence(stdout: string, image: Image): ScannerEvidence {
  const report = scannerObject(stdout);
  if (!report && stdout.trim())
    return {
      status: "partial",
      reportGap: "malformed",
      reason: "OSV supplied an invalid image report",
    };
  if (report?.image_metadata === undefined)
    return {
      status: "partial",
      reportGap: "missing",
      reason: "OSV did not provide image layer evidence",
    };
  const layers = reportedLayers(report.image_metadata);
  if (!layers)
    return {
      status: "partial",
      reportGap: "malformed",
      reason: "OSV supplied invalid image layer evidence",
    };
  if (
    layers.length !== image.layers.length ||
    layers.some((layer, index) => layer !== image.layers[index])
  )
    return {
      status: "partial",
      reportGap: "partial",
      reason: "OSV reported layers other than the exported image",
    };
  return { status: "complete", imageId: image.id };
}

async function exportAndScan(
  root: string,
  args: string[],
  image: Image,
  run: Run,
  docker: Run,
): Promise<ScannerProcess | undefined> {
  const work = await mkdtemp(join(tmpdir(), "kit-osv-image-")).catch(() => undefined);
  if (!work) return undefined;
  let result: ScannerProcess | undefined;
  let cleanupFailed = false;
  try {
    const archive = join(work, "image.tar");
    const saved = await docker(["image", "save", "--output", archive, "--", image.id], root);
    const file = saved.ok ? await lstat(archive).catch(() => undefined) : undefined;
    if (file?.isFile() && file.size > 0) {
      const process = await runOsvSourceScan([...args.slice(0, -1), "--archive", archive], (argv) =>
        run(argv, root),
      );
      result = { ...process, evidence: imageEvidence(process.stdout, image) };
    }
  } finally {
    await rm(work, { recursive: true, force: true, maxRetries: 3 }).catch(() => {
      cleanupFailed = true;
    });
  }
  if (cleanupFailed)
    return {
      ...(result ?? { ok: false, stdout: "" }),
      stderr: "OSV image archive cleanup failed",
      evidence: {
        status: "partial",
        reportGap: "partial",
        reason: "OSV image archive cleanup failed",
      },
    };
  return result;
}

export async function runOsvImageWithCoverage(
  root: string,
  args: string[],
  run: Run,
  docker: Run,
): Promise<ScannerProcess> {
  const ref = args.at(-1) ?? "";
  const image = isSafeImageRef(ref) ? await inspectImage(ref, root, docker) : undefined;
  const scanned = image ? await exportAndScan(root, args, image, run, docker) : undefined;
  if (scanned) return scanned;
  if (fullImageId(ref))
    return { ok: false, stdout: "", stderr: "OSV could not export the requested local image ID" };
  const process = await run(args, root);
  return {
    ...process,
    evidence: {
      status: "partial",
      reportGap: "unsupported",
      reason: "OSV ran without a verified Docker image archive",
    },
  };
}
