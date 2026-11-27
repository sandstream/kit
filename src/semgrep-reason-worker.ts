import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";
import { scannerRecord } from "./check-scanner-evidence.js";
import {
  withSealedDataImage,
  withSealedExecutableSnapshot,
} from "./incoming-trust/sealed-candidate.js";
import { captureIncomingSnapshot, verifyIncomingSnapshot } from "./incoming-trust/snapshot.js";
import { containsSnapshotPath } from "./incoming-trust/snapshot-storage.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { pairedSemgrepOutput } from "./scan-semgrep-coverage.js";
import {
  semgrepReasonKey,
  semgrepReasonLanguage,
  validReasonPath,
  verifiedSemgrepReasonLine,
} from "./semgrep-reason-evidence.js";
import { semgrepReasonRequestSchema, type SemgrepReasonRequest } from "./semgrep-reason-recheck.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

const MIB = 1024 * 1024;
const runtimeLimits = { maxEntries: 20_000, maxBytes: 440 * MIB, maxFileBytes: 240 * MIB };
const sourceLimits = { maxEntries: 128, maxBytes: 32 * MIB, maxFileBytes: 8 * MIB };
const BOOTSTRAP =
  "import sys; sys.path.append(sys.argv.pop(1)); sys.argv[0]='semgrep'; from semgrep.main import main; main()";
const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

function sandboxArguments(
  runtime: string,
  input: string,
  output: string,
  python: string,
  core: string,
) {
  const named = { TOOL: runtime, INPUT: input, OUTPUT: output, PYTHON: python, CORE: core };
  const reads = [
    '(subpath "/usr/lib")',
    '(subpath "/System/Library")',
    '(literal "/dev/null")',
    '(literal "/dev/urandom")',
    '(subpath (param "TOOL"))',
    '(subpath (param "INPUT"))',
    '(subpath (param "OUTPUT"))',
  ].join(" ");
  const execution = '(literal (param "PYTHON")) (literal (param "CORE"))';
  const parents = new Set<string>();
  for (const path of Object.values(named)) {
    for (let parent = dirname(path); ; parent = dirname(parent)) {
      parents.add(parent);
      if (parent === dirname(parent)) break;
    }
  }
  const metadata = [...parents].map((path, index): [string, string] => ["META_" + index, path]);
  const profile = [
    "(version 1)",
    "(deny default)",
    '(import "system.sb")',
    "(allow process-fork sysctl-read)",
    "(deny network*)",
    `(allow process-exec ${execution})`,
    `(deny process-exec (require-not (require-any ${execution})))`,
    `(allow file-read* ${reads})`,
    `(deny file-read-data (require-not (require-any (literal "/") ${reads})))`,
    '(allow file-write* (subpath (param "OUTPUT")))',
    '(deny file-write* (require-not (subpath (param "OUTPUT"))))',
    "(allow file-read-metadata " +
      metadata.map(([key]) => `(literal (param "${key}"))`).join(" ") +
      ")",
  ].join("\n");
  return [
    "-p",
    profile,
    ...Object.entries(named)
      .concat(metadata)
      .flatMap(([key, value]) => ["-D", `${key}=${value}`]),
  ];
}

function stopGroup(pid: number) {
  if (!pid) return;
  try {
    process.kill(-pid, "SIGKILL");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
  }
}

function sandboxedScanner(runtime: string, input: string, output: string) {
  const python = join(runtime, "bin", "python3.12");
  const site = join(runtime, "lib", "python3.12", "site-packages");
  const core = join(site, "semgrep", "bin", "semgrep-core");
  for (const file of [python, core]) {
    if (realpathSync(file) !== file || !lstatSync(file).isFile())
      throw new Error("Unsealed tool entry");
  }
  const profile = sandboxArguments(runtime, input, output, python, core);
  const env = {
    LANG: "C",
    PATH: "/usr/bin:/bin",
    HOME: output,
    XDG_CONFIG_HOME: output,
    XDG_CACHE_HOME: output,
    TMPDIR: output,
    SEMGREP_SEND_METRICS: "off",
    SEMGREP_ENABLE_VERSION_CHECK: "0",
    SEMGREP_SETTINGS_FILE: join(output, "settings.yml"),
    SSL_CERT_FILE: join(site, "certifi", "cacert.pem"),
  };
  const run = (command: string, args: string[]) => {
    const options = {
      cwd: input,
      env,
      encoding: "utf8" as const,
      timeout: 25_000,
      maxBuffer: 8 * MIB,
      // Node's spawnSync runtime carries this option through to the child process group.
      detached: true,
      killSignal: "SIGKILL" as const,
    };
    const result = spawnSync("/usr/bin/sandbox-exec", [...profile, command, ...args], options);
    stopGroup(result.pid);
    if (result.error || result.status !== 0 || result.stderr.trim())
      throw new Error("Retained scan failed");
    return result.stdout;
  };
  return {
    scan: (args: string[]) => run(python, ["-I", "-S", "-B", "-c", BOOTSTRAP, site, ...args]),
    comments: (file: string, language: string) =>
      run(core, ["-dump_tree_sitter_cst", "-lang", language, `./${file}`]),
  };
}

function copyFile(root: string, source: string, target: string, maxBytes: number) {
  if (!containsSnapshotPath(root, source) || realpathSync(source) !== source)
    throw new Error("Source outside scope");
  const observed = lstatSync(source, { bigint: true });
  const content = readRegularFileBytesIfPresent(source, maxBytes, observed);
  if (!content || realpathSync(source) !== source) throw new Error("Source changed");
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
  writeFileSync(target, content, { flag: "wx", mode: 0o600 });
  return { size: content.byteLength, sha256: digest(content) };
}

function assertRetainedFiles(
  snapshot: string,
  expected: Map<string, ReturnType<typeof copyFile>>,
  hash: string,
) {
  const bytes = readRegularFileBytesIfPresent(join(snapshot, "manifest.json"), MIB);
  if (!bytes || digest(bytes) !== hash) throw new Error("Retained manifest changed");
  const parsed = parseJsonObject(bytes, MIB);
  const entries = "value" in parsed ? parsed.value.entries : undefined;
  if (!Array.isArray(entries)) throw new Error("Missing retained scope");
  for (const row of entries) {
    if (!scannerRecord(row) || typeof row.path !== "string") throw new Error("Invalid entry");
    if (row.kind === "directory") continue;
    if (!sameRetainedFile(row, expected.get(row.path))) throw new Error("Retained input changed");
    expected.delete(row.path);
  }
  if (expected.size) throw new Error("Missing retained file");
}

function sameRetainedFile(row: Record<string, unknown>, file?: ReturnType<typeof copyFile>) {
  return (
    file &&
    row.kind === "file" &&
    row.size === file.size &&
    row.sha256 === file.sha256 &&
    row.executable === false
  );
}

function retainedRulePath(request: SemgrepReasonRequest) {
  const config = relative(request.root, resolve(request.root, request.config));
  if (!validReasonPath(config) || ![".yml", ".yaml", ".json"].includes(extname(config)))
    throw new Error("Unsupported rule file");
  return config;
}

function retainInputs(root: string, config: string, work: string, targets: string[]) {
  const staged = join(work, "staged");
  const container = join(work, "input");
  const snapshot = join(container, "snapshot");
  mkdirSync(container, { mode: 0o700 });
  const rules = copyFile(root, join(root, config), join(staged, config), MIB);
  const expected = new Map([[config, rules]]);
  let bytes = rules.size;
  for (const file of targets) {
    const observed = copyFile(
      root,
      join(root, file),
      join(staged, file),
      Math.min(8 * MIB, 32 * MIB - bytes),
    );
    expected.set(file, observed);
    bytes += observed.size;
  }
  const captured = captureIncomingSnapshot(staged, snapshot, sourceLimits);
  assertRetainedFiles(snapshot, expected, captured.digest);
  return { container, digest: captured.digest };
}

function verifiedComments(
  request: SemgrepReasonRequest,
  runtime: string,
  { source, config, output }: { source: string; config: string; output: string },
  files: string[],
) {
  const tool = sandboxedScanner(runtime, source, output);
  if (tool.scan(["--version"]).trim() !== "1.184.0") throw new Error("Unsupported Semgrep version");
  const report = join(output, "report.sarif");
  const native = tool.scan([
    "scan",
    "--config",
    `./${config}`,
    "--json",
    "--sarif-output",
    report,
    "--no-git-ignore",
    "--metrics",
    "off",
    "--disable-version-check",
    "--quiet",
    ...(request.preserveRuleIds ? ["--no-rewrite-rule-ids"] : []),
    "--",
    ...files.map((file) => `./${file}`),
  ]);
  const sarif = readRegularFileBytesIfPresent(report);
  if (!sarif) throw new Error("Missing retained report");
  const paired = pairedSemgrepOutput(
    source,
    native,
    new TextDecoder("utf-8", { fatal: true }).decode(sarif),
  );
  if (
    paired.evidence.status !== "complete" ||
    JSON.stringify(paired.tested?.sort()) !== JSON.stringify(files)
  )
    throw new Error("Retained scan scope incomplete");
  const eligible = new Set(
    paired.markCandidates.flatMap(({ target }) => (target ? [semgrepReasonKey(target)] : [])),
  );
  const sources = new Map<string, { text: string; cst: string }>();
  return request.targets.map((target) => {
    if (!eligible.has(semgrepReasonKey(target))) return null;
    let parsed = sources.get(target.file);
    if (!parsed) {
      const file = readRegularFileBytesIfPresent(join(source, target.file));
      const language = semgrepReasonLanguage(target.file);
      if (!file || !language) return null;
      parsed = {
        text: new TextDecoder("utf-8", { fatal: true }).decode(file),
        cst: tool.comments(target.file, language),
      };
      sources.set(target.file, parsed);
    }
    return verifiedSemgrepReasonLine(parsed.text, target, parsed.cst) ?? null;
  });
}

function run(request: SemgrepReasonRequest): (number | null)[] | undefined {
  if (process.platform !== "darwin" || process.arch !== "arm64" || isReadOnlyMode())
    return undefined;
  if (
    realpathSync(request.root) !== request.root ||
    realpathSync(request.runtime) !== request.runtime ||
    containsSnapshotPath(request.root, request.runtime) ||
    containsSnapshotPath(request.runtime, request.root)
  )
    return undefined;
  const files = [...new Set(request.targets.map(({ file }) => file))].sort();
  if (files.length > 4) return undefined;
  const config = retainedRulePath(request);
  const result = withSealedExecutableSnapshot(
    request.runtime,
    request.digest,
    runtimeLimits,
    (runtime) => recheckInputs(request, runtime, config, files),
  );
  return "lines" in result ? result.lines : undefined;
}

function recheckInputs(
  request: SemgrepReasonRequest,
  runtime: string,
  config: string,
  files: string[],
) {
  let expected = "";
  return withSealedDataImage(
    (workspace) => {
      mkdirSync(join(workspace, "output"), { mode: 0o700 });
      const retained = retainInputs(request.root, config, workspace, files);
      expected = retained.digest;
      return retained.container;
    },
    (mount, _assertPinned, workspace) => {
      const snapshot = join(mount, "snapshot");
      if (!verifyIncomingSnapshot(snapshot, expected, sourceLimits).ok)
        throw new Error("Retained source changed");
      const input = { source: join(snapshot, "tree"), config, output: join(workspace, "output") };
      return { lines: verifiedComments(request, runtime, input, files) };
    },
  );
}

try {
  const request = parseJsonObject(Buffer.from(process.argv[2] ?? ""), 16 * 1024);
  const parsed = semgrepReasonRequestSchema.safeParse(
    "value" in request ? request.value : undefined,
  );
  const lines = parsed.success ? run(parsed.data) : undefined;
  if (lines) process.stdout.write(JSON.stringify({ lines }));
  else process.exitCode = 1;
} catch {
  process.exitCode = 1;
}
