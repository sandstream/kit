/**
 * Triage gate — kit installs NOTHING untriaged.
 *
 * Every third-party tool/package kit would install (mise scanners pinned as
 * `aqua:`/`npm:`/`pipx:` refs, etc.) is run through `kit triage` first. Only an
 * explicit triage PASS lets an install proceed. This is WATERTIGHT / fail-closed:
 * a WARN, a FAIL, an offline triage, a missing triage script, or a ref we cannot
 * map to a triage target ALL block the install. The only escape is an explicit
 * `--no-triage` override at the command layer, which itself requires elevation
 * and is audit-logged — heal never takes that escape.
 *
 * Core language runtimes (bare mise names like `node`, `pnpm`) are the trusted
 * base: mise installs them from its registry with checksum verification, and
 * they are the language floor kit itself runs on. They pass without a reputation
 * triage. Anything carrying a `scheme:` (a third-party package/binary) is the
 * supply-chain surface and is always triaged.
 */
import { runTriage, type TriageType, type TriageResult } from "./triage.js";
import { appendTriagePass } from "./triage-receipt.js";
import { warningsField } from "./triage-warnings.js";
import { recordNpxBins, type NpxBinFact } from "./triage-npm-bins.js";

/** Core language runtimes managed by mise core — the trusted base, not triaged. */
export const CORE_RUNTIMES = new Set([
  "node",
  "nodejs",
  "pnpm",
  "npm",
  "yarn",
  "bun",
  "deno",
  "python",
  "python3",
  "go",
  "golang",
  "ruby",
  "java",
  "openjdk",
  "rust",
  "cargo",
  "dotnet",
  "php",
  "zig",
  "elixir",
  "erlang",
]);

/** Schemes whose target is a registry name the triage of that type reads as it stands. */
const REGISTRY_SCHEMES = new Map<string, TriageType>([
  ["crate", "cargo"],
  ["gomod", "go"],
  ["brew", "brew"],
]);

export type TriageMapping =
  | { kind: "runtime" }
  | { kind: "triage"; type: TriageType; target: string }
  | { kind: "untriageable"; ref: string };

/** Extract `owner/repo` from `owner/repo`, a github URL, or a `host/owner/repo`. */
function extractOwnerRepo(rest: string): string | null {
  const cleaned = rest
    .replace(/^https?:\/\//, "")
    .replace(/^github\.com\//, "")
    .replace(/\.git$/, "");
  const m = cleaned.match(/([^/\s]+\/[^/\s@]+)/);
  return m ? m[1] : null;
}

/**
 * Map a mise tool identifier to a triage (type, target), mark it a trusted core
 * runtime, or mark it untriageable (→ the gate will fail-closed on it). PURE.
 */
export function triageTargetFor(tool: string): TriageMapping {
  const ref = tool.trim();
  if (!ref.includes(":")) {
    return CORE_RUNTIMES.has(ref.toLowerCase())
      ? { kind: "runtime" }
      : { kind: "untriageable", ref };
  }
  const idx = ref.indexOf(":");
  const scheme = ref.slice(0, idx).toLowerCase();
  const rest = ref.slice(idx + 1);
  if (scheme === "npm") return { kind: "triage", type: "npm", target: rest };
  if (scheme === "pip" || scheme === "pipx") return { kind: "triage", type: "pip", target: rest };
  if (scheme === "gem") return { kind: "triage", type: "gem", target: rest };
  // The bash gate's refs for `cargo install`, `go install` and `brew install` (install-gate-*.ts).
  const registry = REGISTRY_SCHEMES.get(scheme);
  if (registry) return { kind: "triage", type: registry, target: rest };
  // Everything else that names a repo (aqua/ubi/go/github/cargo/...) → repo triage.
  const ownerRepo = extractOwnerRepo(rest);
  if (ownerRepo) return { kind: "triage", type: "repo", target: `https://github.com/${ownerRepo}` };
  return { kind: "untriageable", ref };
}

export interface GateVerdict {
  tool: string;
  decision: "pass" | "blocked";
  reason: string;
  triageType?: TriageType;
  triageTarget?: string;
  /** On a pass: the triage report's `WARNING` lines (cooling, no licence, very new), if any. */
  warnings?: string[];
}

export interface GateDeps {
  runTriage: (type: TriageType, target: string) => Promise<TriageResult>;
  recordPass?: (type: TriageType, target: string, triagedSpec: string) => Promise<void>;
  /** Write the npm bin-name facts of a triage, pass or not (triage-npm-bins.ts). */
  recordBins?: (facts: NpxBinFact[]) => Promise<unknown>;
}

const defaultDeps: GateDeps = {
  runTriage,
  recordPass: (type, target, triagedSpec) =>
    appendTriagePass({ type, target, sandbox: false, triagedSpec }),
  recordBins: (facts) => recordNpxBins(process.cwd(), facts),
};

function receiptTarget(type: TriageType, target: string): string {
  if (type !== "npm") return target;
  const versionAt = target.lastIndexOf("@");
  return versionAt > 0 ? target.slice(0, versionAt) : target;
}

/** First non-empty line of triage output, for a compact block reason. */
/**
 * The line a blocked operator needs, which is NOT the first one.
 *
 * `triage.py` opens with `Triage: <type> <target>` — so taking the first non-empty line
 * restated the header the caller already prints, and dropped the actual cause. A blocked
 * `kit install` therefore read `triage did not pass (repo X): Triage: repo X`, a tautology,
 * while the reason ("GitHub API rate-limited -- cannot verify (set GITHUB_TOKEN and retry)")
 * sat two lines below and was discarded. The remediation the check suggests is unreachable
 * if the refusal will not say what to remedy.
 *
 * Prefer the first CRITICAL, then the first WARNING, then any line that is not the header or
 * a rule; fall back to the first non-empty line so this can never return less than before.
 */
export function firstLine(output: string): string {
  const lines = output
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  const critical = lines.find((l) => l.includes("CRITICAL:"));
  if (critical) return critical.replace(/^x\s+/, "");
  const warning = lines.find((l) => l.includes("WARNING:"));
  if (warning) return warning.replace(/^!\s+/, "");
  const substantive = lines.find((l) => !/^Triage:/.test(l) && !/^[-─=]+$/.test(l));
  return substantive ?? lines[0] ?? "no triage output";
}

/**
 * Watertight gate: returns `pass` ONLY for a trusted core runtime or an explicit
 * triage PASS. WARN / FAIL / offline / missing-script / unmappable-ref all return
 * `blocked` (fail-closed).
 */
export async function gateInstall(
  tool: string,
  deps: GateDeps = defaultDeps,
): Promise<GateVerdict> {
  const t = triageTargetFor(tool);
  if (t.kind === "runtime") {
    return { tool, decision: "pass", reason: "core language runtime (trusted base)" };
  }
  if (t.kind === "untriageable") {
    return {
      tool,
      decision: "blocked",
      reason: `no triage path for "${t.ref}" — cannot verify, refusing to install (fail-closed)`,
    };
  }
  const res = await deps.runTriage(t.type, t.target);
  if (res.npxBins?.length) await deps.recordBins?.(res.npxBins);
  if (res.passed) {
    try {
      await deps.recordPass?.(t.type, receiptTarget(t.type, t.target), t.target);
    } catch (error) {
      return {
        tool,
        decision: "blocked",
        reason: `triage PASS receipt could not be saved: ${error instanceof Error ? error.message : String(error)}`,
        triageType: t.type,
        triageTarget: t.target,
      };
    }
    return {
      tool,
      decision: "pass",
      reason: `triage passed (${t.type} ${t.target})`,
      triageType: t.type,
      triageTarget: t.target,
      ...warningsField(res.output),
    };
  }
  return {
    tool,
    decision: "blocked",
    reason: `triage did not pass (${t.type} ${t.target}): ${firstLine(res.output)}`,
    triageType: t.type,
    triageTarget: t.target,
  };
}
