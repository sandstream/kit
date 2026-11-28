import { Buffer } from "node:buffer";
import { selectNpmLockDriftIntent } from "../incoming-trust/npm-lock-drift-intent.js";
import {
  compareNpmLockDrift,
  type NpmLockDriftChange,
  type NpmLockDriftIntent,
} from "../incoming-trust/npm-lock-drift.js";
import { packageName } from "../incoming-trust/npm-lock-read.js";
import { relativePath } from "../incoming-trust/npm-lock-workspaces.js";
import { observeLockfileDriftConfig } from "../lockfile-drift-config.js";
import {
  readLockfileDriftSnapshots,
  type LockfileDriftSnapshot,
} from "../lockfile-drift-snapshot.js";
import { sanitizeDisplayText } from "../display-text.js";
import { redactSecrets } from "../utils/redactSecrets.js";

interface DriftOptions {
  enabled: boolean;
  validMode: boolean;
  json: boolean;
  base?: string;
  head?: string;
  lockRoot?: string;
  intent?: string;
  intentKind?: string;
  intentOwner?: string;
  regenerated?: string;
}

interface DriftRequest {
  cwd: string;
  base: string;
  head: string;
  lockRoot: string;
  intent?: NpmLockDriftIntent;
  regenerated?: string;
}

type Counts = Record<NpmLockDriftChange["scope"], number>;
type Settings = ReturnType<typeof observeLockfileDriftConfig>;
type ObservedSettings = Extract<Settings, { status: "observed" }>;
type IntentSelection = Extract<ReturnType<typeof selectNpmLockDriftIntent>, { status: "selected" }>;

interface Regeneration {
  argv: string[];
  scope: "disposable-worktree";
  status: "candidate-required" | "verified" | "unverified";
  revision?: string;
}

interface DriftReport {
  status: "verified" | "warning" | "unverified";
  reason?: string;
  base?: string;
  head?: string;
  lockRoot?: string;
  lockPath?: string;
  intent?: NpmLockDriftIntent;
  intentSource?: "manifest-change" | "explicit";
  counts?: Counts;
  changes?: NpmLockDriftChange[];
  configuration?: { before: Settings; after: Settings };
  regeneration?: Regeneration;
}

function driftIntent(options: DriftOptions): NpmLockDriftIntent | undefined | null {
  if (options.intent === undefined) {
    return options.intentKind === undefined && options.intentOwner === undefined ? undefined : null;
  }
  if (!checkoutRef(options.intent) || !packageName(options.intent)) return null;
  if (options.intentKind === "override") {
    return options.intentOwner === undefined
      ? { kind: "root-override", name: options.intent }
      : null;
  }
  if (options.intentKind !== undefined && options.intentKind !== "direct") return null;
  if (options.intentOwner === undefined || options.intentOwner === ".") {
    return { kind: "direct", owner: "", name: options.intent };
  }
  const owner = options.intentOwner;
  return checkoutRef(owner) && relativePath(owner)
    ? { kind: "direct", owner, name: options.intent }
    : null;
}

function checkoutRef(ref: string): boolean {
  return ref.length > 0 && !ref.startsWith("-") && !/[\x00-\x1f\x7f]/.test(ref);
}

function readRequest(options: DriftOptions): DriftRequest | null {
  if (!options.enabled || !options.validMode || !options.base) return null;
  const head = options.head ?? "HEAD";
  const lockRoot = options.lockRoot ?? ".";
  if (!checkoutRef(options.base) || !checkoutRef(head)) return null;
  if (options.regenerated !== undefined && !checkoutRef(options.regenerated)) return null;
  if (lockRoot !== "." && (!checkoutRef(lockRoot) || !relativePath(lockRoot))) return null;
  const intent = driftIntent(options);
  if (intent === null) return null;
  return {
    cwd: process.cwd(),
    base: options.base,
    head,
    lockRoot: lockRoot === "." ? "" : lockRoot,
    intent,
    regenerated: options.regenerated,
  };
}

function countsOf(changes: NpmLockDriftChange[]): Counts {
  const counts = { target: 0, transitive: 0, shared: 0, unrelated: 0 };
  for (const change of changes) {
    if (change.item === "slot") counts[change.scope]++;
  }
  return counts;
}

function outsideIntent(changes: NpmLockDriftChange[]): boolean {
  return changes.some(({ scope }) => scope === "shared" || scope === "unrelated");
}

function sameProfile(a: ObservedSettings, b: ObservedSettings): boolean {
  return JSON.stringify(a.profile) === JSON.stringify(b.profile);
}

function suggestRegeneration(
  intent: NpmLockDriftIntent,
  declaredChange: boolean,
  flags: readonly string[] | null,
): Regeneration | undefined {
  if (!flags || (!declaredChange && intent.kind === "root-override")) return undefined;
  const args = [
    "npm",
    declaredChange ? "install" : "update",
    "--package-lock-only",
    "--ignore-scripts",
    "--offline",
    "--no-audit",
    "--no-fund",
    ...flags,
  ];
  if (!declaredChange && intent.kind === "direct") {
    if (publicPath(intent.name) !== intent.name) return undefined;
    if (intent.owner) {
      if (!/^[A-Za-z0-9@_./-]+$/.test(intent.owner) || intent.owner.startsWith("-"))
        return undefined;
      if (publicPath(intent.owner) !== intent.owner) return undefined;
      args.push("--workspace=" + intent.owner);
    }
    args.push("--", intent.name);
  }
  return { argv: args, scope: "disposable-worktree", status: "candidate-required" };
}

function manifestBytesMatch(a: LockfileDriftSnapshot, b: LockfileDriftSnapshot): boolean {
  return (
    a.manifests.size === b.manifests.size &&
    [...a.manifests].every(([name, bytes]) => {
      const other = b.manifests.get(name);
      return other !== undefined && Buffer.from(bytes).equals(other);
    })
  );
}

function targetValues(snapshot: LockfileDriftSnapshot, changes: NpmLockDriftChange[]): string {
  const edgeKey = (from: string, section: string, name: string) =>
    JSON.stringify([from, section, name]);
  const declarations = new Map(
    snapshot.inventory.edges.map((edge) => [edgeKey(edge.from, edge.section, edge.name), edge]),
  );
  return JSON.stringify(
    changes
      .filter((change) => change.scope === "target")
      .map((change) => {
        const { path } = change;
        return change.item === "slot"
          ? [change, snapshot.packageRecords.get(path)]
          : [change, declarations.get(edgeKey(path, change.section, change.name))];
      }),
  );
}

interface DriftComparison {
  request: DriftRequest;
  before: LockfileDriftSnapshot;
  after: LockfileDriftSnapshot;
  selection: IntentSelection;
  changes: NpmLockDriftChange[];
}

async function verifyRegeneration(
  context: DriftComparison,
  settings: ObservedSettings,
): Promise<string | undefined> {
  const { request, before, after, selection, changes } = context;
  if (!request.regenerated || !changes.some(({ scope }) => scope === "target")) return undefined;
  const compared = await readLockfileDriftSnapshots(
    request.cwd,
    before.revision,
    request.regenerated,
    request.lockRoot,
  );
  if (compared.status !== "read" || !manifestBytesMatch(after, compared.after)) return undefined;
  const candidateSettings = observeLockfileDriftConfig(compared.after, request.lockRoot);
  if (candidateSettings.status !== "observed" || !sameProfile(settings, candidateSettings))
    return undefined;
  const generated = compareNpmLockDrift(
    before.inventory,
    compared.after.inventory,
    selection.intent,
    { before, after: compared.after },
  );
  if (generated.status !== "observed" || outsideIntent(generated.changes)) return undefined;
  if (targetValues(after, changes) !== targetValues(compared.after, generated.changes))
    return undefined;
  return compared.after.revision;
}

function publicPath(value: string): string {
  return sanitizeDisplayText(redactSecrets(value));
}

function publicIntent(intent: NpmLockDriftIntent): NpmLockDriftIntent {
  const name = publicPath(intent.name);
  return intent.kind === "direct"
    ? { ...intent, name, owner: publicPath(intent.owner) }
    : { ...intent, name };
}

function publicSource<T extends { readonly file: string }>(source: T): T {
  return { ...source, file: publicPath(source.file) };
}

function publicSettings(settings: Settings): Settings {
  const { ci, npmrc, npmrcIssue } = settings.evidence;
  return {
    ...settings,
    evidence: {
      ci: {
        ...ci,
        installs: ci.installs.map((install) => ({
          ...publicSource(install),
          cwd: publicPath(install.cwd),
        })),
        gaps: ci.gaps.map((gap) =>
          gap.source ? { ...gap, source: publicSource(gap.source) } : gap,
        ),
      },
      npmrc: npmrc.map(publicSource),
      ...(npmrcIssue && { npmrcIssue: publicSource(npmrcIssue) }),
    },
  };
}

function publicChanges(changes: NpmLockDriftChange[]): NpmLockDriftChange[] {
  return changes.map((change) => {
    const path = publicPath(change.path);
    if (change.item === "slot") return { ...change, path };
    return {
      ...change,
      path,
      name: publicPath(change.name),
      beforeTarget: change.beforeTarget ? publicPath(change.beforeTarget) : change.beforeTarget,
      afterTarget: change.afterTarget ? publicPath(change.afterTarget) : change.afterTarget,
    };
  });
}

async function auditLockfileDrift(request: DriftRequest): Promise<DriftReport> {
  const snapshots = await readLockfileDriftSnapshots(
    request.cwd,
    request.base,
    request.head,
    request.lockRoot,
  );
  if (snapshots.status !== "read") return { status: "unverified", reason: snapshots.reason };
  const { before, after } = snapshots;
  const identity = comparisonIdentity(request, before, after);
  const selection = selectNpmLockDriftIntent(before.manifests, after.manifests, request.intent);
  if (selection.status !== "selected")
    return { ...identity, status: "unverified", reason: selection.reason };
  const { intent } = selection;
  const compared = compareNpmLockDrift(before.inventory, after.inventory, intent, {
    before,
    after,
  });
  if (compared.status !== "observed")
    return {
      ...identity,
      intent: publicIntent(intent),
      status: "unverified",
      reason: compared.reason,
    };
  return finalizeDrift({ request, before, after, selection, changes: compared.changes });
}

function comparisonIdentity(
  request: DriftRequest,
  before: LockfileDriftSnapshot,
  after: LockfileDriftSnapshot,
): Pick<DriftReport, "base" | "head" | "lockRoot" | "lockPath"> {
  return {
    base: before.revision,
    head: after.revision,
    lockRoot: publicPath(request.lockRoot),
    lockPath: publicPath(after.lockPath),
  };
}

async function checkRegeneration(
  context: DriftComparison,
  settings: ObservedSettings,
): Promise<Regeneration | undefined> {
  const { selection, request, before, after } = context;
  const declaredChange =
    selection.source === "manifest-change" ||
    selectNpmLockDriftIntent(before.manifests, after.manifests).status === "selected";
  const recipe = suggestRegeneration(selection.intent, declaredChange, settings.regenerationFlags);
  if (!recipe || !request.regenerated) return recipe;
  const revision = await verifyRegeneration(context, settings);
  return revision
    ? { ...recipe, status: "verified", revision }
    : { ...recipe, status: "unverified" };
}

async function finalizeDrift(context: DriftComparison): Promise<DriftReport> {
  const { request, before, after, selection, changes } = context;
  const previous = observeLockfileDriftConfig(before, request.lockRoot);
  const current = observeLockfileDriftConfig(after, request.lockRoot);
  const { intent, source } = selection;
  const report = {
    ...comparisonIdentity(request, before, after),
    intent: publicIntent(intent),
    intentSource: source,
    counts: countsOf(changes),
    changes: publicChanges(changes),
    configuration: { before: publicSettings(previous), after: publicSettings(current) },
  };
  if (previous.status !== "observed" || current.status !== "observed")
    return { ...report, status: "unverified", reason: "ci-configuration-unverified" };
  if (!sameProfile(previous, current))
    return { ...report, status: "unverified", reason: "ci-profile-changed" };
  if (current.regenerationFlags === null)
    return { ...report, status: "unverified", reason: "ci-lockfile-disabled" };
  const warning = outsideIntent(changes);
  const regeneration =
    warning || request.regenerated ? await checkRegeneration(context, current) : undefined;
  if (request.regenerated && regeneration?.status !== "verified")
    return { ...report, status: "unverified", reason: "regeneration-unverified", regeneration };
  return { ...report, status: warning ? "warning" : "verified", regeneration };
}

function renderChanges(report: DriftReport): void {
  if (report.counts) {
    const { target, transitive, shared, unrelated } = report.counts;
    console.log(
      "  Changed slots: " +
        target +
        " target, " +
        transitive +
        " transitive, " +
        shared +
        " shared, " +
        unrelated +
        " unrelated",
    );
  }
  for (const change of report.changes ?? []) {
    if (change.scope === "shared" || change.scope === "unrelated")
      console.log(
        "  " +
          change.scope +
          " " +
          change.change +
          " " +
          (change.path || "(root)") +
          (change.item === "edge" ? " " + change.section + "/" + change.name : ""),
      );
  }
}

function render(report: DriftReport): void {
  console.log("Npm lockfile drift: " + report.status);
  if (report.reason) console.log("  Evidence: " + report.reason);
  if (report.intent)
    console.log("  Intended package: " + report.intent.name + " (" + report.intent.kind + ")");
  renderChanges(report);
  const config = report.configuration?.after;
  if (config?.status === "observed") {
    for (const { file, line, command } of config.evidence.ci.installs) {
      console.log("  npm " + command + " in " + file + ":" + line);
    }
  }
  const plan = report.regeneration;
  if (!plan) return;
  if (plan.status === "verified") {
    console.log("  Scoped candidate verified at " + plan.revision);
    return;
  }
  console.log("  Regenerate in a disposable worktree using the base lock and intended manifests.");
  console.log("  " + plan.argv.join(" "));
  console.log(
    "  Commit the candidate there and verify it with --regenerated <ref> before adopting it.",
  );
}

export async function runLockfileDrift(options: DriftOptions): Promise<boolean> {
  const request = readRequest(options);
  const report: DriftReport = request
    ? await auditLockfileDrift(request)
    : { status: "unverified", reason: "invalid-lockfile-drift-arguments" };
  if (options.json) console.log(JSON.stringify({ lockfileDrift: report }, null, 2));
  else render(report);
  return report.status !== "unverified";
}
