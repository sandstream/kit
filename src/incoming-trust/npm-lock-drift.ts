import type { NpmArtifact, NpmDependencyEdge, NpmLockInventory, NpmPackage } from "./npm-lock.js";
import { packageName } from "./npm-lock-read.js";
import { relativePath } from "./npm-lock-workspaces.js";

export type NpmLockDriftIntent =
  { kind: "direct"; owner: string; name: string } | { kind: "root-override"; name: string };

type Scope = "target" | "transitive" | "shared" | "unrelated";
type ChangeKind = "added" | "removed" | "changed";
type SlotField = "name" | "version" | "source" | "integrity" | "flags" | "workspace" | "metadata";

export interface NpmLockDriftRecords {
  /** Full canonical package records, including modeled fields, as SHA-256 digests. */
  readonly packageRecords: ReadonlyMap<string, string>;
  readonly packageMetadata: ReadonlyMap<string, string>;
  readonly legacyDependencies: string | null;
}

interface DriftRecordComparison {
  readonly before: NpmLockDriftRecords;
  readonly after: NpmLockDriftRecords;
}

export type NpmLockDriftChange = (
  | { item: "slot"; fields: SlotField[] }
  | {
      item: "edge";
      section: NpmDependencyEdge["section"];
      name: string;
      beforeTarget?: string | null;
      afterTarget?: string | null;
    }
) & { path: string; change: ChangeKind; scope: Scope };

export type NpmLockDrift =
  | { status: "observed"; changes: NpmLockDriftChange[] }
  | {
      status: "unavailable";
      reason:
        | "incomplete-inventory"
        | "incompatible-lockfiles"
        | "unresolved-graph"
        | "unresolved-intent"
        | "unverified-legacy-view"
        | "unverified-package-records";
    };

type ResolvedEdge = NpmDependencyEdge & { target: string | null };
type Slot = {
  package: NpmPackage;
  source?: NpmArtifact["source"];
  workspaceTarget?: string;
  edges: Map<string, ResolvedEdge>;
};
type Graph = { slots: Map<string, Slot>; roots: Set<string> };
type Reachability = {
  seeds: Set<string>;
  target: Set<string>;
  other: Set<string>;
  selected: Set<ResolvedEdge>;
};

const MAX_SLOTS = 20_000;
const MAX_EDGES = 100_000;

function keyed<T>(entries: T[], key: (entry: T) => string): Map<string, T> | undefined {
  const result = new Map<string, T>();
  for (const entry of entries) {
    const name = key(entry);
    if (result.has(name)) return undefined;
    result.set(name, entry);
  }
  return result;
}

function installedSlot(path: string): { parent: string; name: string } | undefined {
  const match = /^(?:(.+)\/)?node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path);
  if (!match || !packageName(match[2])) return undefined;
  return { parent: match[1] ?? "", name: match[2] };
}

function validSlotPath(
  path: string,
  isProjectRoot: boolean,
  packages: Map<string, NpmPackage>,
  links: Map<string, NpmLockInventory["links"][number]>,
): boolean {
  if (path && !relativePath(path)) return false;
  if (isProjectRoot) return true;
  const installed = installedSlot(path);
  return installed !== undefined && packages.has(installed.parent) && !links.has(installed.parent);
}

function makeSlots(inventory: NpmLockInventory, roots: Set<string>): Map<string, Slot> | undefined {
  const packages = keyed(inventory.packages, (pkg) => pkg.path);
  const artifacts = keyed(inventory.artifacts, (artifact) => artifact.packagePath);
  const links = keyed(inventory.links, (link) => link.path);
  if (!packages || !artifacts || !links) return undefined;
  const slots = new Map<string, Slot>();
  for (const [path, pkg] of packages) {
    const artifact = artifacts.get(path);
    const link = links.get(path);
    const workspaceTarget = link?.target ?? undefined;
    if (link && !validWorkspaceLink(path, workspaceTarget, packages, roots)) return undefined;
    const isProjectRoot = roots.has(path);
    const roles = Number(isProjectRoot) + Number(Boolean(artifact)) + Number(Boolean(link));
    if (roles !== 1 || !validSlotPath(path, isProjectRoot, packages, links)) return undefined;
    slots.set(path, { package: pkg, source: artifact?.source, workspaceTarget, edges: new Map() });
  }
  if (slots.size !== roots.size + artifacts.size + links.size) return undefined;
  return slots;
}

function validWorkspaceLink(
  path: string,
  target: string | undefined,
  packages: Map<string, NpmPackage>,
  roots: Set<string>,
): boolean {
  if (!target || !roots.has(target)) return false;
  const name = installedSlot(path)?.name;
  return name !== undefined && packages.get(target)?.name === name;
}

/** Find the nearest installed slot using the same ancestor lookup as the lock inventory. */
function resolvedTarget(graph: Graph, from: string, name: string): string | null {
  for (
    let directory = from;
    ;
    directory = directory.slice(0, Math.max(0, directory.lastIndexOf("/")))
  ) {
    if (directory !== "node_modules" && !directory.endsWith("/node_modules")) {
      const path = directory ? `${directory}/node_modules/${name}` : `node_modules/${name}`;
      if (graph.slots.has(path)) return path;
    }
    if (!directory) return null;
  }
}

function expectedName(edge: NpmDependencyEdge): string | undefined {
  if (!edge.spec.startsWith("npm:")) return edge.name;
  return /^npm:((?:@[^/]+\/)?[^@]+)@.+$/.exec(edge.spec)?.[1];
}

function resolveEdge(graph: Graph, edge: NpmDependencyEdge): ResolvedEdge | undefined {
  const expected = expectedName(edge);
  if (!expected || !packageName(expected)) return undefined;
  const target = resolvedTarget(graph, edge.from, edge.name);
  if (target === null) return edge.optional ? { ...edge, target } : undefined;
  const slot = graph.slots.get(target)!;
  if (slot.package.name !== expected) return undefined;
  if (
    edge.section === "peerDependencies" &&
    !graph.roots.has(edge.from) &&
    target.startsWith(`${edge.from}/node_modules/`)
  )
    return undefined;
  return { ...edge, target };
}

function addEdge(graph: Graph, edge: NpmDependencyEdge): boolean {
  const parent = graph.slots.get(edge.from);
  const key = JSON.stringify([edge.section, edge.name]);
  if (!parent || parent.workspaceTarget || parent.edges.has(key) || !packageName(edge.name))
    return false;
  const resolved = resolveEdge(graph, edge);
  if (!resolved) return false;
  parent.edges.set(key, resolved);
  return true;
}

function lockGraph(inventory: NpmLockInventory): Graph | undefined {
  const { packages, artifacts, links, edges, workspaces } = inventory;
  if (
    packages.length > MAX_SLOTS ||
    edges.length > MAX_EDGES ||
    artifacts.length + links.length + workspaces.packages.length >= packages.length
  )
    return undefined;
  const roots = new Set(["", ...workspaces.packages]);
  if (roots.size !== 1 + workspaces.packages.length) return undefined;
  const slots = makeSlots(inventory, roots);
  if (!slots) return undefined;
  const graph = { slots, roots };
  return edges.every((edge) => addEdge(graph, edge)) ? graph : undefined;
}

function reachable(graph: Graph, starts: Set<string>, skip?: Set<ResolvedEdge>): Set<string> {
  const seen = new Set(starts);
  const queue = [...starts];
  const add = (path: string | null | undefined) => {
    if (path && !seen.has(path)) {
      seen.add(path);
      queue.push(path);
    }
  };
  for (const path of queue) {
    const slot = graph.slots.get(path)!;
    add(slot.workspaceTarget);
    for (const edge of slot.edges.values()) {
      if (!skip?.has(edge)) add(edge.target);
    }
  }
  return seen;
}

function overrideEdges(graph: Graph, name: string): Set<ResolvedEdge> | undefined {
  const selected = new Set<ResolvedEdge>();
  for (const path of reachable(graph, graph.roots)) {
    for (const edge of graph.slots.get(path)!.edges.values()) {
      if (edge.name !== name && expectedName(edge) !== name) continue;
      if (edge.spec.startsWith("npm:")) return undefined;
      if (edge.target && graph.slots.get(edge.target)?.workspaceTarget) return undefined;
      selected.add(edge);
    }
  }
  return selected;
}

function resolveIntent(graph: Graph, intent: NpmLockDriftIntent): Reachability | undefined {
  const { slots, roots } = graph;
  const selected =
    intent.kind === "root-override"
      ? overrideEdges(graph, intent.name)
      : new Set(
          roots.has(intent.owner)
            ? [...slots.get(intent.owner)!.edges.values()].filter(
                (edge) => edge.name === intent.name,
              )
            : [],
        );
  if (!selected) return undefined;
  const seeds = new Set<string>();
  for (const { target } of selected) if (target !== null) seeds.add(target);
  return {
    selected,
    seeds,
    target: reachable(graph, seeds),
    other: reachable(graph, roots, selected),
  };
}

type Side = { reach: Reachability; path: string; edge?: ResolvedEdge };

function scopeOf(before: Side | undefined, after: Side | undefined): Scope {
  const sides = [before, after].filter((side) => side !== undefined);
  const selected = ({ reach, edge }: Side) => edge !== undefined && reach.selected.has(edge);
  if (sides.some((side) => !selected(side) && !side.reach.target.has(side.path)))
    return "unrelated";
  if (sides.some((side) => !selected(side) && side.reach.other.has(side.path))) return "shared";
  if (sides.every((side) => selected(side) || side.reach.seeds.has(side.path))) return "target";
  return "transitive";
}

function changeKind<T>(before: T | undefined, after: T | undefined): ChangeKind {
  return before === undefined ? "added" : after === undefined ? "removed" : "changed";
}

function flagsOf(pkg: NpmPackage) {
  const { dev, optional, devOptional, inBundle, hasShrinkwrap } = pkg.flags;
  return [dev, optional, devOptional, inBundle, hasShrinkwrap, pkg.hasInstallScript];
}

function changedSlotFields(before: Slot | undefined, after: Slot | undefined): SlotField[] {
  if (!before || !after) return [];
  const a = before.package;
  const b = after.package;
  const fields: SlotField[] = [];
  if (a.name !== b.name) fields.push("name");
  if (a.version !== b.version) fields.push("version");
  if (a.resolved !== b.resolved || before.source !== after.source) fields.push("source");
  if (a.integrity !== b.integrity) fields.push("integrity");
  const formerFlags = flagsOf(a);
  if (flagsOf(b).some((value, index) => value !== formerFlags[index])) fields.push("flags");
  if (before.workspaceTarget !== after.workspaceTarget) fields.push("workspace");
  return fields;
}

function sameEdge(before: ResolvedEdge | undefined, after: ResolvedEdge | undefined): boolean {
  return (
    before !== undefined &&
    after !== undefined &&
    before.spec === after.spec &&
    before.optional === after.optional &&
    before.target === after.target
  );
}

function compareEdges(
  path: string,
  before: Map<string, ResolvedEdge> | undefined,
  after: Map<string, ResolvedEdge> | undefined,
  reach: { left: Reachability; right: Reachability },
  changes: NpmLockDriftChange[],
): void {
  const { left, right } = reach;
  const keys = [...new Set([...(before?.keys() ?? []), ...(after?.keys() ?? [])])].sort();
  for (const key of keys) {
    const a = before?.get(key);
    const b = after?.get(key);
    if (sameEdge(a, b)) continue;
    const { section, name } = (a ?? b)!;
    changes.push({
      item: "edge",
      path,
      section,
      name,
      change: changeKind(a, b),
      scope: scopeOf(a && { reach: left, path, edge: a }, b && { reach: right, path, edge: b }),
      ...(a && { beforeTarget: a.target }),
      ...(b && { afterTarget: b.target }),
    });
  }
}

function compareGraphs(
  before: Graph,
  after: Graph,
  left: Reachability,
  right: Reachability,
  records?: DriftRecordComparison,
) {
  const changes: NpmLockDriftChange[] = [];
  const paths = [...new Set([...before.slots.keys(), ...after.slots.keys()])].sort();
  const reach = { left, right };
  for (const path of paths) {
    const a = before.slots.get(path);
    const b = after.slots.get(path);
    const fields = changedSlotFields(a, b);
    if (
      a &&
      b &&
      records?.before.packageMetadata.get(path) !== records?.after.packageMetadata.get(path)
    )
      fields.push("metadata");
    if (!a || !b || fields.length) {
      changes.push({
        item: "slot",
        path,
        change: changeKind(a, b),
        scope: scopeOf(a && { reach: left, path }, b && { reach: right, path }),
        fields,
      });
    }
    compareEdges(path, a?.edges, b?.edges, reach, changes);
  }
  return changes;
}

const RECORD_DIGEST = /^[0-9a-f]{64}$/;

function completeRecordCoverage(graph: Graph, metadata: ReadonlyMap<string, string>): boolean {
  return (
    metadata.size === graph.slots.size &&
    [...graph.slots.keys()].every((path) => RECORD_DIGEST.test(metadata.get(path) ?? ""))
  );
}

function recordsMatch(
  before: ReadonlyMap<string, string>,
  after: ReadonlyMap<string, string>,
): boolean {
  if (before.size !== after.size) return false;
  for (const [path, digest] of before) if (after.get(path) !== digest) return false;
  return true;
}

function recordGap(
  records: DriftRecordComparison,
  before: Graph,
  after: Graph,
  hasLegacyReaders: boolean,
): "unverified-legacy-view" | "unverified-package-records" | undefined {
  const observed = [
    [before, records.before],
    [after, records.after],
  ] as const;
  for (const [graph, side] of observed) {
    if (
      !completeRecordCoverage(graph, side.packageRecords) ||
      !completeRecordCoverage(graph, side.packageMetadata)
    )
      return "unverified-package-records";
  }
  const legacy = records.before.legacyDependencies;
  if (legacy !== records.after.legacyDependencies) return "unverified-legacy-view";
  if (legacy === null) return;
  if (!RECORD_DIGEST.test(legacy)) return "unverified-legacy-view";
  if (
    hasLegacyReaders &&
    !recordsMatch(records.before.packageRecords, records.after.packageRecords)
  )
    return "unverified-legacy-view";
}

/** Bound changes to the supplied lock graphs and intent. This does not reproduce npm resolution. */
export function compareNpmLockDrift(
  before: NpmLockInventory,
  after: NpmLockInventory,
  intent: NpmLockDriftIntent,
  records?: DriftRecordComparison,
): NpmLockDrift {
  if (
    [before, after].some((row) => row.completeness.status !== "complete" || row.issues.length > 0)
  )
    return { status: "unavailable", reason: "incomplete-inventory" };
  if (
    !before.lockfileName ||
    !before.lockfileVersion ||
    before.lockfileName !== after.lockfileName ||
    before.lockfileVersion !== after.lockfileVersion
  )
    return { status: "unavailable", reason: "incompatible-lockfiles" };
  const oldGraph = lockGraph(before);
  const newGraph = lockGraph(after);
  if (!oldGraph || !newGraph) return { status: "unavailable", reason: "unresolved-graph" };
  const gap = records && recordGap(records, oldGraph, newGraph, before.lockfileVersion === 2);
  if (gap) return { status: "unavailable", reason: gap };
  const left = resolveIntent(oldGraph, intent);
  const right = resolveIntent(newGraph, intent);
  if (!left || !right || left.seeds.size + right.seeds.size === 0)
    return { status: "unavailable", reason: "unresolved-intent" };
  return { status: "observed", changes: compareGraphs(oldGraph, newGraph, left, right, records) };
}
