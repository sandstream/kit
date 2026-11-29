import { parseJsonObject } from "../utils/json-object.js";
import type { NpmLockDriftIntent } from "./npm-lock-drift.js";
import { dependencySections, object, packageName } from "./npm-lock-read.js";
import { relativePath } from "./npm-lock-workspaces.js";

const MAX_MANIFEST_BYTES = 1024 * 1024;
const SHAPE_FIELDS = [
  "name",
  "workspaces",
  "packageManager",
  "engines",
  "peerDependenciesMeta",
  "bundleDependencies",
  "bundledDependencies",
  "os",
  "cpu",
  "libc",
] as const;

/** Keys are root-relative workspace paths. The root manifest uses the empty key. */
export type NpmDriftManifests = ReadonlyMap<string, Uint8Array>;

type IntentResult =
  | { status: "selected"; intent: NpmLockDriftIntent; source: "manifest-change" | "explicit" }
  | {
      status: "unavailable";
      reason:
        | "invalid-manifest"
        | "workspace-shape"
        | "resolution-shape"
        | "unsupported-overrides"
        | "ambiguous-intent"
        | "intent-mismatch"
        | "no-intent";
    };

type Declaration = { intent: NpmLockDriftIntent; spec: string };
type Manifest = { shape: string; declarations: Map<string, Declaration> };
type IntentGap = Extract<IntentResult, { status: "unavailable" }>;

function stableValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableValue);
  if (!object(value)) return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((key) => [key, stableValue(value[key])]),
  );
}

function packageMap(value: unknown): [string, string][] | null {
  if (value === undefined) return [];
  if (!object(value)) return null;
  const entries: [string, string][] = [];
  for (const [key, spec] of Object.entries(value)) {
    if (!packageName(key) || typeof spec !== "string" || !spec.trim()) return null;
    entries.push([key, spec]);
  }
  return entries;
}

function readDeclarations(
  bytes: Uint8Array,
  owner: string,
): { status: "read"; value: Manifest } | IntentGap {
  const parsed = parseJsonObject(bytes, MAX_MANIFEST_BYTES);
  if (!("value" in parsed)) return { status: "unavailable", reason: "invalid-manifest" };
  const { value } = parsed;
  const declarations = new Map<string, Declaration>();
  for (const section of dependencySections) {
    const dependencies = packageMap(value[section]);
    if (!dependencies) return { status: "unavailable", reason: "invalid-manifest" };
    for (const [name, spec] of dependencies)
      declarations.set(JSON.stringify([section, name]), {
        intent: { kind: "direct", owner, name },
        spec,
      });
  }
  if (owner === "") {
    const overrides = packageMap(value.overrides);
    if (!overrides) {
      return { status: "unavailable", reason: "unsupported-overrides" };
    }
    for (const [name, spec] of overrides)
      declarations.set(JSON.stringify(["overrides", name]), {
        intent: { kind: "root-override", name },
        spec,
      });
  }
  // npm reads overrides from the root manifest. Workspace metadata is read independently.
  const manifest = {
    declarations,
    shape: JSON.stringify(SHAPE_FIELDS.map((field) => stableValue(value[field]))),
  };
  return { status: "read", value: manifest };
}

function intentKey(intent: NpmLockDriftIntent): string {
  return JSON.stringify([intent.kind, intent.kind === "direct" ? intent.owner : "", intent.name]);
}

function compareDeclarations(
  before: Manifest,
  after: Manifest,
  selected: Map<string, NpmLockDriftIntent>,
): void {
  const keys = new Set([...before.declarations.keys(), ...after.declarations.keys()]);
  for (const key of keys) {
    const left = before.declarations.get(key);
    const right = after.declarations.get(key);
    if (left?.spec === right?.spec) continue;
    const { intent } = (right ?? left)!;
    selected.set(intentKey(intent), intent);
  }
}

type ManifestComparison =
  | { status: "compared"; changed: Map<string, NpmLockDriftIntent>; declared: Set<string> }
  | IntentGap;

function compareManifestSets(
  before: NpmDriftManifests,
  after: NpmDriftManifests,
): ManifestComparison {
  if (!before.has("") || !after.has(""))
    return { status: "unavailable", reason: "invalid-manifest" };
  if (before.size !== after.size || [...before.keys()].some((owner) => !after.has(owner)))
    return { status: "unavailable", reason: "workspace-shape" };

  const changed = new Map<string, NpmLockDriftIntent>();
  const declared = new Set<string>();
  for (const [owner, bytes] of before) {
    if (owner !== "" && !relativePath(owner))
      return { status: "unavailable", reason: "invalid-manifest" };
    const left = readDeclarations(bytes, owner);
    const right = readDeclarations(after.get(owner)!, owner);
    if (left.status === "unavailable") return left;
    if (right.status === "unavailable") return right;
    if (left.value.shape !== right.value.shape)
      return { status: "unavailable", reason: "resolution-shape" };
    for (const declaration of right.value.declarations.values())
      declared.add(intentKey(declaration.intent));
    compareDeclarations(left.value, right.value, changed);
  }
  return { status: "compared", changed, declared };
}

/** Infer a single declaration change, or check an explicit intent against both manifest sets. */
export function selectNpmLockDriftIntent(
  before: NpmDriftManifests,
  after: NpmDriftManifests,
  explicit?: NpmLockDriftIntent,
): IntentResult {
  const comparison = compareManifestSets(before, after);
  if (comparison.status === "unavailable") return comparison;
  const { changed, declared } = comparison;
  if (changed.size > 1) return { status: "unavailable", reason: "ambiguous-intent" };
  const [inferred] = changed.values();
  if (explicit) {
    const key = intentKey(explicit);
    const matches = inferred ? key === intentKey(inferred) : declared.has(key);
    if (!matches) return { status: "unavailable", reason: "intent-mismatch" };
    return { status: "selected", intent: explicit, source: "explicit" };
  }
  return inferred
    ? { status: "selected", intent: inferred, source: "manifest-change" }
    : { status: "unavailable", reason: "no-intent" };
}
