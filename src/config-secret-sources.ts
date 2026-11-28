import { createHash } from "node:crypto";
import { isAbsolute, relative, resolve, sep } from "node:path";
import type { kitConfig, SecretKeyConfig } from "./config.js";
import { tomlDeclarationLines } from "./toml-declaration-lines.js";

export interface DeclaredSecretSource {
  name: string;
  file?: string;
  line?: number;
}

type SecretKeys = Record<string, SecretKeyConfig>;
type Declaration = { value: SecretKeyConfig; digest: string | undefined };
type Snapshot = {
  file: string;
  keys: SecretKeys;
  declarations: Map<string, Declaration>;
  lines: () => Map<string, number | null>;
};
type SourceInput = {
  path: string;
  content: string;
  raw: Record<string, unknown>;
  sourceEnvironment?: string;
};

const snapshots = new WeakMap<kitConfig, Snapshot>();

function valueDigest(value: SecretKeyConfig): string | undefined {
  try {
    return createHash("sha256").update(JSON.stringify(value)).digest("hex");
  } catch {
    return undefined;
  }
}

function lazyPositions(input: SourceInput): Snapshot["lines"] {
  let pending: SourceInput | undefined = input;
  let lines: Map<string, number | null>;
  return () => {
    if (pending) {
      const table =
        pending.sourceEnvironment === undefined ? [] : ["env", pending.sourceEnvironment];
      lines = tomlDeclarationLines(pending.content, pending.raw, [...table, "secrets", "keys"]);
      pending = undefined;
    }
    return lines;
  };
}

/** Bind positions to the validated object and declarations produced from these bytes. */
export function bindConfigSecretSources(config: kitConfig, source: SourceInput): kitConfig {
  const keys = config.secrets?.keys;
  if (!keys || Object.keys(keys).length === 0) return config;
  const declarations = new Map(
    Object.entries(keys).map(([name, value]) => [name, { value, digest: valueDigest(value) }]),
  );
  snapshots.set(config, {
    file: resolve(source.path),
    keys,
    declarations,
    lines: lazyPositions(source),
  });
  return config;
}

function scopedSnapshot(config: kitConfig, root: string) {
  const snapshot = snapshots.get(config);
  if (!snapshot || snapshot.keys !== config.secrets?.keys) return undefined;
  const below = relative(root, snapshot.file);
  if (isAbsolute(below) || below === ".." || below.startsWith(".." + sep)) return undefined;
  return { ...snapshot, file: below.split(sep).join("/") };
}

/** Use the loaded file as a project-root label, including when a named child is checked. */
export function declaredSecretSources(
  config: kitConfig | null,
  root: string,
): DeclaredSecretSource[] {
  if (!config) return [];
  const snapshot = scopedSnapshot(config, root);
  return Object.entries(config.secrets?.keys ?? {}).map(([name, value]) => {
    const entry = snapshot?.declarations.get(name);
    if (!snapshot || entry?.value !== value || !entry.digest || entry.digest !== valueDigest(value))
      return { name };
    return { name, file: snapshot.file, line: snapshot.lines().get(name) ?? undefined };
  });
}
