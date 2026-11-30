/**
 * What a `package.json` dependency entry actually installs, read from its version spec rather
 * than its key. `kit triage check-deps` used the key alone, so `"lite": "npm:express"` asked for
 * a triage of a registry package called `lite`, and `"x": "github:o/r"` for one called `x`: a
 * receipt for an unrelated namesake cleared the commit gate for code it never looked at.
 *
 * The classes match the bare-install gate (`src/install-gate-bare.ts`): an alias names its real
 * package, a git, URL or `owner/repo` spec has no registry triage (fail-closed), and a local spec
 * (`file:`, `link:`, `workspace:`, `portal:`) is reported as local so the caller decides.
 */

export type NpmDepTarget =
  | { kind: "registry"; name: string }
  | { kind: "remote"; spec: string }
  | { kind: "local"; spec: string };

const LOCAL = /^(?:file|link|workspace|portal):/;
const REMOTE =
  /^(?:git(?:\+[a-z]+)?:|github:|gitlab:|bitbucket:|gist:|https?:|ssh:)|^[\w.-]+\/[\w.-]+(?:#.*)?$/i;
const ALIAS = /^npm:(@?[^@\s]+)(?:@.*)?$/;
const NAME = /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i;

/** The target a dependency entry `name: spec` installs. */
export function npmDepTarget(name: string, spec: unknown): NpmDepTarget {
  if (typeof spec !== "string") return { kind: "remote", spec: String(spec) };
  const s = spec.trim();
  if (LOCAL.test(s)) return { kind: "local", spec: s };
  if (REMOTE.test(s)) return { kind: "remote", spec: s };
  if (s.startsWith("npm:")) {
    const alias = ALIAS.exec(s);
    return alias && NAME.test(alias[1]!)
      ? { kind: "registry", name: alias[1]! }
      : { kind: "remote", spec: s };
  }
  return { kind: "registry", name };
}
