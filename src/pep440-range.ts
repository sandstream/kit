/**
 * Whether one exact Python version satisfies a requirement's version specifier (PEP 440). Pure.
 *
 * Used to decide whether a committed lockfile's pin falls inside the range `requirements.txt`
 * declares. It answers `undefined`, never `true`, for anything it does not fully understand: a
 * dev release, an epoch, a local version in the specifier, an unknown operator. The caller treats
 * `undefined` as "not covered", so a version kit cannot read never makes the row pass.
 */

interface Version {
  release: number[];
  /** -3 alpha, -2 beta, -1 release candidate, 0 final. */
  pre: [number, number];
  /** -1 when there is no post release. */
  post: number;
}

const VERSION =
  /^v?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|rc|c|pre|preview)[-_.]?(\d*))?(?:[-_.]?(?:post|rev|r)[-_.]?(\d*)|-(\d+))?$/i;
const PRE_RANK: Record<string, number> = { a: -3, alpha: -3, b: -2, beta: -2 };

function parseVersion(raw: string): Version | undefined {
  const m = VERSION.exec(raw.trim());
  if (!m) return undefined;
  const release = m[1].split(".").map(Number);
  const pre: [number, number] = m[2]
    ? [PRE_RANK[m[2].toLowerCase()] ?? -1, Number(m[3] || 0)]
    : [0, 0];
  const postText = m[4] ?? m[5];
  return { release, pre, post: postText === undefined ? -1 : Number(postText || 0) };
}

function compareReleases(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

function compare(a: Version, b: Version): number {
  return (
    compareReleases(a.release, b.release) ||
    a.pre[0] - b.pre[0] ||
    a.pre[1] - b.pre[1] ||
    a.post - b.post
  );
}

/** `==1.2.*`: the release starts with 1.2 (pre and post releases of it included). */
function prefixMatch(v: Version, prefix: string): boolean | undefined {
  if (!/^\d+(\.\d+)*$/.test(prefix)) return undefined;
  const want = prefix.split(".").map(Number);
  return want.every((n, i) => (v.release[i] ?? 0) === n);
}

function sameRelease(a: Version, b: Version): boolean {
  return compareReleases(a.release, b.release) === 0;
}

/** `~=1.4.2` means `>=1.4.2, ==1.4.*`; a single-segment `~=1` is invalid. */
function compatible(v: Version, target: Version): boolean | undefined {
  if (target.release.length < 2) return undefined;
  const prefix = target.release.slice(0, -1).join(".");
  return compare(v, target) >= 0 && prefixMatch(v, prefix) === true;
}

function ordered(op: string, v: Version, t: Version): boolean {
  const c = compare(v, t);
  // PEP 440: `<V` excludes V's pre-releases, `>V` excludes V's post-releases.
  if (op === "<") return c < 0 && !(sameRelease(v, t) && v.pre[0] < 0 && t.pre[0] === 0);
  if (op === ">") return c > 0 && !(sameRelease(v, t) && v.post >= 0 && t.post < 0);
  return op === "<=" ? c <= 0 : c >= 0;
}

function clause(v: Version, rawLocked: string, op: string, target: string): boolean | undefined {
  if (op === "===") return rawLocked === target;
  if (target.endsWith(".*")) {
    if (op !== "==" && op !== "!=") return undefined;
    const hit = prefixMatch(v, target.slice(0, -2));
    return hit === undefined ? undefined : hit === (op === "==");
  }
  const t = parseVersion(target);
  if (!t) return undefined;
  if (op === "==") return compare(v, t) === 0;
  if (op === "!=") return compare(v, t) !== 0;
  if (op === "~=") return compatible(v, t);
  return ordered(op, v, t);
}

const CLAUSE = /^(===|~=|==|!=|<=|>=|<|>)\s*(\S+)$/;

/**
 * `true` when `locked` (an exact version, local label ignored) satisfies every clause of
 * `specifier` (`>=1.2,<2`, empty for a bare name); `false` when it does not; `undefined` when
 * either side is outside what this reads.
 */
export function satisfiesSpecifier(locked: string, specifier: string): boolean | undefined {
  const exact = locked.trim().replace(/\+[A-Za-z0-9.]+$/, "");
  const v = parseVersion(exact);
  if (!v) return undefined;
  const spec = specifier.trim().replace(/^\((.*)\)$/, "$1");
  if (spec === "") return true;
  let verdict: boolean | undefined = true;
  for (const part of spec.split(",")) {
    const m = CLAUSE.exec(part.trim());
    const one = m ? clause(v, exact, m[1], m[2]) : undefined;
    if (one === undefined) return undefined;
    verdict = verdict && one;
  }
  return verdict;
}
