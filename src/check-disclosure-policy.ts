/**
 * `kit check` row `vulnerability disclosure policy`: whether the project tells a finder how to
 * report a vulnerability.
 *
 * EO 14412 §6(d) asks federal contractors for a vulnerability disclosure policy, and kit had no
 * check for one (kit-research `oncd-nsa-cisa-ai-crypto-statement-vs-kit`, 0 hits for `SECURITY.md`
 * in `src/`). The row looks where GitHub and RFC 9116 do: a `SECURITY` file (`.md`, `.markdown`,
 * `.rst`, `.txt`, `.adoc` or none) at the root, in `.github/` or in `docs/`, and `security.txt` at the
 * root, in `.well-known/` or in a web root (`public/`, `static/`, and their `.well-known/`).
 * Names match in any letter case. Reads directory listings and file sizes only; no network.
 * An organisation-wide policy in the owner's `.github` repository is not visible from here.
 */
import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "vulnerability disclosure policy";

const POLICY_DIRS = ["", ".github", "docs"];
const POLICY_FILE = /^security(?:\.(?:md|markdown|rst|txt|adoc))?$/i;
const SECURITY_TXT_DIRS = [
  "",
  ".well-known",
  "public",
  "public/.well-known",
  "static",
  "static/.well-known",
];
const SECURITY_TXT = /^security\.txt$/i;

interface Found {
  path: string;
  bytes: number;
}

/** Files in `root/dir` whose name matches, as root-relative `/` paths with their size. */
function filesIn(root: string, dir: string, name: RegExp): Found[] {
  const abs = join(root, ...dir.split("/").filter(Boolean));
  let names: string[];
  try {
    names = readdirSync(abs);
  } catch {
    return [];
  }
  const found: Found[] = [];
  for (const entry of names.filter((n) => name.test(n)).sort()) {
    try {
      const st = statSync(join(abs, entry));
      if (st.isFile()) found.push({ path: dir ? `${dir}/${entry}` : entry, bytes: st.size });
    } catch {
      // A dangling link is not a policy.
    }
  }
  return found;
}

/** Every disclosure-policy file kit can see in `root`, in search order. Exported for tests. */
export function findDisclosurePolicies(root: string): Found[] {
  const all = [
    ...POLICY_DIRS.flatMap((dir) => filesIn(root, dir, POLICY_FILE)),
    ...SECURITY_TXT_DIRS.flatMap((dir) => filesIn(root, dir, SECURITY_TXT)),
  ];
  // A root `security.txt` matches both lists.
  return all.filter((f, i) => all.findIndex((g) => g.path === f.path) === i);
}

const SUGGESTION =
  "Add SECURITY.md (root, .github/ or docs/) saying how to report a vulnerability privately, e.g. GitHub private vulnerability reporting or a security contact; or serve a security.txt (RFC 9116).";

/** One row on whether `root` publishes a vulnerability disclosure policy. */
export async function checkDisclosurePolicy(root: string): Promise<SecurityCheckResult> {
  const base = { category: "governance" as const, name: NAME };
  const found = findDisclosurePolicies(root);
  const usable = found.filter((f) => f.bytes > 0);
  if (usable.length)
    return { ...base, status: "pass", detail: usable.map((f) => f.path).join(", ") };
  const detail = found.length
    ? `empty: ${found.map((f) => f.path).join(", ")}`
    : "no SECURITY.md (root, .github/, docs/) or security.txt found; an organisation-wide policy in a .github repository is not visible here";
  return { ...base, status: "warn", severity: "low", detail, suggestion: SUGGESTION };
}
