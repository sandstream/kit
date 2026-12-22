/**
 * kit — ADR → gate. Turn the machine-readable part of an Architecture Decision
 * Record into a deterministic gate, cited back to the ADR ("why is this blocked?
 * → ADR-0007").
 *
 * kit does NOT interpret ADR prose (that needs an LLM — off-charter). It enforces
 * only an explicit ` ```toml kit-enforce ` block (parsed with the same smol-toml as
 * .kit.toml). Only `status: accepted` ADRs enforce; an accepted ADR with no enforce
 * block is surfaced as "documented, not enforced" — never silently green.
 *
 * Rule types (all deterministic, pure functions of the text inputs — no I/O):
 *   [[forbid_pattern]]  a regex that must NOT appear in matching files.
 *   [[require_pattern]] a regex that MUST appear in each matching file (absence gates).
 *   [[forbid_import]]   an import specifier (regex) a matching file must not import.
 *                       `transitive = true` also forbids reaching it through the
 *                       repo's relative-import graph; a relative import we cannot
 *                       resolve is surfaced as a *gap* (can't prove), never green.
 *                       `follow_packages = true` additionally walks ACROSS npm package
 *                       boundaries (a wrapper dependency that pulls the target in),
 *                       using an injected resolver so this module stays I/O-free.
 */
import { parse as parseToml } from "smol-toml";
import {
  evaluateTransitiveImport,
  extractImports,
  type AdrImportWalkContext,
  type ImportRef,
  type PackageResolver,
} from "./adr-import-graph.js";

export {
  extractImports,
  isBuiltinSpecifier,
  resolveRelative,
  type ImportRef,
  type PackageResolver,
} from "./adr-import-graph.js";

export type AdrStatus = "proposed" | "accepted" | "superseded" | "deprecated" | "unknown";

export type AdrRuleType = "forbid-pattern" | "require-pattern" | "forbid-import";

/** A single deterministic enforce rule (discriminated on `type`). */
export type AdrRule =
  | {
      type: "forbid-pattern";
      /** Regex source that must NOT appear in matching files. */
      pattern: string;
      /** Glob of files the rule applies to. */
      paths: string;
      message?: string;
    }
  | {
      type: "require-pattern";
      /** Regex source that MUST appear at least once in each matching file. */
      pattern: string;
      paths: string;
      message?: string;
    }
  | {
      type: "forbid-import";
      /** Regex source matched against a module specifier a file imports. */
      import: string;
      paths: string;
      /** Also forbid reaching the target through the relative-import graph. */
      transitive?: boolean;
      /**
       * With `transitive`, also cross npm PACKAGE boundaries: follow a bare specifier into
       * `node_modules`, resolve the package's entry, and keep walking its imports. This is what
       * catches "web must never reach pg, even through a wrapper dependency". Opt-in because
       * the walk is far more expensive than the in-repo one, and bounded (depth + node cap).
       */
      followPackages?: boolean;
      message?: string;
    };

/** A problem in an ADR's `kit-enforce` block, at a 1-based line of the ADR file. */
export interface AdrEnforceError {
  line: number;
  message: string;
}

export interface Adr {
  id: string;
  title: string;
  status: AdrStatus;
  rules: AdrRule[];
  /** True when a ```toml kit-enforce block was present (even if it parsed to zero rules). */
  hasEnforceBlock: boolean;
  /**
   * What is wrong with the block: TOML that does not parse, an unknown rule kind or key, a
   * missing or mistyped value, or a block with no rule. The rule concerned is not enforced,
   * so an accepted ADR with any error fails `adr check`; it is never dropped in silence.
   */
  enforceErrors: AdrEnforceError[];
  /**
   * Repo-relative paths that enforce this ADR's claim OUTSIDE the `kit-enforce` block.
   *
   * Some decisions are not expressible in the block's grammar — measured cases: `paths`
   * has no negation, `forbid_pattern`/`require_pattern` match line by line so a JSON
   * block cannot be pinned, and the manifest is not in the walked file set at all. Before
   * this field the only options were to encode the rule wrong or to leave the ADR
   * declaring more than it enforced, silently. ADR-0002 sat in the second state for
   * months: titled "four runtime deps", enforcing "not these twelve imports".
   *
   * Naming the real enforcement point turns that silence into a claim, and a claim can be
   * checked — `adr check` fails when a path listed here does not exist, so the pointer
   * cannot rot into a lie.
   */
  enforcedBy: string[];
  /**
   * Who decides this ADR (ADR-0014 step 2): area keys from `contracts/areas.json`, or `person`
   * for a decision that crosses all of kit. Written `owner: keys` or `owner: [review, platform]`.
   * `adr check` requires it for an accepted ADR only in a repository that has an area list.
   */
  owner: string[];
}

export interface AdrViolation {
  adrId: string;
  file: string;
  line: number;
  /** `enforce-block`: the ADR's own `kit-enforce` block is invalid (see `enforceErrors`). */
  rule: AdrRuleType | "enforce-block";
  /** The offending (or missing / unresolved) detail — pattern source or specifier. */
  detail: string;
  message: string;
  /**
   * `violation` — the rule is broken (gates). `gap` — the rule could not be proven
   * (e.g. a transitive check hit an unresolvable relative import); fails closed but is
   * labeled distinctly so it is never presented as a clean pass (no false green).
   */
  kind: "violation" | "gap";
}

const STATUSES: AdrStatus[] = ["proposed", "accepted", "superseded", "deprecated"];

function scalar(frontmatter: string, key: string): string | undefined {
  const m = frontmatter.match(new RegExp(`^${key}:(.*)$`, "mi"));
  return m ? m[1].trim().replace(/^["']|["']$/g, "") : undefined;
}

/**
 * A frontmatter list, in either shape:
 *
 *   enforced_by: [src/a.test.ts, src/b.test.ts]
 *   enforced_by:
 *     - src/a.test.ts
 *     - src/b.test.ts
 *
 * Deliberately tiny: this is not a YAML parser, it is two shapes an ADR author writes by
 * hand. Anything else yields an empty list rather than a guess.
 */
function list(frontmatter: string, key: string): string[] {
  const inline = frontmatter.match(new RegExp(`^${key}:[ \\t]*\\[(.*)\\][ \\t]*$`, "mi"));
  if (inline) {
    return inline[1]
      .split(",")
      .map((v) => v.trim().replace(/^["']|["']$/g, ""))
      .filter(Boolean);
  }
  const blocked = frontmatter.match(
    new RegExp(`^${key}:[ \\t]*\\n((?:[ \\t]*-[^\\n]*\\n?)+)`, "mi"),
  );
  if (!blocked) return [];
  return blocked[1]
    .split("\n")
    .map((line) =>
      line
        .replace(/^[ \t]*-[ \t]*/, "")
        .trim()
        .replace(/^["']|["']$/g, ""),
    )
    .filter(Boolean);
}

function str(o: Record<string, unknown>, k: string): string | undefined {
  return typeof o[k] === "string" ? (o[k] as string) : undefined;
}

/** `owner:` as a list: a bracket or block list, or one bare value. */
function ownerList(frontmatter: string): string[] {
  const listed = list(frontmatter, "owner");
  if (listed.length > 0) return listed;
  const one = scalar(frontmatter, "owner");
  return one && !one.startsWith("[") ? [one] : [];
}

type AdrDocument = { frontmatter: string; body: string; bodyLine: number };

function parseAdrDocument(raw: string): AdrDocument | null {
  const text = raw.replace(/\r\n/g, "\n");
  const match = text.match(/^---\n([\s\S]*?)\n---\n?([\s\S]*)$/);
  if (!match) return null;
  const bodyLine = text.slice(0, text.length - match[2].length).split("\n").length;
  return { frontmatter: match[1], body: match[2], bodyLine };
}

function parseAdrStatus(frontmatter: string): AdrStatus {
  const status = (scalar(frontmatter, "status") ?? "unknown").toLowerCase();
  return (STATUSES as string[]).includes(status) ? (status as AdrStatus) : "unknown";
}

/** Each rule kind's keys: the required ones (non-empty strings) and every key it accepts. */
const RULE_KEYS: Record<string, { required: string[]; booleans: string[] }> = {
  forbid_pattern: { required: ["pattern", "paths"], booleans: [] },
  require_pattern: { required: ["pattern", "paths"], booleans: [] },
  forbid_import: { required: ["import", "paths"], booleans: ["transitive", "follow_packages"] },
};

/** Where a TOML table or key sits in the block, so a finding names the line to fix. */
class BlockLines {
  private readonly lines: string[];
  constructor(
    source: string,
    private readonly firstLine: number,
  ) {
    this.lines = source.split("\n");
  }

  /** File line of the `index`-th `[[kind]]` header (0-based), or the block's first line. */
  table(kind: string, index: number): number {
    const header = new RegExp(`^\\s*\\[\\[\\s*"?${kind}"?\\s*\\]\\]`);
    let seen = -1;
    for (let i = 0; i < this.lines.length; i++) {
      if (header.test(this.lines[i]) && ++seen === index) return this.firstLine + i;
    }
    return this.firstLine;
  }

  /** File line of `key =` in the table that starts at `tableLine`, or the table's line. */
  key(tableLine: number, key: string): number {
    const assignment = new RegExp(`^\\s*["']?${key.replace(/\W/g, "\\$&")}["']?\\s*=`);
    for (let i = tableLine - this.firstLine + 1; i < this.lines.length; i++) {
      if (/^\s*\[/.test(this.lines[i])) break;
      if (assignment.test(this.lines[i])) return this.firstLine + i;
    }
    return tableLine;
  }
}

function buildRule(kind: string, rule: Record<string, unknown>): AdrRule {
  const paths = str(rule, "paths")!;
  const message = str(rule, "message");
  if (kind !== "forbid_import") {
    const type = kind === "forbid_pattern" ? "forbid-pattern" : "require-pattern";
    return { type, pattern: str(rule, "pattern")!, paths, message };
  }
  return {
    type: "forbid-import",
    import: str(rule, "import")!,
    paths,
    transitive: rule.transitive === true,
    followPackages: rule.follow_packages === true,
    message,
  };
}

/** Every problem with one `[[kind]]` table; an empty list means it becomes a rule. */
function tableErrors(
  kind: string,
  rule: Record<string, unknown>,
  at: number,
  lines: BlockLines,
): AdrEnforceError[] {
  const { required, booleans } = RULE_KEYS[kind];
  const known = [...required, ...booleans, "message"];
  const where = `[[${kind}]]`;
  const errors: AdrEnforceError[] = [];
  for (const key of Object.keys(rule)) {
    if (!known.includes(key)) {
      const message = `${where}: unknown key "${key}" (expected ${known.join(", ")})`;
      errors.push({ line: lines.key(at, key), message });
    } else if (booleans.includes(key) && typeof rule[key] !== "boolean") {
      errors.push({
        line: lines.key(at, key),
        message: `${where}: "${key}" must be true or false`,
      });
    }
  }
  for (const key of [...required, "message"]) {
    const value = rule[key];
    if (key === "message" && value === undefined) continue;
    if (typeof value !== "string" || (key !== "message" && value === "")) {
      const problem = value === undefined ? `missing "${key}"` : `"${key}" must be a string`;
      errors.push({
        line: value === undefined ? at : lines.key(at, key),
        message: `${where}: ${problem}`,
      });
    }
  }
  return errors;
}

function isTableArray(value: unknown): value is Record<string, unknown>[] {
  return (
    Array.isArray(value) &&
    value.every((entry) => entry !== null && typeof entry === "object" && !Array.isArray(entry))
  );
}

/** One top-level entry of the block: a known rule kind, or the reason it is not one. */
function parseKind(
  kind: string,
  value: unknown,
  lines: BlockLines,
): Pick<Adr, "rules" | "enforceErrors"> {
  if (!(kind in RULE_KEYS)) {
    const what = isTableArray(value) ? `unknown rule kind [[${kind}]]` : `unknown key "${kind}"`;
    const message = `${what} (expected ${Object.keys(RULE_KEYS)
      .map((k) => `[[${k}]]`)
      .join(", ")})`;
    return { rules: [], enforceErrors: [{ line: lines.table(kind, 0), message }] };
  }
  if (!isTableArray(value)) {
    const message = `"${kind}" must be written as [[${kind}]] tables`;
    return { rules: [], enforceErrors: [{ line: lines.table(kind, 0), message }] };
  }
  const rules: AdrRule[] = [];
  const enforceErrors: AdrEnforceError[] = [];
  value.forEach((rule, index) => {
    const errors = tableErrors(kind, rule, lines.table(kind, index), lines);
    if (errors.length === 0) rules.push(buildRule(kind, rule));
    enforceErrors.push(...errors);
  });
  return { rules, enforceErrors };
}

/**
 * Parse the block, failing closed. A TOML error, an unknown kind or key, or a table missing a
 * required key used to drop the rule silently: `adr check` went green beside the violation
 * (kit-research `anthropic-rust-migration-verification-loops-vs-kit`, E1). Each is now an
 * error, and `adr check` fails on an accepted ADR that has one.
 */
function parseEnforceRules(
  source: string,
  firstLine: number,
): Pick<Adr, "rules" | "enforceErrors"> {
  let parsed: Record<string, unknown>;
  try {
    parsed = parseToml(source) as Record<string, unknown>;
  } catch (error) {
    const at = (error as { line?: unknown }).line;
    const line = typeof at === "number" ? firstLine + at - 1 : firstLine;
    const reason = (error instanceof Error ? error.message : String(error)).split("\n")[0];
    return { rules: [], enforceErrors: [{ line, message: `not valid TOML: ${reason}` }] };
  }
  const lines = new BlockLines(source, firstLine);
  const out: Pick<Adr, "rules" | "enforceErrors"> = { rules: [], enforceErrors: [] };
  for (const [kind, value] of Object.entries(parsed)) {
    const { rules, enforceErrors } = parseKind(kind, value, lines);
    out.rules.push(...rules);
    out.enforceErrors.push(...enforceErrors);
  }
  if (out.rules.length === 0 && out.enforceErrors.length === 0) {
    out.enforceErrors.push({ line: firstLine, message: "the block declares no rule" });
  }
  return out;
}

function parseEnforcement(
  body: string,
  bodyLine: number,
): Pick<Adr, "rules" | "hasEnforceBlock" | "enforceErrors"> {
  const block = body.match(/```toml\s+kit-enforce\s*\n([\s\S]*?)\n```/);
  if (!block) return { rules: [], hasEnforceBlock: false, enforceErrors: [] };
  const opening = body.slice(0, block.index! + block[0].length - block[1].length - 4);
  const firstLine = bodyLine + opening.split("\n").length - 1;
  return { ...parseEnforceRules(block[1], firstLine), hasEnforceBlock: true };
}

/**
 * Parse an ADR markdown file. Returns null when it has no `---` frontmatter or no `id`
 * (not an ADR). Never throws: a malformed enforce block yields `enforceErrors`, which
 * `adr check` fails on for an accepted ADR and `adr list` shows for any ADR.
 */
export function parseAdr(raw: string): Adr | null {
  const document = parseAdrDocument(raw);
  if (!document) return null;
  const id = scalar(document.frontmatter, "id");
  if (!id) return null;
  return {
    id,
    title: scalar(document.frontmatter, "title") ?? id,
    status: parseAdrStatus(document.frontmatter),
    ...parseEnforcement(document.body, document.bodyLine),
    enforcedBy: list(document.frontmatter, "enforced_by"),
    owner: ownerList(document.frontmatter),
  };
}

/** An accepted ADR that actually carries at least one enforceable rule. */
export function adrIsEnforced(adr: Adr): boolean {
  return adr.status === "accepted" && adr.rules.length > 0;
}

/** Minimal glob → RegExp (supports `**`, `*`, `?`). Anchored full-match. Deterministic. */
export function globToRegExp(glob: string): RegExp {
  // Repository-relative paths are stored as POSIX paths, but callers on Windows
  // may supply native separators. Globs use `/` on every platform.
  glob = glob.replaceAll("\\", "/");
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        re += ".*";
        i++;
        if (glob[i + 1] === "/") i++; // `**/` matches zero or more dirs
      } else {
        re += "[^/]*";
      }
    } else if (ch === "?") {
      re += "[^/]";
    } else if (".+^${}()|[]\\".includes(ch)) {
      re += "\\" + ch;
    } else {
      re += ch;
    }
  }
  return new RegExp(`^${re}$`);
}

export interface EvaluateAdrOptions {
  /** Enables `follow_packages`. Without it such a rule degrades to the in-repo walk. */
  packages?: PackageResolver;
  /** Max npm package boundaries one walk may cross before it reports a gap. */
  maxPackageDepth?: number;
  /** Hard cap on distinct files one walk may visit before it reports a gap. */
  maxNodes?: number;
  /** The ADR's own file, cited by a finding about the rule itself (a rule that checks nothing). */
  adrFile?: string;
}

const DEFAULT_MAX_PACKAGE_DEPTH = 3;
const DEFAULT_MAX_NODES = 2000;

type AdrSourceFile = { path: string; content: string };

function createWalkContext(files: AdrSourceFile[], opts: EvaluateAdrOptions): AdrImportWalkContext {
  const fileSet = new Set(files.map((file) => file.path));
  const importCache = new Map<string, ImportRef[]>();
  const importsOf = (path: string, content: string): ImportRef[] => {
    let refs = importCache.get(path);
    if (!refs) {
      refs = extractImports(content);
      importCache.set(path, refs);
    }
    return refs;
  };
  return {
    fileSet,
    importsOf,
    contentByPath: new Map(files.map((file) => [file.path, file.content] as const)),
    packages: opts.packages,
    maxPackageDepth: opts.maxPackageDepth ?? DEFAULT_MAX_PACKAGE_DEPTH,
    maxNodes: opts.maxNodes ?? DEFAULT_MAX_NODES,
  };
}

/** The files a rule's glob selects, or null when the glob itself is invalid. */
function matchRuleFiles(paths: string, files: AdrSourceFile[]): AdrSourceFile[] | null {
  try {
    const matcher = globToRegExp(paths);
    return files.filter((file) => matcher.test(file.path.replaceAll("\\", "/")));
  } catch {
    return null;
  }
}

type PatternRule = Exclude<AdrRule, { type: "forbid-import" }>;

function evaluatePatternRule(
  adrId: string,
  rule: PatternRule,
  file: AdrSourceFile,
  matcher: RegExp,
): AdrViolation[] {
  const line = firstMatchingLine(file.content, matcher);
  const forbidden = rule.type === "forbid-pattern";
  if (forbidden ? line < 0 : line >= 0) return [];
  return [
    {
      adrId,
      file: file.path,
      line: forbidden ? line + 1 : 1,
      rule: rule.type,
      detail: rule.pattern,
      kind: "violation",
      message:
        rule.message ??
        (forbidden
          ? `forbidden by ${adrId}: /${rule.pattern}/`
          : `${adrId} requires /${rule.pattern}/ — missing in this file`),
    },
  ];
}

function evaluateDirectImport(
  adrId: string,
  rule: Extract<AdrRule, { type: "forbid-import" }>,
  file: AdrSourceFile,
  matcher: RegExp,
  ctx: AdrImportWalkContext,
): AdrViolation[] {
  return ctx
    .importsOf(file.path, file.content)
    .filter((ref) => matcher.test(ref.specifier))
    .map((ref): AdrViolation => ({
      adrId,
      file: file.path,
      line: ref.line,
      rule: "forbid-import",
      detail: ref.specifier,
      kind: "violation",
      message: rule.message ?? `${adrId} forbids importing "${ref.specifier}"`,
    }));
}

function evaluateForbidImport(
  adrId: string,
  rule: Extract<AdrRule, { type: "forbid-import" }>,
  files: AdrSourceFile[],
  matcher: RegExp,
  ctx: AdrImportWalkContext,
): AdrViolation[] {
  const violations: AdrViolation[] = [];
  for (const file of files) {
    const found = rule.transitive
      ? evaluateTransitiveImport(adrId, rule, file.path, matcher, ctx)
      : evaluateDirectImport(adrId, rule, file, matcher, ctx);
    violations.push(...found);
  }
  return violations;
}

/**
 * Why a rule cannot check anything, or null when it can. A rule with an invalid glob or
 * regex, or a glob that selects no file `adr check` reads, used to produce no finding and
 * so a green "no new violations" for a decision nothing enforced. kit-research
 * `ddd-ubiquitous-language-vs-kit` measured all three. Each is now a gap, which fails the
 * gate and is never presented as a pass.
 */
function uncheckableReason(
  rule: AdrRule,
  matched: AdrSourceFile[] | null,
  matcher: RegExp | null,
  source: string,
): string | null {
  if (!matched) return `paths "${rule.paths}" is not a valid glob`;
  if (!matcher) return `/${source}/ is not a valid JavaScript regular expression`;
  if (matched.length === 0)
    return `paths "${rule.paths}" matches no file that adr check reads (it reads code files only)`;
  return null;
}

function evaluateRule(
  adrId: string,
  rule: AdrRule,
  files: AdrSourceFile[],
  ctx: AdrImportWalkContext,
  adrFile: string,
): AdrViolation[] {
  const found = matchRuleFiles(rule.paths, files);
  const source = rule.type === "forbid-import" ? rule.import : rule.pattern;
  const matcher = safeRegExp(source);
  const reason = uncheckableReason(rule, found, matcher, source);
  if (reason || !found || !matcher) {
    const message = `${reason} — this rule checks nothing`;
    return [
      { adrId, file: adrFile, line: 1, rule: rule.type, detail: source, message, kind: "gap" },
    ];
  }
  const matched = found;
  return rule.type === "forbid-import"
    ? evaluateForbidImport(adrId, rule, matched, matcher, ctx)
    : matched.flatMap((file) => evaluatePatternRule(adrId, rule, file, matcher));
}

/**
 * Evaluate an accepted ADR's rules over the provided files. Pure — the caller supplies
 * `{ path, content }` for the repo; this never touches disk. A non-accepted ADR (or one
 * with no rules) yields no violations. Line numbers are 1-indexed.
 */
export function evaluateAdr(
  adr: Adr,
  files: AdrSourceFile[],
  opts: EvaluateAdrOptions = {},
): AdrViolation[] {
  if (adr.status !== "accepted") return [];
  const walkCtx = createWalkContext(files, opts);
  const adrFile = opts.adrFile ?? adr.id;
  return adr.rules.flatMap((rule) => evaluateRule(adr.id, rule, files, walkCtx, adrFile));
}

function safeRegExp(src: string): RegExp | null {
  try {
    return new RegExp(src);
  } catch {
    return null;
  }
}

function firstMatchingLine(content: string, matcher: RegExp): number {
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) if (matcher.test(lines[i])) return i;
  return -1;
}
