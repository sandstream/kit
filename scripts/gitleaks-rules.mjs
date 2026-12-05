#!/usr/bin/env node
// Generates src/gitleaks-rules.json from gitleaks' config/gitleaks.toml at a release tag.
//
//   npm run build && node scripts/gitleaks-rules.mjs [--tag v8.30.1] [--checkout <dir>]
//
// The tag defaults to the `scanner/gitleaks-rules` row of contracts/upstream-watch.json. A bump
// takes its version from the upstream watch report (`newest outside the 14-day cooling period`),
// moves that row's `pinned`, runs this, then `node scripts/upstream-watch.mjs --record-pins`, and
// must pass src/gitleaks-rules-corpus.test.ts (kit's secret corpus) before it merges.
//
// gitleaks is never built or run. Its repository is shallow-cloned at the tag (or `--checkout`
// names a clone already at it), and two files are read as data: config/gitleaks.toml (parsed with
// smol-toml, which kit already ships) and LICENSE (MIT, carried into the data file). The data file
// records the tag, the commit (as `<commit>:config/gitleaks.toml`) and the SHA-256 of the TOML.
//
// A rule ships only if every regex it needs means the same on Node 22, kit's engine floor
// (src/gitleaks-regex.ts), it uses no feature src/gitleaks-rules.ts does not interpret, and it is
// fast on hostile inputs. Every other rule is listed under `dropped` with the reason. Run it on
// the engine floor's Node major: the compile check is the running engine's.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "smol-toml";
import {
  compileGitleaksRules,
  gitleaksRuleHits,
  slowOnHostileInputs,
} from "../dist/gitleaks-rules.js";
import { translateGoRegex } from "../dist/gitleaks-regex.js";
import { findSecrets, SECRET_PATTERNS } from "../dist/utils/redactSecrets.js";

const ROOT = join(import.meta.dirname, "..");
const OUT_PATH = "src/gitleaks-rules.json";
const OUT = join(ROOT, ...OUT_PATH.split("/"));
const REPO = "gitleaks/gitleaks";
const ROW = "scanner/gitleaks-rules";
/** Hostile input sizes for the ReDoS check: a rule ships only if 4x the input takes about 4x as long. */
const PROBE_BYTES = 16 * 1024;
/** And only if its slowest hostile input of 4 * PROBE_BYTES takes at most this long. */
const SLOW_MS = 500;
const RULE_KEYS = new Set([
  "id",
  "description",
  "regex",
  "keywords",
  "entropy",
  "path",
  "secretGroup",
  "allowlists",
]);
const ALLOWLIST_KEYS = new Set([
  "description",
  "regexes",
  "paths",
  "stopwords",
  "regexTarget",
  "condition",
]);

const args = process.argv.slice(2);
const flag = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

function fail(message) {
  console.error(`gitleaks-rules: ${message}`);
  process.exit(1);
}

/** The engine floor's Node major; the compile check is the running engine's. */
function checkEngine() {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  const floor = /(\d+)/.exec(pkg.engines.node)[1];
  if (process.versions.node.split(".")[0] !== floor) {
    fail(`run on Node ${floor} (the engine floor, ${pkg.engines.node}), not ${process.version}`);
  }
  return pkg.engines.node;
}

/** The tag to read: --tag, else the pinned row; they must agree. */
function resolveTag() {
  const contract = JSON.parse(readFileSync(join(ROOT, "contracts", "upstream-watch.json"), "utf8"));
  const row = contract.entries.find((e) => e.id === ROW);
  const tag = flag("--tag") ?? (row?.pinned ? `v${row.pinned}` : undefined);
  if (!tag) fail(`no --tag and no pinned ${ROW} row in contracts/upstream-watch.json`);
  const version = tag.replace(/^v/, "");
  if (row && row.pinned !== version) {
    fail(`${ROW} pins ${row.pinned}; move the row's pinned to ${version} first`);
  }
  return { tag, version };
}

const git = (dir, ...a) => execFileSync("git", ["-C", dir, ...a], { encoding: "utf8" }).trim();

/** The commit, TOML bytes and LICENSE text at `tag`, from --checkout or a shallow clone. */
function readSource(tag) {
  let checkout = flag("--checkout");
  const scratch = checkout ? undefined : mkdtempSync(join(tmpdir(), "kit-gitleaks-"));
  try {
    if (scratch) {
      checkout = join(scratch, "gitleaks");
      const url = `https://github.com/${REPO}`;
      execFileSync("git", ["clone", "--quiet", "--depth", "1", "--branch", tag, url, checkout], {
        stdio: "inherit",
        env: { ...process.env, GIT_LFS_SKIP_SMUDGE: "1" },
      });
    }
    const commit = git(checkout, "rev-parse", "HEAD");
    const tagged = git(checkout, "rev-parse", `${tag}^{commit}`);
    if (commit !== tagged) throw new Error(`${checkout} is at ${commit}, not ${tag} (${tagged})`);
    const toml = readFileSync(join(checkout, "config", "gitleaks.toml"));
    const license = readFileSync(join(checkout, "LICENSE"), "utf8");
    if (!/^MIT License/.test(license))
      throw new Error("LICENSE is no longer MIT; vendoring needs a new decision");
    return { commit, toml, license };
  } finally {
    if (scratch) rmSync(scratch, { recursive: true, force: true });
  }
}

/**
 * The first place in `text` that kit's own patterns, or the shipped gitleaks rules as interpreted,
 * read as a credential.
 */
function firstHit(text, rules) {
  const kit = new Set(findSecrets(text).map((f) => f.label));
  const ids = new Set(gitleaksRuleHits(rules, OUT_PATH, text));
  const regexes = [
    ...SECRET_PATTERNS.filter((p) => kit.has(p.label)).map((p) => p.re),
    ...rules.rules.filter((r) => ids.has(r.id)).map((r) => r.scan),
  ];
  for (const re of regexes) {
    const m = new RegExp(re.source, re.flags.replace("g", "")).exec(text);
    if (m?.[0]) return m;
  }
  return undefined;
}

/**
 * A regex source that kit's patterns or gitleaks' own rules would report (gcp-api-key's allowlist
 * lists Google's sample keys; aws-amazon-bedrock-api-key-short-lived's regex is a literal key
 * prefix) gets an identity escape inside the hit, `\I` for `I`, which means the same to RegExp
 * without the `u` flag. Checked on the matched text. So no scanner reads the data file as a leak.
 */
function defang([source, flags], rules) {
  let out = source;
  for (let m = firstHit(out, rules), n = 0; m; m = firstHit(out, rules), n++) {
    let k = -1;
    for (let i = m.index + 1; i < m.index + m[0].length && k < 0; i++) {
      if (/[A-Za-z]/.test(out[i]) && !/[bBcdDkpsSuwWxnrtvf]/.test(out[i]) && out[i - 1] !== "\\")
        k = i;
    }
    const next = k < 0 ? out : `${out.slice(0, k)}\\${out.slice(k)}`;
    const same = new RegExp(next, flags).test(m[0]) === new RegExp(out, flags).test(m[0]);
    if (k < 0 || !same || n > 20) fail(`cannot defang a regex in the data: ${source.slice(0, 8)}…`);
    out = next;
  }
  return [out, flags];
}

/** Every [source, flags] in the data, defanged in place. */
function defangAll(rules, allowlist) {
  const set = compileGitleaksRules({ source: { version: "" }, allowlist, rules, dropped: [] });
  const fix = (list) => list?.forEach((p, i) => (list[i] = defang(p, set)));
  for (const r of rules) {
    r.regex = defang(r.regex, set);
    if (r.path) r.path = defang(r.path, set);
    for (const a of r.allowlists ?? []) [a.regexes, a.paths].forEach(fix);
  }
  [allowlist.regexes, allowlist.paths].forEach(fix);
}

/** [source, flags] for one Go regex, or the reason it cannot ship. */
function pattern(goSource, what) {
  const t = translateGoRegex(goSource);
  if ("dropped" in t) return { reason: `${what} uses ${t.dropped}` };
  return { pattern: [t.source, t.flags], limits: t.limits };
}

function allowlistData(a, what) {
  const unknown = Object.keys(a).filter((k) => !ALLOWLIST_KEYS.has(k));
  if (unknown.length)
    return { reason: `${what} uses ${unknown.join(", ")}, which the fallback does not interpret` };
  const out = {};
  if (a.condition && a.condition !== "OR") out.condition = a.condition;
  if (a.regexTarget) out.regexTarget = a.regexTarget;
  for (const key of ["regexes", "paths"]) {
    if (!a[key]?.length) continue;
    out[key] = [];
    for (const re of a[key]) {
      const p = pattern(re, `${what} ${key}`);
      if (p.reason) return p;
      out[key].push(p.pattern);
    }
  }
  if (a.stopwords?.length) out.stopwords = [...new Set(a.stopwords.map((w) => w.toLowerCase()))];
  return { allowlist: out };
}

function ruleData(r) {
  const unknown = Object.keys(r).filter((k) => !RULE_KEYS.has(k));
  if (unknown.length)
    return { reason: `uses ${unknown.join(", ")}, which the fallback does not interpret` };
  if (!r.regex)
    return { reason: "a path-only rule: the fallback reports file contents, not file names" };
  const regex = pattern(r.regex, "its regex");
  if (regex.reason) return regex;
  const out = { id: r.id, regex: regex.pattern };
  if (r.keywords?.length) out.keywords = r.keywords;
  if (r.entropy) out.entropy = r.entropy;
  if (r.secretGroup) out.secretGroup = r.secretGroup;
  if (r.path) {
    const p = pattern(r.path, "its path");
    if (p.reason) return p;
    out.path = p.pattern;
  }
  for (const [i, a] of (r.allowlists ?? []).entries()) {
    const al = allowlistData(a, `allowlist ${i + 1}`);
    if (al.reason) return al;
    (out.allowlists ??= []).push(al.allowlist);
  }
  return { rule: out, limits: regex.limits };
}

/** Why a rule is too slow to ship, or undefined. */
function tooSlow(rule) {
  const re = new RegExp(rule.regex[0], rule.regex[1] + "g");
  return slowOnHostileInputs(re, rule.keywords ?? [], PROBE_BYTES, SLOW_MS);
}

/** Every rule, shipped or dropped with the reason. */
function convertRules(config) {
  const rules = [];
  const dropped = [];
  const limited = [];
  for (const r of config.rules) {
    const d = ruleData(r);
    const slow = d.reason ? undefined : tooSlow(d.rule);
    // The measured times vary by machine, so they go to the console, not the data file.
    if (slow) console.log(`  timed ${r.id}: ${slow.measured}`);
    if (d.reason || slow) {
      dropped.push({ id: r.id, reason: d.reason ?? slow.reason });
      continue;
    }
    if (d.limits.length) limited.push({ id: r.id, limits: d.limits });
    rules.push(d.rule);
  }
  return { rules, dropped, limited };
}

/** The global allowlist; one entry that does not translate is left out and listed, not the rules. */
function convertGlobalAllowlist(config) {
  const global = { ...config.allowlist };
  delete global.description;
  const globalDropped = [];
  for (const key of ["regexes", "paths"]) {
    const what = key === "regexes" ? "a global allowlist regex" : "a global allowlist path";
    global[key] = (global[key] ?? []).filter((re) => {
      const p = pattern(re, what);
      if (p.reason) globalDropped.push({ pattern: re, reason: p.reason });
      return !p.reason;
    });
  }
  return { allowlist: allowlistData(global, "global allowlist").allowlist, globalDropped };
}

/** One rule per line keeps the file reviewable in a diff and under the repository's file-size limit. */
function render(data) {
  const line = (v) => JSON.stringify(v);
  const body = Object.entries(data).map(([k, v]) =>
    Array.isArray(v) && v.length
      ? `  ${line(k)}: [\n${v.map((x) => `    ${line(x)}`).join(",\n")}\n  ]`
      : `  ${line(k)}: ${line(v)}`,
  );
  return `{\n${body.join(",\n")}\n}\n`;
}

function main() {
  const engine = checkEngine();
  const { tag, version } = resolveTag();
  let source;
  try {
    source = readSource(tag);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  }
  const { commit, toml, license } = source;
  const config = parse(toml.toString("utf8"));
  const { rules, dropped, limited } = convertRules(config);
  const { allowlist, globalDropped } = convertGlobalAllowlist(config);
  defangAll(rules, allowlist);
  const data = {
    $comment:
      "Generated by scripts/gitleaks-rules.mjs from gitleaks' config/gitleaks.toml at the tag below. Do not edit: regenerate. Read by src/gitleaks-rules.ts for the secrets-scan fallback only.",
    source: {
      repo: REPO,
      tag,
      version,
      // git's <commit>:<path> names the exact file read.
      ref: `${commit}:config/gitleaks.toml`,
      sha256: createHash("sha256").update(toml).digest("hex"),
      minVersion: config.minVersion,
    },
    engine: { node: engine, generatedWith: process.version },
    license: { spdx: "MIT", text: license.trim() },
    counts: { upstream: config.rules.length, shipped: rules.length, dropped: dropped.length },
    allowlist,
    globalAllowlistDropped: globalDropped,
    featureLimited: limited,
    dropped,
    rules,
  };
  writeFileSync(OUT, render(data));
  const counts = `${rules.length} of ${config.rules.length} rules shipped, ${dropped.length} dropped, ${limited.length} feature-limited`;
  console.log(`gitleaks-rules: ${tag} (${commit.slice(0, 8)}): ${counts}`);
  for (const d of dropped) console.log(`  dropped ${d.id}: ${d.reason}`);
  for (const d of globalDropped) console.log(`  dropped from the global allowlist: ${d.reason}`);
  for (const l of limited) console.log(`  limited ${l.id}: ${l.limits.join("; ")}`);
}

main();
