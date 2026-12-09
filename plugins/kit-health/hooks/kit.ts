import type { ProcessRunInit, ProcessRunResult } from "claude-code";
import type {
  CheckRow,
  ImageFinding,
  ImageRun,
  KitAction,
  KitImages,
  KitSecurity,
  KitStatus,
  KitUpstream,
  LoginRow,
  RunProgress,
  UpstreamLine,
} from "../types";

// Every fact comes from the kit CLI: these read and parse what kit prints. Pure, apart from the runner.

export const REFRESH_MS = 60_000;
/** Upstream versions reach the network (kit caches them), so they are read at start and a few times a day. */
export const UPSTREAM_MS = 6 * 60 * 60_000;
/** A run older than this is treated as dead (a reload kills the process but not the stored state). */
export const STALE_MS = 6 * 60_000;
export const TAIL = 8;

export type Runner = (argv: string[], init?: ProcessRunInit) => Promise<ProcessRunResult>;

export const firstLine = (r: ProcessRunResult, fallback: string) =>
  oneLine(r.stderr.trim().split("\n")[0] ?? "") || fallback;

/** The text form carries the score as `kit:<mode> <done>/<total>`; an older kit has no JSON. */
export function parseStatusText(raw: string): KitStatus {
  const text = clean(raw);
  const m = /kit(?::(\S+))? (\d+)\/(\d+)/.exec(text);
  const next = /setup next:(.+?)(?: · |$)/.exec(text)?.[1];
  return {
    text,
    ...(m ? { mode: m[1], score: { done: Number(m[2]), total: Number(m[3]) } } : {}),
    ...(next ? { next } : {}),
  };
}

/** A status read from JSON, with every string cleaned (the shape is kit's, the text is not). */
export function cleanStatus(s: KitStatus): KitStatus {
  const out: KitStatus = { ...s, text: clean(String(s.text ?? "")) };
  if (typeof s.mode === "string") out.mode = oneLine(s.mode);
  if (typeof s.next === "string") out.next = oneLine(s.next);
  if (typeof s.update === "string") out.update = oneLine(s.update);
  if (Array.isArray(s.features)) {
    out.features = s.features.filter((f) => typeof f === "string").map(oneLine);
  } else {
    delete out.features;
  }
  if (s.vault && typeof s.vault === "object") {
    out.vault = {
      store: typeof s.vault.store === "string" ? oneLine(s.vault.store) : null,
      tool: typeof s.vault.tool === "string" ? oneLine(s.vault.tool) : null,
    };
  } else {
    delete out.vault;
  }
  if (Array.isArray(s.gaps)) {
    out.gaps = s.gaps.map((g) => ({
      key: oneLine(String(g.key)),
      label: oneLine(String(g.label)),
      ...(typeof g.next === "string" ? { next: oneLine(g.next) } : {}),
    }));
  }
  return out;
}

/**
 * Whether the installed kit lists `name`. A kit that predates the list, or a status not read yet,
 * lists nothing: the mod offers only what kit says it has and never assumes a newer kit.
 */
export function hasFeature(s: KitStatus | null, name: string): boolean {
  return Array.isArray(s?.features) && s.features.includes(name);
}

/**
 * The complete commands a recommendation may name, each matched whole. A program with free
 * arguments is never enough: `kit` has commands that rotate or purge secrets, and `osv-scanner`
 * can write files. Anything else is shown as text and not offered to run.
 */
export const ALLOWED_COMMANDS: readonly RegExp[] = [
  /^kit (?:init|setup|fix|install|doctor)$/,
  /^kit check(?: --category [a-z][a-z-]{0,30})?$/,
  /^kit hooks add(?: [a-z][a-z-]{0,30})?$/,
  /^kit upstream check$/,
  /^osv-scanner -r \.$/,
];

/**
 * The command a line recommends, as an argv, or null. A recommendation is stored text (kit prints
 * `... -run: osv-scanner -r .`, a gap names `kit hooks add`), so it is never trusted: the text must
 * equal one command of the fixed list, character for character, ASCII with single spaces. The
 * button label is built from that argv, so the person sees exactly what runs.
 */
export function commandOf(text: string, opts: { bare?: boolean } = {}): string[] | null {
  let cmd: string | undefined;
  if (opts.bare) cmd = text;
  else cmd = /(?:^|[\s→-])run:\s*([\s\S]*)$/i.exec(text)?.[1];
  if (cmd === undefined) return null;
  cmd = cmd.replace(/\s*\[(?:low|medium|high|critical)\]\s*$/i, "").trim();
  return ALLOWED_COMMANDS.some((re) => re.test(cmd!)) ? cmd.split(" ") : null;
}

/** `kit statusline --json` when this kit has it, else the text form. */
export async function readStatus(run: Runner): Promise<KitStatus> {
  const json = await run(["kit", "statusline", "--json"], { timeoutMs: 15_000 });
  if (json.exitCode === 0) {
    try {
      return cleanStatus(JSON.parse(json.stdout) as KitStatus);
    } catch {
      /* fall through to the text form */
    }
  }
  const text = await run(["kit", "statusline"], { timeoutMs: 15_000 });
  if (text.exitCode !== 0) throw new Error(firstLine(text, "kit statusline failed"));
  return parseStatusText(text.stdout.trim());
}

/**
 * How many open items the band reads. A ledger can hold tens of thousands (24 MB of JSON on one
 * machine), so kit prints only the first ones by priority; the total comes from the statusline.
 */
export const ACTION_LIMIT = 50;

/** The first open items by priority that `kit memory pal list --json --limit` reports for this project. */
export async function readActions(run: Runner): Promise<KitAction[]> {
  const r = await run(["kit", "memory", "pal", "list", "--json", "--limit", String(ACTION_LIMIT)], {
    timeoutMs: 15_000,
  });
  if (r.exitCode !== 0) throw new Error(firstLine(r, "kit memory pal list failed"));
  // A long ledger outgrows what process.run keeps, and a cut-off list is not JSON.
  if (r.isStdoutTruncated) throw new Error("the list is too long to show here");
  let rows: KitAction[];
  try {
    rows = JSON.parse(r.stdout) as KitAction[];
  } catch {
    throw new Error("kit memory pal list printed something that is not a list");
  }
  return rows.map(({ id, title, kind, detail }) => ({
    id: oneLine(String(id)),
    title: oneLine(String(title)),
    kind: typeof kind === "string" ? oneLine(kind) : undefined,
    detail: typeof detail === "string" ? oneLine(detail) : undefined,
  }));
}

/** Declared tools whose login probe did not report a logged-in user, from `kit tools list --auth --json`. */
export async function readLogins(
  run: Runner,
  vaultTool: string | null = null,
): Promise<LoginRow[]> {
  const r = await run(["kit", "tools", "list", "--auth", "--json"], { timeoutMs: 90_000 });
  if (r.exitCode !== 0) throw new Error(firstLine(r, "kit tools list failed"));
  const report = JSON.parse(r.stdout) as {
    tools?: {
      name: string;
      declared?: string | null;
      auth: { status: string; command: string; via?: string } | null;
    }[];
  };
  // A tool that is not under [tools] and that only kit's own default probe covers (`via: builtin`)
  // is something kit found on the machine, not something this project uses: not a gap.
  // The tool behind the project's own vault is always the project's, however kit probes it.
  const own = (t: { name: string; declared?: string | null; auth: { via?: string } | null }) =>
    t.name === vaultTool || !(t.declared === null && t.auth?.via === "builtin");
  return (report.tools ?? [])
    .filter((t) => own(t) && t.auth !== null && t.auth.status !== "authenticated")
    .map((t) => ({
      tool: oneLine(t.name),
      status: oneLine(t.auth!.status),
      command: oneLine(t.auth!.command),
    }));
}

/** One thing that should be set up or signed in, as the gap list shows it. */
export type Gap = { key: string; text: string; hint?: string };

/** Setup gaps first, then logged-out tools. Older kits give only the next step, not the list. */
/** The setup steps kit says are missing: one per named gap, or one for the score alone. */
function setupGaps(s: KitStatus | null): Gap[] {
  if (!s?.score || s.score.done >= s.score.total) return [];
  if (s.gaps && s.gaps.length > 0)
    return s.gaps.map((g) => ({
      key: `setup-${g.key}`,
      text: `${g.label} not set up`,
      hint: g.next,
    }));
  const missing = s.score.total - s.score.done;
  return [{ key: "setup", text: `setup incomplete (${missing} missing)`, hint: s.next }];
}

export function collectGaps(s: KitStatus | null, tools: LoginRow[] | null): Gap[] {
  const gaps: Gap[] = setupGaps(s);
  const vault = hasFeature(s, "vault") ? s?.vault : null;
  if (vault && vault.store === null) {
    gaps.push({ key: "vault", text: "no vault chosen", hint: "set [secrets].store in .kit.toml" });
  }
  for (const t of tools ?? []) {
    const label = vault?.tool === t.tool ? `${t.tool} (vault)` : t.tool;
    gaps.push({
      key: `login-${t.tool}`,
      text: `${label}: ${t.status === "unauthenticated" ? "not logged in" : t.status}`,
      hint: `probe: ${t.command}`,
    });
  }
  return gaps;
}

/** True when the setup score is complete (or absent): the band then hides it. */
export function isSetupComplete(s: KitStatus | null): boolean {
  return !s?.score || s.score.done >= s.score.total;
}

// Everything kit prints can carry text from a repository (a file name, a key, a commit message), so
// every string is cleaned where it enters the mod and never later. A colour code is not the only
// escape: a title (OSC), a screen clear (CSI), a device string (DCS) and a hyperlink all reach a
// terminal the same way. An 8-bit C1 control and every other C0 control goes too.
export const ESCAPES =
  /\u001b(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001b]*(?:\u0007|\u001b\\|$)|[P^_X][^\u001b]*(?:\u001b\\|$)|[0-~])/g;
export const CONTROLS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;

/** Text with every escape sequence and control character removed (a line break stays). */
export const clean = (text: string): string => text.replace(ESCAPES, "").replace(CONTROLS, "");

/** The setup score as ` · 5/6`, or nothing when kit gave none. It replaces the same figure on the status line. */
export function scoreOf(s: KitStatus | undefined): string {
  const sc = s?.score;
  return sc && Number.isFinite(sc.done) && Number.isFinite(sc.total)
    ? ` · ${sc.done}/${sc.total}`
    : "";
}

/** One cleaned line: line breaks fold to a space, so a value cannot forge a second row. */
export const oneLine = (text: string): string => clean(text).replace(/\s+/g, " ").trim();

/** The report rows of `kit check` text output (colour stripped): `  ✓ name   pass  detail`. */
export function parseCheckText(text: string): CheckRow[] {
  const rows: CheckRow[] = [];
  for (const line of clean(text).split("\n")) {
    const m = /^\s+\S\s+(.+?)\s{2,}(pass|fail|warn|skip)\s+(.*)$/.exec(line);
    if (m) rows.push({ name: m[1]!, status: m[2] as CheckRow["status"], detail: m[3]!.trim() });
  }
  return rows;
}

/** Fold one finished or started line of `kit check` output into the progress shown. */
export function advance(p: RunProgress, rawLine: string): RunProgress {
  const line = clean(rawLine).trimEnd();
  if (line.trim() === "") return p;
  const tail = [...p.tail, line.trim()].slice(-TAIL);
  const start = /^\s+▶\s+(.+)$/.exec(line);
  if (start) return { ...p, stage: start[1]!, tail };
  const finished = /^\s+✓\s+(.+?)\s{2,}(\d+(?:\.\d+)?s)\s*$/.exec(line);
  if (finished) {
    return {
      ...p,
      stage: "writing report",
      done: [...p.done, `${finished[1]} ${finished[2]}`],
      tail,
    };
  }
  return { ...p, tail };
}

/** Reduce the parsed report to what the band shows; an unreadable report is an error. */
export function summarizeCheck(rows: CheckRow[], at: number): KitSecurity {
  if (rows.length === 0)
    return { state: "error", at, reason: "could not read the kit check report" };
  const failed = rows.filter((r) => r.status === "fail").map((r) => r.name);
  if (failed.length > 0) return { state: "fail", at, failed, rows };
  return { state: "pass", at, warns: rows.filter((r) => r.status === "warn").length, rows };
}

/**
 * The text `kit check` printed, reduced to what the band shows. A folder without `.kit.toml` is not
 * a kit project (nothing to check, nothing wrong), and anything else that is not a report is an
 * error that quotes what kit said first.
 */
export function summarizeCheckOutput(text: string, at: number): KitSecurity {
  const rows = parseCheckText(text);
  if (rows.length > 0) return summarizeCheck(rows, at);
  if (/\.kit\.toml not found/.test(clean(text))) return { state: "unmanaged" };
  const first = clean(text)
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l !== "");
  return {
    state: "error",
    at,
    reason: first ? `kit said: ${oneLine(first)}` : "could not read the kit check report",
  };
}

/** What the last run did: the rows to look at, what ran clean, what was skipped and why. */
export function splitRows(rows: CheckRow[]): {
  attention: CheckRow[];
  ran: CheckRow[];
  skipped: CheckRow[];
} {
  return {
    attention: rows.filter((r) => r.status === "fail" || r.status === "warn"),
    ran: rows.filter((r) => r.status === "pass"),
    skipped: rows.filter((r) => r.status === "skip"),
  };
}

/** Running longer than STALE_MS, or no longer running at all, means the run is dead. */
export function isStale(sec: KitSecurity, now: number): boolean {
  return sec.state === "running" && now - sec.startedAt > STALE_MS;
}

// ── kit upstream check ─────────────────────────────────────────────────────────────────────────

/** The JSON object in a command's output, tolerating text kit prints before it. */
export function jsonObject(stdout: string): unknown {
  const start = stdout.indexOf("{");
  if (start < 0) return undefined;
  try {
    return JSON.parse(stdout.slice(start));
  } catch {
    return undefined;
  }
}

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export const text = (v: unknown): string => (typeof v === "string" ? oneLine(v) : "");

export const FAIL_VERDICTS = new Set([
  "security release available",
  "end of life",
  "major, read notes",
  "upgrade recommended (deprecation)",
]);

/** One service row or runtime row as a panel line, or null when it needs no line. */
export function upstreamLine(
  r: Record<string, unknown>,
  index: number,
  runtime: boolean,
): UpstreamLine | null {
  const verdict = text(r.verdict);
  if (verdict === "current" || verdict === "skipped" || verdict === "") return null;
  const name = [text(r.label), runtime ? "" : text(r.package)].filter(Boolean).join(" ");
  const installed = text(r.installed) || "?";
  const latest = text(r.latest);
  const bump = text(r.bump);
  const versions = latest ? `${installed} → ${latest}` : installed;
  const bumpPart = bump && bump !== "none" && bump !== "unknown" ? ` (${bump})` : "";
  const evidence = Array.isArray(r.evidence) ? text(r.evidence[0]).slice(0, 120) : "";
  return {
    key: `${runtime ? "rt" : "svc"}-${index}-${name}`,
    text: `${name}: ${versions}${bumpPart}, ${verdict}${evidence ? `. ${evidence}` : ""}`,
    level: FAIL_VERDICTS.has(verdict) ? "fail" : "warn",
  };
}

/** `kit upstream check --json` reduced to the lines that need a look. A skipped lookup is never "current". */
export function summarizeUpstream(report: unknown, at: number): KitUpstream {
  if (!isRecord(report) || !Array.isArray(report.rows) || !Array.isArray(report.runtimes)) {
    throw new Error("kit upstream check gave a report this mod cannot read");
  }
  if (report.status === "skipped")
    return { state: "skipped", reason: text(report.reason) || "no network" };
  const lines: UpstreamLine[] = [];
  let current = 0;
  const all = [
    ...report.rows.map((r, i) => [r, i, false] as const),
    ...report.runtimes.map((r, i) => [r, i, true] as const),
  ];
  for (const [row, i, runtime] of all) {
    if (!isRecord(row)) continue;
    if (text(row.verdict) === "current") current++;
    const line = upstreamLine(row, i, runtime);
    if (line) lines.push(line);
  }
  return { state: "ok", at, lines, current };
}

/** Runs `kit upstream check --json` (no `--enforce`: the panel reports, it never fails). */
export async function readUpstream(run: Runner, at: number): Promise<KitUpstream> {
  const r = await run(["kit", "upstream", "check", "--json"], { timeoutMs: 120_000 });
  if (r.exitCode !== 0) {
    if (/unknown command|not a kit command|usage:/i.test(`${r.stderr}${r.stdout}`))
      return { state: "unavailable" };
    throw new Error(firstLine(r, "kit upstream check failed"));
  }
  const report = jsonObject(r.stdout);
  if (report === undefined) throw new Error("kit upstream check gave output this mod cannot read");
  return summarizeUpstream(report, at);
}

// ── kit scan: container images ─────────────────────────────────────────────────────────────────

export const IMAGE = ":image:";
export const SEVERITY_ORDER = ["critical", "high", "medium", "low"];
export const imageOf = (id: string): string | null => {
  const i = id.indexOf(IMAGE);
  return i < 0 ? null : oneLine(id.slice(i + IMAGE.length));
};

/** The image runs and findings of `kit scan --json`. No image run at all is `none`, never "clean". */
/** One run per image; an image scanned by several scanners keeps a failed status and the most findings. */
function imageRuns(runs: unknown[]): Map<string, ImageRun> {
  const byImage = new Map<string, ImageRun>();
  for (const run of runs) {
    if (!isRecord(run) || typeof run.id !== "string") continue;
    const image = imageOf(run.id);
    if (image === null) continue;
    const status = text(run.status) || "unknown";
    const found = typeof run.findings === "number" ? run.findings : 0;
    const prior = byImage.get(image);
    byImage.set(image, {
      image,
      status: prior && prior.status !== "ran" ? prior.status : status,
      findings: Math.max(prior?.findings ?? 0, found),
    });
  }
  return byImage;
}

/** The findings that name an image, each with the images it was found in. */
function imageFindings(raw: unknown[]): ImageFinding[] {
  const findings: ImageFinding[] = [];
  for (const f of raw) {
    if (!isRecord(f) || !Array.isArray(f.scanners)) continue;
    const where = [
      ...new Set(f.scanners.filter((s): s is string => typeof s === "string").map(imageOf)),
    ].filter((x): x is string => x !== null);
    if (where.length === 0) continue;
    findings.push({
      name: text(f.name),
      severity: (text(f.severity) || "unknown").toLowerCase(),
      images: where,
    });
  }
  return findings;
}

export function summarizeImages(report: unknown, at: number): KitImages {
  if (!isRecord(report) || !Array.isArray(report.runs)) {
    throw new Error("kit scan gave a report this mod cannot read");
  }
  const byImage = imageRuns(report.runs);
  if (byImage.size === 0) return { state: "none" };
  const findings = imageFindings(Array.isArray(report.findings) ? report.findings : []);
  const rank = (s: string) =>
    SEVERITY_ORDER.includes(s) ? SEVERITY_ORDER.indexOf(s) : SEVERITY_ORDER.length;
  findings.sort((a, b) => rank(a.severity) - rank(b.severity) || a.name.localeCompare(b.name));
  return { state: "done", at, runs: [...byImage.values()], findings };
}

/** Runs `kit scan --json`. Exit 1 means a finding, so the report is read whatever the exit code. */
export async function readImages(run: Runner, at: number): Promise<KitImages> {
  const r = await run(["kit", "scan", "--json"], { timeoutMs: 600_000 });
  const report = jsonObject(r.stdout);
  if (report === undefined) throw new Error(firstLine(r, "kit scan gave no report"));
  return summarizeImages(report, at);
}

export function elapsed(since: number, now: number): string {
  const sec = Math.max(0, Math.round((now - since) / 1000));
  return sec < 60 ? `${sec}s` : `${Math.floor(sec / 60)}m ${sec % 60}s`;
}

export type ChipKey = "security" | "images" | "upstream" | "gaps" | "actions" | "update";
export type Chip = { key: ChipKey; level: "fail" | "warn" | "info" };

export const CHIP_ORDER: ChipKey[] = [
  "security",
  "images",
  "upstream",
  "gaps",
  "actions",
  "update",
];
export const LEVEL_RANK = { fail: 0, warn: 1, info: 2 } as const;

const SECURITY_LEVEL: Partial<Record<KitSecurity["state"], Chip["level"]>> = {
  fail: "fail",
  error: "warn",
  running: "warn",
  pass: "info",
};
const securityLevel = (sec: KitSecurity): Chip["level"] | null => SECURITY_LEVEL[sec.state] ?? null;

function imagesLevel(img: KitImages): Chip["level"] | null {
  if (img.state === "error") return "warn";
  if (img.state !== "done") return null;
  if (img.findings.some((f) => f.severity === "critical" || f.severity === "high")) return "fail";
  return img.findings.length > 0 ? "warn" : "info";
}

function upstreamLevel(up: KitUpstream): Chip["level"] | null {
  if (up.state === "error") return "warn";
  if (up.state !== "ok" || up.lines.length === 0) return null;
  return up.lines.some((l) => l.level === "fail") ? "fail" : "warn";
}

/**
 * The header chips, most urgent first: what failed, then what needs a look, then what is fine.
 * Ties keep a fixed order, so the row does not shuffle between refreshes.
 */
export function bandChips(i: {
  sec: KitSecurity;
  up: KitUpstream;
  img: KitImages;
  gaps: number;
  actions: number;
  update: boolean;
}): Chip[] {
  const chips: Chip[] = [];
  const add = (key: ChipKey, level: Chip["level"] | null) => {
    if (level !== null) chips.push({ key, level });
  };
  add("security", securityLevel(i.sec));
  add("images", imagesLevel(i.img));
  add("upstream", upstreamLevel(i.up));
  if (i.gaps > 0) add("gaps", "warn");
  if (i.actions > 0) add("actions", "warn");
  if (i.update) add("update", "warn");
  const at = (c: Chip) => CHIP_ORDER.indexOf(c.key);
  return chips.sort((a, b) => LEVEL_RANK[a.level] - LEVEL_RANK[b.level] || at(a) - at(b));
}

/** What is only information: shown behind one small button instead of as loose text in the header. */
export function bandNotes(i: { sec: KitSecurity; up: KitUpstream; img: KitImages }): string[] {
  const notes: string[] = [];
  if (i.sec.state === "unmanaged") notes.push("no .kit.toml in this folder");
  if (i.up.state === "unavailable") notes.push("this kit has no `kit upstream` (version watch)");
  if (i.up.state === "skipped") notes.push(`upstream skipped (${i.up.reason})`);
  if (i.img.state === "none") notes.push("no image to scan (list one under [scan].images)");
  return notes;
}

/** The one-line summary the band shows for the security run. */
export function secLabel(sec: KitSecurity, now: number): string {
  switch (sec.state) {
    case "running":
      return `security: ${sec.stage} · ${elapsed(sec.startedAt, now)}`;
    case "pass":
      return `✓ security${sec.warns > 0 ? ` (${sec.warns} warn)` : ""}`;
    case "fail":
      return `✗ security: ${sec.failed.length} failed`;
    case "error":
      return "⚠ security: no report";
    default:
      return "security";
  }
}

/** How long ago: minutes under an hour, hours under a day, days after that. */
export function ago(at: number, now: number): string {
  const min = Math.round((now - at) / 60_000);
  if (min < 1) return "just now";
  if (min < 60) return `${min} min ago`;
  const hours = Math.floor(min / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.round(min / 1440);
  return days === 1 ? "1 day ago" : `${days} days ago`;
}
