/**
 * Triage warnings on a PASSING install.
 *
 * `kit triage` can pass a package and still warn about it: a release inside the cooling period,
 * no declared licence, a very new package. A person running `kit triage` reads those lines. The
 * install gate (`kit gate-bash`) and `kit install` used to drop them, so an agent installing
 * through the gate never saw them. These helpers pull the warnings out of the triage report and
 * format them as plain stderr lines; the verdict and the exit code do not change.
 */

/** Control characters (C0, DEL, C1) that must not reach a terminal from registry-supplied text. */
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;

/**
 * The text of every `! WARNING:` line in a triage report, in order, without the marker.
 * Control characters are replaced with a space: a warning can quote registry data.
 */
export function triageWarnings(output: string): string[] {
  const out: string[] = [];
  for (const raw of output.split("\n")) {
    const at = raw.indexOf("! WARNING:");
    if (at === -1 || raw.slice(0, at).trim() !== "") continue;
    const text = raw
      .slice(at + "! WARNING:".length)
      .replace(CONTROL, " ")
      .trim();
    if (text) out.push(text);
  }
  return out;
}

/** The part of a verdict these helpers read. */
export interface WarnedVerdict {
  tool: string;
  decision: "pass" | "blocked";
  warnings?: string[];
}

/**
 * Warnings that rarely change what a person does about an install: no declared licence and no
 * recent release. With `fold`, they become one line that still names each package, so the lines
 * that do matter (cooling, a single maintainer, a very new package, an unclaimed npx name) are not
 * lost among them (kit-research `agentic-coding-attention-cost-vs-kit`: 3 of 5 notices in one batch
 * were these). A very new package is kept: it is a sign of a lookalike or slopsquatted name.
 */
const LOW_SIGNAL: readonly [string, RegExp][] = [
  ["no declared license", /^no declared license\b/],
  ["possibly abandoned", /\bpossibly abandoned$/],
];

function lowSignalKind(warning: string): string | null {
  for (const [kind, re] of LOW_SIGNAL) if (re.test(warning)) return kind;
  return null;
}

/** A triage line about what a bare `npx <bin>` would fetch (triage-npm-bins.ts). */
const NPX_BIN = /^npx \S+: without a local install npx /;

/** `npm:<name>` without a version, so `npm:@scope/pkg@2.0.0` matches `npm:@scope/pkg`. */
function npmTool(tool: string): string {
  const at = tool.lastIndexOf("@");
  return at > "npm:".length ? tool.slice(0, at) : tool;
}

/**
 * One plain line per warning of each passing verdict: `<label>: warning: <tool>: <text>`. With
 * `fold`, the low-signal warnings come last as one `<label>: note:` line per kind, naming the tools.
 * `ran` holds the `npm:<name>` tools an `npx` or `npm exec` segment runs: the command picks their
 * bin, so their npx bin warnings (a bin the command does not run) are left out.
 */
/** A passing verdict's warnings, without the npx bin warnings of a package the command runs. */
function shownWarnings(v: WarnedVerdict, ran: ReadonlySet<string>): string[] {
  if (v.decision !== "pass") return [];
  return (v.warnings ?? []).filter((w) => !(NPX_BIN.test(w) && ran.has(npmTool(v.tool))));
}

/** The `npm:<name>` tools that the commands' npx or npm exec segments run. */
export async function runnerTools(commands: readonly string[]): Promise<Set<string>> {
  const { parseInstallCommand } = await import("./install-gate.js");
  return new Set(
    commands.flatMap((c) => parseInstallCommand(c).runnerPackages.map((n) => `npm:${n}`)),
  );
}

export function passWarningLines(
  label: string,
  verdicts: readonly WarnedVerdict[],
  fold = false,
  ran: ReadonlySet<string> = new Set(),
): string[] {
  const lines: string[] = [];
  const folded = new Map<string, string[]>();
  for (const v of verdicts) {
    for (const w of shownWarnings(v, ran)) {
      const kind = fold ? lowSignalKind(w) : null;
      if (kind) folded.set(kind, [...(folded.get(kind) ?? []), v.tool]);
      else lines.push(`${label}: warning: ${v.tool}: ${w}`);
    }
  }
  for (const [kind, tools] of folded)
    lines.push(
      `${label}: note: ${kind}: ${tools.join(", ")} (KIT_GATE_VERBOSE=1 shows the full lines)`,
    );
  return lines;
}

/** Write {@link passWarningLines} to stderr (fd 2, synchronously: the caller may exit next). */
export async function writePassWarnings(
  label: string,
  verdicts: readonly WarnedVerdict[],
  fold = false,
  ran: ReadonlySet<string> = new Set(),
): Promise<void> {
  const lines = passWarningLines(label, verdicts, fold, ran);
  if (lines.length === 0) return;
  const { writeSync } = await import("node:fs");
  writeSync(2, `${lines.join("\n")}\n`);
}

/** `{ warnings }` when the report has any, else `{}`: spread into a passing verdict. */
export function warningsField(output: string): { warnings?: string[] } {
  const warnings = triageWarnings(output);
  return warnings.length > 0 ? { warnings } : {};
}

/** `kit install`'s results, as far as the warning lines need them. */
export interface WarnedInstall {
  name: string;
  warnings?: string[];
}

/** `kit install`: print each passed tool's triage warnings as plain stderr lines. */
export function writeInstallWarnings(results: readonly WarnedInstall[]): void {
  for (const r of results) {
    for (const w of r.warnings ?? [])
      process.stderr.write(`kit install: warning: ${r.name}: ${w}\n`);
  }
}
