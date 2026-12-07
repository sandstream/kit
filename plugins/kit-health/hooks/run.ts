import { atom, read, update } from "claude-code";
import type { EngineInterface } from "claude-code";
import type { KitImages, KitSecurity, KitUpstream, RunProgress } from "../types";
import {
  advance,
  firstLine,
  hasFeature,
  isStale,
  oneLine,
  readActions,
  readImages,
  readLogins,
  readStatus,
  readUpstream,
  type Runner,
  summarizeCheckOutput,
} from "./kit";

// The values this file writes; the same keys as register.tsx reads (../types declares them).
const status = atom({ plugin: "kit-health", key: "status" } as const, null);
const statusError = atom({ plugin: "kit-health", key: "statusError" } as const, null);
const actions = atom({ plugin: "kit-health", key: "actions" } as const, []);
const actionsError = atom({ plugin: "kit-health", key: "actionsError" } as const, null);
const isExpanded = atom({ plugin: "kit-health", key: "isExpanded" } as const, false);
const busy = atom({ plugin: "kit-health", key: "busy" } as const, null);
const security = atom({ plugin: "kit-health", key: "security" } as const, { state: "idle" });
const logins = atom({ plugin: "kit-health", key: "logins" } as const, null);
const loginsError = atom({ plugin: "kit-health", key: "loginsError" } as const, null);
const tick = atom({ plugin: "kit-health", key: "tick" } as const, 0);
const upstream = atom({ plugin: "kit-health", key: "upstream" } as const, { state: "idle" });
const images = atom({ plugin: "kit-health", key: "images" } as const, { state: "idle" });
const ranCommand = atom({ plugin: "kit-health", key: "ranCommand" } as const, null);

// What the band runs: the reads on a timer, the security check, a gap's command, a PAL action.

export function runnerOf($: EngineInterface): Runner {
  return (argv, init) => $.process.run(argv, init);
}

export async function refresh($: EngineInterface): Promise<void> {
  const run = runnerOf($);
  // Read apart: a list that cannot be read must not hide the status and the security chip.
  const [s, a] = await Promise.allSettled([readStatus(run), readActions(run)]);
  const reasonOf = (err: unknown) => oneLine(err instanceof Error ? err.message : String(err));
  if (s.status === "fulfilled") {
    await update($, status, () => s.value);
    await update($, statusError, () => null);
  } else {
    await update($, statusError, () => reasonOf(s.reason));
  }
  if (a.status === "fulfilled") {
    await update($, actions, () => a.value);
    await update($, actionsError, () => null);
    if (a.value.length === 0) await update($, isExpanded, () => false);
  } else {
    await update($, actions, () => []);
    await update($, actionsError, () => reasonOf(a.reason));
  }
}

let cancelRun: (() => void) | null = null;

/** Stops the security check that is running, if one is. */
export function cancelSecurity(): void {
  cancelRun?.();
}

export async function refreshLogins($: EngineInterface): Promise<void> {
  try {
    const known = (await read($, status)) ?? (await readStatus(runnerOf($)).catch(() => null));
    const rows = await readLogins(
      runnerOf($),
      hasFeature(known, "vault") ? (known?.vault?.tool ?? null) : null,
    );
    await update($, logins, () => rows);
    await update($, loginsError, () => null);
  } catch (err) {
    await update($, loginsError, () => oneLine(err instanceof Error ? err.message : String(err)));
  }
}

export async function refreshUpstream($: EngineInterface): Promise<void> {
  try {
    // Asked of kit first: a kit that does not list `upstream` is not run for it.
    const known = (await read($, status)) ?? (await readStatus(runnerOf($)).catch(() => null));
    if (!hasFeature(known, "upstream")) {
      await update($, upstream, (): KitUpstream => ({ state: "unavailable" }));
      return;
    }
    const next = await readUpstream(runnerOf($), await $.clock.now());
    await update($, upstream, () => next);
  } catch (err) {
    const reason = oneLine(err instanceof Error ? err.message : String(err));
    await update($, upstream, (): KitUpstream => ({ state: "error", at: 0, reason }));
  }
}

export async function scanImages($: EngineInterface): Promise<void> {
  const before = await read($, images);
  if (before.state === "running") return;
  if (!hasFeature(await read($, status), "image-scan")) return;
  await update($, images, (): KitImages => ({ state: "running", startedAt: 0 }));
  let next: KitImages;
  try {
    next = await readImages(runnerOf($), await $.clock.now());
  } catch (err) {
    const reason = oneLine(err instanceof Error ? err.message : String(err));
    next = { state: "error", at: await $.clock.now(), reason };
  }
  await update($, images, () => next);
  if (next.state === "done") {
    const bad = next.findings.filter(
      (f) => f.severity === "critical" || f.severity === "high",
    ).length;
    if (bad > 0) $.ui.toast(`kit images: ${bad} critical or high finding${bad === 1 ? "" : "s"}`);
  }
}

export async function runSecurity($: EngineInterface): Promise<void> {
  const before = await read($, security);
  if (before.state === "running" && !isStale(before, await $.clock.now())) return;
  const startedAt = await $.clock.now();
  let progress: RunProgress = { stage: "starting", done: [], tail: [] };
  const show = () =>
    update($, security, (): KitSecurity => ({ state: "running", startedAt, ...progress }));
  await show();
  const ticker = $.clock.every(1000, () => void update($, tick, (n) => n + 1));
  let result: KitSecurity;
  try {
    // The text report streams its stages; `--json` prints nothing until it is done.
    const stream = $.process.spawn({ argv: ["kit", "check", "--category", "security"] });
    const it = stream[Symbol.asyncIterator]();
    const cancelled = new Promise<"cancelled">((resolve) => {
      cancelRun = () => resolve("cancelled");
    });
    let out = "";
    let pending = "";
    for (;;) {
      const step = await Promise.race([it.next(), cancelled]);
      if (step === "cancelled") {
        await it.return?.(undefined as never);
        result = { state: "error", at: await $.clock.now(), reason: "cancelled" };
        break;
      }
      if (step.done) {
        result = summarizeCheckOutput(out, await $.clock.now());
        break;
      }
      if (step.value.stream !== "stdout") continue;
      out += step.value.text;
      pending += step.value.text;
      const lines = pending.split("\n");
      pending = lines.pop() ?? "";
      for (const line of lines) progress = advance(progress, line);
      await show();
    }
  } catch (err) {
    const reason = oneLine(err instanceof Error ? err.message : String(err));
    result = { state: "error", at: await $.clock.now(), reason };
  } finally {
    ticker.cancel();
    cancelRun = null;
  }
  await update($, security, () => result);
  if (result.state === "fail") $.ui.toast(`kit security: ${result.failed.join(", ")} failed`);
  await refresh($);
}

/** Runs one recommended command and keeps the first line of what it said under the header. */
export async function runCommand($: EngineInterface, argv: string[]): Promise<void> {
  const shown = argv.join(" ");
  await update($, ranCommand, () => ({ running: true, text: shown }));
  let text: string;
  let ok = false;
  try {
    const r = await $.process.run(argv, { timeoutMs: 600_000 });
    const said = oneLine(
      `${r.stdout}\n${r.stderr}`
        .split("\n")
        .map((l) => l.trim())
        .find((l) => l !== "") ?? "",
    );
    ok = r.exitCode === 0;
    text = `${ok ? "✓" : "⚠"} ${shown} → exit ${r.exitCode}${said ? `: ${said}` : ""}`;
  } catch (err) {
    text = `⚠ ${shown} → ${oneLine(err instanceof Error ? err.message : String(err))}`;
  }
  await update($, ranCommand, () => ({ running: false, ok, text }));
  await refresh($);
}

/** `kit memory pal done|snooze` on one item, then a fresh list. */
export async function act($: EngineInterface, argv: string[], id: string): Promise<void> {
  await update($, busy, () => id);
  try {
    const r = await $.process.run(["kit", "memory", "pal", ...argv], { timeoutMs: 30_000 });
    if (r.exitCode !== 0) $.ui.toast(`kit: ${firstLine(r, `${argv[0]} failed`)}`);
  } finally {
    await update($, busy, () => null);
    await refresh($);
  }
}

/** `kit upgrade --self` (it triages the new version before installing), then a fresh read. */
export async function upgradeKit($: EngineInterface): Promise<void> {
  await update($, busy, () => "upgrade");
  try {
    const r = await $.process.run(["kit", "upgrade", "--self"], { timeoutMs: 300_000 });
    $.ui.toast(r.exitCode === 0 ? "kit upgraded" : `kit upgrade: ${firstLine(r, "failed")}`);
  } finally {
    await update($, busy, () => null);
    await refresh($);
  }
}
