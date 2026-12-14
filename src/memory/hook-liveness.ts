import { lstatSync } from "node:fs";
import { dirname, join } from "node:path";
import { readRegularFileBytesIfPresent } from "../upstream-safe-read.js";

type Harness = "Claude Code" | "Codex";
type Problem = "malformed" | "unavailable";
type HookLocation = { path: string; alias?: string };

interface HookDeclaration {
  event: string;
  suffix: string;
  commands: ReadonlySet<string>;
}

interface HarnessInspection {
  harness: Harness;
  marker: HookLocation;
  settings: HookLocation;
  events: HookDeclaration[];
}

type Label = { pattern: string; file?: string };
interface MissingHook {
  label: string;
  reported: Label[];
}

export function hookLocation(home: string, relative: string, path: string): HookLocation {
  const canonical = join(home, ...relative.split("/"));
  if (path === canonical) {
    try {
      if (lstatSync(dirname(path)).isDirectory()) return { path, alias: `~/${relative}` };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return { path, alias: `~/${relative}` };
      }
    }
  }
  return { path };
}

function markerStatus(path: string): "present" | "missing" | Problem {
  try {
    return lstatSync(path).isFile() ? "present" : "malformed";
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unavailable";
  }
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

type SettingsRead =
  { status: "complete"; hooks: Record<string, unknown> } | { status: "missing" | Problem };

function readHookSettings(path: string): SettingsRead {
  let bytes: Buffer | null;
  try {
    bytes = readRegularFileBytesIfPresent(path);
  } catch {
    return { status: "unavailable" };
  }
  if (bytes === null) {
    return { status: markerStatus(path) === "missing" ? "missing" : "unavailable" };
  }
  try {
    const value: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes),
    );
    if (!record(value)) return { status: "malformed" };
    const hooks = value.hooks;
    if (hooks === undefined) return { status: "complete", hooks: {} };
    return record(hooks) ? { status: "complete", hooks } : { status: "malformed" };
  } catch {
    return { status: "malformed" };
  }
}

function selectedCommand(item: unknown, selectWindowsCommand: boolean): string | null | undefined {
  if (!record(item)) return null;
  const { type } = item;
  if (type !== undefined && typeof type !== "string") return null;
  if (type !== undefined && type !== "command") return undefined;
  const windowsCommand = item.commandWindows ?? item.command_windows;
  const command =
    selectWindowsCommand && typeof windowsCommand === "string" ? windowsCommand : item.command;
  return typeof command === "string" ? command : null;
}

function readHookGroup(
  items: unknown[],
  declaration: HookDeclaration,
  selectWindowsCommand: boolean,
  state: { present: boolean; issue?: Problem },
): void {
  for (const item of items) {
    const command = selectedCommand(item, selectWindowsCommand);
    if (command === undefined) continue;
    if (command === null) state.issue ??= "malformed";
    else if (declaration.commands.has(command)) state.present = true;
    else if (command.endsWith(declaration.suffix)) state.issue = "unavailable";
  }
}

function readEvent(
  groups: unknown,
  declaration: HookDeclaration,
  selectWindowsCommand: boolean,
): { present: boolean; issue?: Problem } {
  if (groups === undefined) return { present: false };
  if (!Array.isArray(groups)) return { present: false, issue: "malformed" };
  const state: { present: boolean; issue?: Problem } = { present: false, issue: undefined };
  for (const group of groups) {
    if (!record(group) || !Array.isArray(group.hooks)) {
      state.issue ??= "malformed";
      continue;
    }
    readHookGroup(group.hooks, declaration, selectWindowsCommand, state);
  }
  return state;
}

function missingHook(
  { harness, marker, settings }: HarnessInspection,
  event: string,
  absent: boolean,
): MissingHook {
  const label = `${harness}:${event}`;
  const reported: Label[] = [
    { pattern: label },
    marker.alias
      ? { file: marker.alias, pattern: "memory-hooks-install-marker" }
      : { pattern: "memory-hooks-install-marker" },
  ];
  if (absent) {
    reported.push({
      pattern: settings.alias ? `missing settings ${settings.alias}` : "missing lifecycle settings",
    });
  } else {
    reported.push(
      settings.alias
        ? { file: settings.alias, pattern: "memory-hooks-lifecycle-settings" }
        : { pattern: "memory-hooks-lifecycle-settings" },
    );
  }
  return { label, reported };
}

type Issue = { label: string; status: Problem };
export interface HookInspection {
  installed: boolean;
  present: number;
  missing: MissingHook[];
  issues: Issue[];
}

function inspectHarness(input: HarnessInspection): HookInspection {
  const { harness, marker, settings, events } = input;
  const installed = markerStatus(marker.path);
  const report: HookInspection = {
    installed: installed === "present",
    present: 0,
    missing: [],
    issues: [],
  };
  if (installed === "missing") return report;
  if (installed !== "present") {
    report.issues.push({ label: `${harness} install marker`, status: installed });
    return report;
  }
  const read = readHookSettings(settings.path);
  if (read.status !== "complete") {
    if (read.status === "missing") {
      report.missing = events.map(({ event }) => missingHook(input, event, true));
    } else {
      report.issues.push({ label: `${harness} lifecycle settings`, status: read.status });
    }
    return report;
  }
  const selectWindowsCommand = harness === "Codex" && process.platform === "win32";
  for (const declaration of events) {
    const { event } = declaration;
    const { present, issue } = readEvent(read.hooks[event], declaration, selectWindowsCommand);
    if (present) report.present++;
    if (issue) report.issues.push({ label: `${harness}:${event} settings`, status: issue });
    else if (!present) report.missing.push(missingHook(input, event, false));
  }
  return report;
}

export function inspectMemoryHookPaths(inputs: readonly HarnessInspection[]): HookInspection {
  const reports = inputs.map(inspectHarness);
  return {
    installed: reports.some((report) => report.installed),
    present: reports.reduce((count, report) => count + report.present, 0),
    missing: reports.flatMap((report) => report.missing),
    issues: reports.flatMap((report) => report.issues),
  };
}
