import { lstatSync } from "node:fs";
import { join } from "node:path";
import { readRegularFileBytesIfPresent } from "../upstream-safe-read.js";

type Harness = "Claude Code" | "Codex";
type Problem = "malformed" | "unavailable";
type HookLocation = { path: string; alias?: string };

interface HarnessInspection {
  harness: Harness;
  marker: HookLocation;
  settings: HookLocation;
  events: { event: string; suffix: string }[];
}

type Label = { pattern: string; file?: string };
interface MissingHook {
  label: string;
  reported: Label[];
}

export function hookLocation(home: string, relative: string, selected?: string): HookLocation {
  const canonical = join(home, ...relative.split("/"));
  const path = selected ?? canonical;
  return { path, ...(path === canonical && { alias: `~/${relative}` }) };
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

function groupCommands(group: unknown): string[] | null {
  if (!record(group)) return null;
  if (group.hooks === undefined) return [];
  if (!Array.isArray(group.hooks)) return null;
  const commands: string[] = [];
  for (const item of group.hooks) {
    if (!record(item)) return null;
    const { type, command } = item;
    if (type !== undefined && typeof type !== "string") return null;
    if (type !== undefined && type !== "command") continue;
    if (typeof command !== "string") return null;
    commands.push(command);
  }
  return commands;
}

function eventStatus(groups: unknown, suffix: string): "present" | "missing" | "malformed" {
  if (groups === undefined) return "missing";
  if (!Array.isArray(groups)) return "malformed";
  const commands = groups.map(groupCommands);
  if (commands.some((group) => group === null)) return "malformed";
  return commands.some((group) => group?.some((command) => command.endsWith(suffix)))
    ? "present"
    : "missing";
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
  for (const { event, suffix } of events) {
    const status = eventStatus(read.hooks[event], suffix);
    if (status === "present") report.present++;
    else if (status === "missing") report.missing.push(missingHook(input, event, false));
    else report.issues.push({ label: `${harness}:${event} settings`, status });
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
