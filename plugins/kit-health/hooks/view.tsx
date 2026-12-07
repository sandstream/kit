import type { ClientElements, RenderChildren } from "claude-code";
import type {
  KitAction,
  KitImages,
  KitSecurity,
  KitStatus,
  KitUpstream,
  RanCommand,
} from "../types";
import { elapsed, type Gap, isStale } from "./kit";

// The parts of the band that draw from values alone: no $, so they can live outside the hook's file.

export type UI = Pick<ClientElements, "Box" | "Button" | "Text">;

/** Everything the band draws, read from the mod's state in one place. */
export type Band = {
  s: KitStatus | null;
  err: string | null;
  items: KitAction[];
  itemsErr: string | null;
  actionCount: number;
  open: boolean;
  working: string | null;
  sec: KitSecurity;
  secOpen: boolean;
  show: "ran" | "skipped" | null;
  loginErr: string | null;
  gapsOpen: boolean;
  gaps: Gap[];
  up: KitUpstream;
  upOpen: boolean;
  img: KitImages;
  imgOpen: boolean;
  notesOpen: boolean;
  ran: RanCommand | null;
  now: number;
};

export const arrow = (open: boolean): string => (open ? "▾" : "▸");
export const severe = (level: string): string => (level === "fail" ? "✗" : "⚠");
export const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? "" : "s"}`;

export function imagesLabel(b: Band, level: string): string {
  if (b.img.state !== "done") return `${arrow(b.imgOpen)} ⚠ images: scan failed`;
  const mark = b.img.findings.length === 0 ? "✓" : severe(level);
  return `${arrow(b.imgOpen)} ${mark} images: ${b.img.findings.length}`;
}

export function upstreamLabel(b: Band, level: string): string {
  if (b.up.state !== "ok") return `${arrow(b.upOpen)} ⚠ upstream`;
  return `${arrow(b.upOpen)} ${severe(level)} ${b.up.lines.length} upstream`;
}

export function notesFold(u: UI, b: Band, notes: string[]): RenderChildren {
  if (!b.notesOpen || notes.length === 0) return null;
  const { Box, Text } = u;
  return (
    <Box flexDirection="column" paddingLeft={2}>
      {notes.map((n) => (
        <Text key={`note-${n}`} dimColor wrap="truncate-end">
          {n}
        </Text>
      ))}
    </Box>
  );
}

export const isSevere = (severity: string): boolean =>
  severity === "critical" || severity === "high";

export function imagesFold(u: UI, b: Band): RenderChildren {
  if (!b.imgOpen) return null;
  const { Box, Text } = u;
  const img = b.img;
  if (img.state === "error")
    return (
      <Box paddingLeft={2}>
        <Text color="warning" wrap="truncate-end">
          {img.reason}
        </Text>
      </Box>
    );
  if (img.state !== "done") return null;
  return (
    <Box flexDirection="column" paddingLeft={2}>
      {img.runs.map((r) => (
        <Text
          key={`img-${r.image}`}
          dimColor={r.status === "ran"}
          color={r.status === "ran" ? undefined : "warning"}
          wrap="truncate-end"
        >
          {r.status === "ran"
            ? `✓ ${r.image}: ${plural(r.findings, "finding")}`
            : `⚠ ${r.image}: did not run (${r.status})`}
        </Text>
      ))}
      {img.findings.map((f) => (
        <Text
          key={`imgf-${f.name}-${f.images.join(",")}`}
          color={isSevere(f.severity) ? "error" : "warning"}
          wrap="truncate-end"
        >
          {isSevere(f.severity) ? "✗" : "⚠"} {f.severity}: {f.name} in {f.images.join(", ")}
        </Text>
      ))}
    </Box>
  );
}

export function securityRunning(
  u: UI,
  sec: Extract<KitSecurity, { state: "running" }>,
  now: number,
): RenderChildren {
  const { Box, Text } = u;
  return (
    <Box flexDirection="column">
      <Text>
        kit check --category security · {elapsed(sec.startedAt, now)} · stage: {sec.stage}
        {isStale(sec, now) ? " (no progress, press Check to restart)" : ""}
      </Text>
      {sec.done.map((d) => (
        <Text key={`done-${d}`} color="success">
          ✓ {d}
        </Text>
      ))}
      {sec.tail.map((line, i) => (
        <Text key={`tail-${i}`} dimColor wrap="truncate-end">
          {line}
        </Text>
      ))}
    </Box>
  );
}
