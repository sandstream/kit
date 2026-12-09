/** `kit statusline --json` (kit >= 6.13), or what the text form yields on an older kit. */
export type KitStatus = {
  text: string;
  mode?: string;
  score?: { done: number; total: number };
  update?: string | null;
  pal?: number;
  next?: string;
  gaps?: { key: string; label: string; next?: string }[];
  /** What the installed kit can do (`kit statusline --json`); absent on a kit that predates the list. */
  features?: string[];
  /** The vault the project chose and the CLI behind it; null without a .kit.toml. */
  vault?: { store: string | null; tool: string | null } | null;
};

/** The last recommended command run from a button: running, or what it said. */
export type RanCommand =
  { running: true; text: string } | { running: false; ok: boolean; text: string };

/** A tool whose login probe did not report a logged-in user (`kit tools list --auth --json`). */
export type LoginRow = { tool: string; status: string; command: string };

/** One open item from `kit memory pal list --json`. */
export type KitAction = { id: string; title: string; kind?: string; detail?: string };

/** One row of `kit check`'s report. */
export type CheckRow = { name: string; status: "pass" | "fail" | "warn" | "skip"; detail: string };

/** What a running check shows when opened: the stage it is in, finished stages, the last output lines. */
export type RunProgress = { stage: string; done: string[]; tail: string[] };

export type KitSecurity =
  | { state: "idle" }
  | ({ state: "running"; startedAt: number } & RunProgress)
  | { state: "pass"; at: number; warns: number; rows: CheckRow[] }
  | { state: "fail"; at: number; failed: string[]; rows: CheckRow[] }
  | { state: "error"; at: number; reason: string }
  | { state: "unmanaged" };

/** One service or runtime of `kit upstream check` that is behind, as one line of the panel. */
export type UpstreamLine = { key: string; text: string; level: "fail" | "warn" };

/** `kit upstream check --json` reduced to what the panel shows. */
export type KitUpstream =
  | { state: "idle" }
  | { state: "unavailable" }
  | { state: "skipped"; reason: string }
  | { state: "ok"; at: number; lines: UpstreamLine[]; current: number }
  | { state: "error"; at: number; reason: string };

/** One image of `kit scan --json`: whether its scanners ran and how many findings they gave. */
export type ImageRun = { image: string; status: string; findings: number };

/** One finding in an image, with its severity and the images it was found in. */
export type ImageFinding = { name: string; severity: string; images: string[] };

/** The image part of `kit scan --json`. `none` means the scan ran no image at all. */
export type KitImages =
  | { state: "idle" }
  | { state: "running"; startedAt: number }
  | { state: "none" }
  | { state: "done"; at: number; runs: ImageRun[]; findings: ImageFinding[] }
  | { state: "error"; at: number; reason: string };

declare module "claude-code" {
  interface PluginState {
    "kit-health": {
      status: KitStatus | null;
      statusError: string | null;
      actions: KitAction[];
      actionsError: string | null;
      isExpanded: boolean;
      busy: string | null;
      isSecurityOpen: boolean;
      secShow: "ran" | "skipped" | null;
      logins: LoginRow[] | null;
      loginsError: string | null;
      isGapsOpen: boolean;
      tick: number;
      security: KitSecurity;
      upstream: KitUpstream;
      isUpstreamOpen: boolean;
      images: KitImages;
      isImagesOpen: boolean;
      isNotesOpen: boolean;
      ranCommand: RanCommand | null;
    };
  }
}
