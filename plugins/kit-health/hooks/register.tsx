import { atom, read, update } from "claude-code";
import type { EngineInterface, On, Register, RenderChildren } from "claude-code";
import type { CheckRow, KitAction, KitSecurity, LoginRow, RanCommand } from "../types";
import {
  ACTION_LIMIT,
  ago,
  bandChips,
  bandNotes,
  type Chip,
  type ChipKey,
  collectGaps,
  commandOf,
  hasFeature,
  REFRESH_MS,
  scoreOf,
  secLabel,
  splitRows,
  UPSTREAM_MS,
} from "./kit";
import {
  act,
  cancelSecurity,
  refresh,
  refreshLogins,
  refreshUpstream,
  runCommand,
  runSecurity,
  scanImages,
  upgradeKit,
} from "./run";

// A thin client: every fact comes from the kit CLI. The mod decides nothing, it
// only draws what `kit statusline`, `kit memory pal` and `kit check` report.
// The parsers live in ./kit, the runs in ./run and the values in ./state; the band is drawn here.
import {
  type Band,
  type UI,
  arrow,
  imagesFold,
  imagesLabel,
  notesFold,
  plural,
  securityRunning,
  severe,
  upstreamLabel,
} from "./view";
export * from "./kit";

const status = atom({ plugin: "kit-health", key: "status" } as const, null);
const statusError = atom({ plugin: "kit-health", key: "statusError" } as const, null);
const actions = atom({ plugin: "kit-health", key: "actions" } as const, []);
const actionsError = atom({ plugin: "kit-health", key: "actionsError" } as const, null);
const isExpanded = atom({ plugin: "kit-health", key: "isExpanded" } as const, false);
const busy = atom({ plugin: "kit-health", key: "busy" } as const, null);
const security = atom({ plugin: "kit-health", key: "security" } as const, { state: "idle" });
const isSecurityOpen = atom({ plugin: "kit-health", key: "isSecurityOpen" } as const, false);
const logins = atom({ plugin: "kit-health", key: "logins" } as const, null);
const loginsError = atom({ plugin: "kit-health", key: "loginsError" } as const, null);
const isGapsOpen = atom({ plugin: "kit-health", key: "isGapsOpen" } as const, false);
const secShow = atom({ plugin: "kit-health", key: "secShow" } as const, null);
const tick = atom({ plugin: "kit-health", key: "tick" } as const, 0);
const upstream = atom({ plugin: "kit-health", key: "upstream" } as const, { state: "idle" });
const isUpstreamOpen = atom({ plugin: "kit-health", key: "isUpstreamOpen" } as const, false);
const images = atom({ plugin: "kit-health", key: "images" } as const, { state: "idle" });
const isImagesOpen = atom({ plugin: "kit-health", key: "isImagesOpen" } as const, false);
const isNotesOpen = atom({ plugin: "kit-health", key: "isNotesOpen" } as const, false);
const ranCommand = atom({ plugin: "kit-health", key: "ranCommand" } as const, null);

export type Fold = "actions" | "gaps" | "security" | "upstream" | "images" | "notes";

/** One fold-out at a time: pressing a chip opens its list and closes whichever other was open (a second press closes it). */
async function toggleFold($: EngineInterface, which: Fold): Promise<void> {
  const wasOpen: Record<Fold, boolean> = {
    actions: await read($, isExpanded),
    gaps: await read($, isGapsOpen),
    security: await read($, isSecurityOpen),
    upstream: await read($, isUpstreamOpen),
    images: await read($, isImagesOpen),
    notes: await read($, isNotesOpen),
  };
  const next = (f: Fold) => which === f && !wasOpen[f];
  await update($, isExpanded, () => next("actions"));
  await update($, isGapsOpen, () => next("gaps"));
  await update($, isSecurityOpen, () => next("security"));
  await update($, isUpstreamOpen, () => next("upstream"));
  await update($, isImagesOpen, () => next("images"));
  await update($, isNotesOpen, () => next("notes"));
}

// The band above the prompt: a header of chips, most urgent first, and one fold-out at a time.

async function readBand($: EngineInterface): Promise<Band> {
  const s = await read($, status);
  const items = await read($, actions);
  const itemsErr = await read($, actionsError);
  const toolLogins: LoginRow[] | null = await read($, logins);
  await read($, tick);
  return {
    s,
    err: await read($, statusError),
    items,
    itemsErr,
    // A full page means kit held items back: the total is the statusline's. So is it without a list.
    actionCount:
      itemsErr === null && items.length < ACTION_LIMIT ? items.length : (s?.pal ?? items.length),
    open: await read($, isExpanded),
    working: await read($, busy),
    sec: await read($, security),
    secOpen: await read($, isSecurityOpen),
    show: await read($, secShow),
    loginErr: await read($, loginsError),
    gapsOpen: await read($, isGapsOpen),
    gaps: collectGaps(s, toolLogins),
    up: await read($, upstream),
    upOpen: await read($, isUpstreamOpen),
    img: await read($, images),
    imgOpen: await read($, isImagesOpen),
    notesOpen: await read($, isNotesOpen),
    ran: await read($, ranCommand),
    now: await $.clock.now(),
  };
}

/** One header chip per key, labelled from the band's state. */
function chipNodes(
  u: UI,
  $: EngineInterface,
  b: Band,
  chips: Chip[],
): Record<ChipKey, RenderChildren> {
  const { Button, Text } = u;
  const levelOf = (key: ChipKey) => chips.find((c) => c.key === key)?.level ?? "warn";
  const fold = (which: Fold) => () => void toggleFold($, which);
  return {
    security: (
      <Button
        key="security"
        label={`${arrow(b.secOpen)} ${secLabel(b.sec, b.now)}`}
        onPress={fold("security")}
      />
    ),
    images: (
      <Button key="images" label={imagesLabel(b, levelOf("images"))} onPress={fold("images")} />
    ),
    upstream: (
      <Button
        key="upstream"
        label={upstreamLabel(b, levelOf("upstream"))}
        onPress={fold("upstream")}
      />
    ),
    gaps: (
      <Button
        key="gaps"
        label={`${arrow(b.gapsOpen)} ⚠ ${plural(b.gaps.length, "gap")}${scoreOf(b.s ?? undefined)}`}
        onPress={fold("gaps")}
      />
    ),
    actions: (
      <Button
        key="actions"
        label={`${arrow(b.open)} ${plural(b.actionCount, "action")}`}
        onPress={fold("actions")}
      />
    ),
    update:
      b.working === "upgrade" ? (
        <Text key="upgrading" dimColor>
          upgrading kit…
        </Text>
      ) : (
        <Button
          key="upgrade"
          label={`↑ ${b.s?.update ?? ""} · Upgrade`}
          onPress={() => void upgradeKit($)}
        />
      ),
  };
}

/** The buttons at the end of the header: notes, the image scan and the security check. */
function headerButtons(u: UI, $: EngineInterface, b: Band, notes: string[]): RenderChildren {
  const { Button, Text } = u;
  const imageScan =
    b.img.state === "running" ? (
      <Text dimColor>scanning images…</Text>
    ) : hasFeature(b.s, "image-scan") ? (
      <Button
        key="scan-images"
        label={b.img.state === "idle" ? "Scan images" : "Rescan images"}
        onPress={() => void scanImages($)}
      />
    ) : null;
  return [
    notes.length > 0 ? (
      <Button
        key="notes"
        label={`${arrow(b.notesOpen)} ⓘ ${notes.length}`}
        onPress={() => void toggleFold($, "notes")}
      />
    ) : null,
    imageScan,
    b.sec.state === "running" ? (
      <Button key="cancel" label="Cancel" onPress={cancelSecurity} />
    ) : (
      <Button key="recheck" label="Check" onPress={() => void runSecurity($)} />
    ),
  ];
}

function header(
  u: UI,
  $: EngineInterface,
  b: Band,
  chips: Chip[],
  notes: string[],
): RenderChildren {
  const { Box, Text } = u;
  const nodes = chipNodes(u, $, b, chips);
  return (
    <Box gap={2} flexWrap="wrap">
      <Box flexShrink={0}>
        <Text bold color="claude">
          kit
        </Text>
      </Box>
      {b.err !== null ? <Text color="warning">⚠ {b.err}</Text> : null}
      {b.s === null && b.err === null ? <Text dimColor>loading…</Text> : null}
      {chips.map((c) => nodes[c.key])}
      {headerButtons(u, $, b, notes)}
    </Box>
  );
}

/** The last command a button ran: running, or its result with a button to dismiss it. */
function ranRow(u: UI, $: EngineInterface, ran: RanCommand | null): RenderChildren {
  if (ran === null) return null;
  const { Box, Button, Text } = u;
  const color = ran.running ? undefined : ran.ok ? "success" : "warning";
  return (
    <Box gap={1} paddingLeft={2}>
      <Text color={color} dimColor={ran.running} wrap="truncate-end">
        {ran.running ? `running ${ran.text}…` : ran.text}
      </Text>
      {ran.running ? null : (
        <Button key="dismiss-run" label="×" onPress={() => update($, ranCommand, () => null)} />
      )}
    </Box>
  );
}

function upstreamFold(u: UI, $: EngineInterface, b: Band): RenderChildren {
  if (!b.upOpen || (b.up.state !== "ok" && b.up.state !== "error")) return null;
  const { Box, Button, Text } = u;
  const up = b.up;
  return (
    <Box flexDirection="column" paddingLeft={2}>
      {up.state === "ok"
        ? up.lines.map((l) => (
            <Text
              key={`up-${l.key}`}
              color={l.level === "fail" ? "error" : "warning"}
              wrap="truncate-end"
            >
              {severe(l.level)} {l.text}
            </Text>
          ))
        : null}
      {up.state === "ok" ? (
        <Text dimColor>{up.current} current</Text>
      ) : (
        <Text color="warning">{up.reason}</Text>
      )}
      <Box>
        <Button
          key="upstream-recheck"
          label="Recheck upstream"
          onPress={() => void refreshUpstream($)}
        />
      </Box>
    </Box>
  );
}

function gapsFold(u: UI, $: EngineInterface, b: Band): RenderChildren {
  if (!b.gapsOpen || (b.gaps.length === 0 && b.loginErr === null)) return null;
  const { Box, Button, Text } = u;
  const score = b.s?.score;
  return (
    <Box flexDirection="column" paddingLeft={2}>
      {score && score.done < score.total ? (
        <Text dimColor>
          setup {score.done}/{score.total}
        </Text>
      ) : null}
      {b.gaps.map((g) => {
        const cmd = g.hint ? commandOf(g.hint, { bare: true }) : null;
        return (
          <Box key={`gap-${g.key}`} gap={1}>
            <Text color="warning" wrap="truncate-end">
              ○ {g.text}
              {g.hint ? ` → ${g.hint}` : ""}
            </Text>
            {cmd ? (
              <Button
                key={`run-gap-${g.key}`}
                label="Run"
                onPress={() => void runCommand($, cmd)}
              />
            ) : null}
          </Box>
        );
      })}
      {b.loginErr !== null ? <Text color="warning">⚠ login check failed: {b.loginErr}</Text> : null}
      <Box>
        <Button key="relogins" label="Recheck logins" onPress={() => void refreshLogins($)} />
      </Box>
    </Box>
  );
}

function attentionRow(u: UI, $: EngineInterface, r: CheckRow): RenderChildren {
  const { Box, Button, Text } = u;
  const cmd = commandOf(r.detail);
  return (
    <Box key={`row-${r.name}`} gap={1}>
      <Text color={r.status === "fail" ? "error" : "warning"} wrap="truncate-end">
        {r.status === "fail" ? "✗" : "⚠"} {r.name}: {r.detail}
      </Text>
      {cmd ? (
        <Button
          key={`run-${r.name}`}
          label={`Run: ${cmd.join(" ")}`}
          onPress={() => void runCommand($, cmd)}
        />
      ) : null}
    </Box>
  );
}

function securityDone(
  u: UI,
  $: EngineInterface,
  b: Band,
  sec: Extract<KitSecurity, { state: "pass" | "fail" }>,
): RenderChildren {
  const { Box, Button, Text } = u;
  const { attention, ran, skipped } = splitRows(sec.rows);
  const toggle = (v: "ran" | "skipped") => () =>
    update($, secShow, (cur) => (cur === v ? null : v));
  return (
    <Box flexDirection="column">
      <Box gap={2}>
        <Text dimColor>last run {ago(sec.at, b.now)}</Text>
        <Button
          key="show-ran"
          label={`${arrow(b.show === "ran")} ✓ ${ran.length} ran`}
          onPress={toggle("ran")}
        />
        <Button
          key="show-skipped"
          label={`${arrow(b.show === "skipped")} − ${skipped.length} skipped`}
          onPress={toggle("skipped")}
        />
      </Box>
      {attention.map((r) => attentionRow(u, $, r))}
      {b.show === "ran"
        ? ran.map((r) => (
            <Text key={`ran-${r.name}`} color="success" wrap="truncate-end">
              ✓ {r.name}: {r.detail}
            </Text>
          ))
        : null}
      {b.show === "skipped"
        ? skipped.map((r) => (
            <Text key={`skip-${r.name}`} dimColor wrap="truncate-end">
              − {r.name}: {r.detail}
            </Text>
          ))
        : null}
    </Box>
  );
}

function securityFold(u: UI, $: EngineInterface, b: Band): RenderChildren {
  const sec = b.sec;
  if (!b.secOpen || sec.state === "idle") return null;
  const { Box, Text } = u;
  return (
    <Box flexDirection="column" paddingLeft={2}>
      {sec.state === "running" ? securityRunning(u, sec, b.now) : null}
      {sec.state === "pass" || sec.state === "fail" ? securityDone(u, $, b, sec) : null}
      {sec.state === "error" ? <Text color="warning">{sec.reason}</Text> : null}
    </Box>
  );
}

function actionButtons(u: UI, $: EngineInterface, item: KitAction): RenderChildren {
  const { Box, Button } = u;
  const cmd = commandOf(`${item.title} ${item.detail ?? ""}`);
  return (
    <Box gap={1}>
      <Button
        key={`done-${item.id}`}
        label="Done"
        onPress={() => void act($, ["done", item.id], item.id)}
      />
      <Button
        key={`snooze-${item.id}`}
        label="Snooze 7d"
        onPress={() => void act($, ["snooze", item.id, "7"], item.id)}
      />
      {cmd ? (
        <Button
          key={`run-${item.id}`}
          label={`Run: ${cmd.join(" ")}`}
          onPress={() => void runCommand($, cmd)}
        />
      ) : null}
    </Box>
  );
}

function actionsFold(u: UI, $: EngineInterface, b: Band): RenderChildren {
  if (!b.open) return null;
  const { Box, Text } = u;
  return [
    b.itemsErr !== null ? (
      <Box key="actions-error" paddingLeft={2}>
        <Text color="warning">{`${b.itemsErr}. Run: kit memory pal list`}</Text>
      </Box>
    ) : null,
    ...b.items.map((item) => (
      <Box key={`row-${item.id}`} gap={1} paddingLeft={2}>
        {b.working === item.id ? <Text dimColor>working…</Text> : actionButtons(u, $, item)}
        <Text wrap="truncate-end" color={item.kind === "finding" ? "warning" : "text"}>
          {item.title}
        </Text>
      </Box>
    )),
  ];
}

/** The band above the prompt; nothing until kit has answered once. */
function registerBand(on: On): void {
  on("ui.render", { component: "AbovePrompt" }, async ($, e, next) => {
    if (e.props.hasSurvey) return next(e);
    const b = await readBand($);
    if (b.s === null && b.err === null && b.sec.state === "idle") return next(e);
    const u: UI = $.ui.resolve(e);
    const chips = bandChips({
      sec: b.sec,
      up: b.up,
      img: b.img,
      gaps: b.gaps.length,
      actions: b.actionCount,
      update: Boolean(b.s?.update),
    });
    const notes = bandNotes({ sec: b.sec, up: b.up, img: b.img });
    const { Box } = u;
    return (
      <Box flexDirection="column">
        {header(u, $, b, chips, notes)}
        {ranRow(u, $, b.ran)}
        {notesFold(u, b, notes)}
        {upstreamFold(u, $, b)}
        {imagesFold(u, b)}
        {gapsFold(u, $, b)}
        {securityFold(u, $, b)}
        {actionsFold(u, $, b)}
      </Box>
    );
  });
}

export const register: Register = (on) => {
  let edited = false;

  on("session.start", async ($, e, next) => {
    // A reload kills the run but not the stored state: never resume a dead "running".
    if ((await read($, security)).state === "running") {
      await update($, security, () => ({ state: "idle" }));
    }
    $.clock.after(0, () => void refresh($));
    // Login probes reach out to the services' CLIs: at start and on request, never on the minute.
    $.clock.after(0, () => void refreshLogins($));
    $.clock.every(REFRESH_MS, () => void refresh($));
    // Upstream versions go over the network: once at start and a few times a day, never on the minute.
    $.clock.after(0, () => void refreshUpstream($));
    $.clock.every(UPSTREAM_MS, () => void refreshUpstream($));
    return next(e);
  });

  // Observes only: a failure here must never refuse the edit, so .catch replays next.
  const note = (ran: { deny?: unknown; isError?: boolean }) => {
    if (ran.deny === undefined && ran.isError !== true) edited = true;
  };
  on("tool.call", { tool: "Edit" }, async ($, e, next) => {
    const ran = await next(e);
    note(ran);
    return ran;
  }).catch(($, e, next) => next(e));
  on("tool.call", { tool: "Write" }, async ($, e, next) => {
    const ran = await next(e);
    note(ran);
    return ran;
  }).catch(($, e, next) => next(e));
  on("tool.call", { tool: "NotebookEdit" }, async ($, e, next) => {
    const ran = await next(e);
    note(ran);
    return ran;
  }).catch(($, e, next) => next(e));

  on("turn.complete", async ($, e, next) => {
    if (edited) {
      edited = false;
      // Outside this dispatch: a security check can take minutes.
      $.clock.after(0, () => void runSecurity($));
    }
    return next(e);
  });

  registerBand(on);
};
