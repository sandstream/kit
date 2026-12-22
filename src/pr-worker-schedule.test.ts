import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  cronEntry,
  editCrontab,
  schedulePlan,
  systemdWord,
  windowsWord,
  type Entry,
} from "./pr-worker-schedule.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const entry = (dir: string): Entry => ({
  id: "kit-0a1b2c3d-codex",
  command: ["/opt/no de/node", "/opt/k&t/cli.js", "pr-worker", "run", "kit-0a1b2c3d-codex"],
  dir,
  home: dir,
  uid: 501,
});

describe("pr-worker schedule entries", () => {
  it("launchd: every 300 seconds, in the user's domain, no log of its own", () => {
    const plan = schedulePlan("launchd", entry("/h"));
    const plist = plan.files[0]!.content;
    assert.match(plan.files[0]!.path, /LaunchAgents.com\.sandstream\.kit-pr-worker\./);
    assert.match(plist, /<key>StartInterval<\/key>\s*<integer>300<\/integer>/);
    assert.match(plist, /<string>\/opt\/k&amp;t\/cli\.js<\/string>\s*<string>pr-worker</);
    assert.deepEqual(plan.start.at(-1)!.args.slice(0, 2), ["bootstrap", "gui/501"]);
  });

  it("launchd: macOS itself accepts the plist", (t) => {
    if (process.platform !== "darwin") return t.skip("plutil exists on macOS only");
    const input = schedulePlan("launchd", entry("/h")).files[0]!.content;
    execFileSync("plutil", ["-lint", "-"], { input });
  });

  it("systemd: a timer and a oneshot service, with systemd's own expansions switched off", () => {
    const [service, timer] = schedulePlan("systemd", entry("/h")).files;
    assert.match(service!.content, /Type=oneshot\nExecStart="\/opt\/no de\/node" /);
    assert.match(timer!.content, /OnCalendar=\*:0\/5\n/);
    assert.equal(systemdWord('/a "b"\\c %h $X'), '"/a \\"b\\"\\\\c %%h $$X"');
  });

  it("Task Scheduler: one instance, on battery too, words quoted as Windows splits them", () => {
    const file = schedulePlan("schtasks", entry("/h")).files[0]!;
    assert.equal(file.encoding, "utf16le");
    assert.match(file.content, /<Interval>PT5M<.*[\s\S]*<MultipleInstancesPolicy>IgnoreNew</);
    assert.match(file.content, /<Command>\/opt\/no de\/node<\/Command>/);
    assert.equal(windowsWord('C:\\a b\\"c\\'), '"C:\\a b\\\\\\"c\\\\"');
  });

  it("Task Scheduler: Windows itself accepts the task (CI only, removed again)", (t) => {
    if (process.platform !== "win32" || process.env.GITHUB_ACTIONS !== "true")
      return t.skip("registers a task: only on a disposable Windows runner");
    const dir = mkdtempSync(join(tmpdir(), "kit-task-"));
    const own = { ...entry(dir), id: `citest-${process.pid}-codex` };
    const plan = schedulePlan("schtasks", { ...own, command: [process.execPath, "--version"] });
    const run = (s: { file: string; args: string[] }) => execFileSync(s.file, s.args);
    writeFileSync(plan.files[0]!.path, plan.files[0]!.content, "utf16le");
    t.after(() => rmTemp(dir));
    run(plan.start[0]!);
    run(plan.query);
    run(plan.stop.at(-1)!);
    assert.throws(() => run(plan.query));
  });

  it("cron: replaces and removes only its own line, and escapes %", () => {
    const mine = cronEntry({ id: "a-1-codex", command: ["/n", "/it's 5%/cli.js"] });
    assert.equal(
      mine,
      `*/5 * * * * '/n' '/it'\\''s 5\\%/cli.js' >/dev/null 2>&1 # kit-pr-worker a-1-codex`,
    );
    const others = "MAILTO=me\n0 1 * * * backup # kit-pr-worker b-2-codex\n";
    const once = editCrontab(others, "a-1-codex", mine);
    assert.equal(editCrontab(once, "a-1-codex", mine), once);
    assert.equal(editCrontab(once, "a-1-codex", null), others);
    assert.throws(() => schedulePlan("cron", { ...entry("/h"), command: ["/a\n* * * * * x"] }));
  });
});
