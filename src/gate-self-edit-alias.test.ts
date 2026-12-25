/**
 * A protected file under another name (kit-research smenos-vs-kit): a write through a symbolic link,
 * a hard link or a linked folder took kit's hooks out, because the gate compared paths.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  linkSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { approvalWriteRefusal } from "./gate-self-edit-approvals.js";
import { approvalCommandRefusal } from "./gate-self-edit-approvals-shell.js";
import { protectedPath } from "./gate-self-edit-alias.js";
import { gateSettingsCommandRefusal, gateSettingsWriteRefusal } from "./gate-self-edit.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const GATED = JSON.stringify({
  hooks: {
    PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "kit gate-bash" }] }],
  },
});

// Creating a symbolic link needs a privilege on Windows, so those cases run on POSIX only.
const symlinks = process.platform !== "win32";

describe("a protected file under another name", () => {
  let base = "";
  let repo = "";
  let home = "";
  const write = (file: string, content = "{}") =>
    gateSettingsWriteRefusal({ tool_input: { file_path: file, content } }, repo, home);
  const shell = (command: string) => gateSettingsCommandRefusal(command, repo, home);

  before(() => {
    base = realpathSync(mkdtempSync(join(tmpdir(), "kit-alias-")));
    repo = join(base, "repo");
    home = join(base, "home");
    for (const d of [".git", ".claude/hooks", "docs"])
      mkdirSync(join(repo, d), { recursive: true });
    mkdirSync(join(home, ".claude"), { recursive: true });
    mkdirSync(join(home, "dotfiles"));
    writeFileSync(join(repo, ".claude/settings.json"), GATED);
    writeFileSync(join(repo, ".claude/approvals.yml"), "rules: []\n");
    writeFileSync(join(repo, "a.txt"), "x\n");
    writeFileSync(join(home, "dotfiles/settings.json"), GATED);
    linkSync(join(repo, ".claude/settings.json"), join(repo, "hard.json"));
    linkSync(join(repo, ".claude/approvals.yml"), join(repo, "hard.yml"));
    linkSync(join(repo, "a.txt"), join(repo, "b.txt"));
    if (!symlinks) return;
    symlinkSync(join(repo, ".claude/settings.json"), join(repo, "soft.json"));
    symlinkSync(join(repo, ".claude"), join(repo, "linked"));
    symlinkSync(join(home, "dotfiles/settings.json"), join(home, ".claude/settings.json"));
  });
  after(() => rmTemp(base));

  it("refuses a write and a shell command through a hard link", () => {
    assert.match(write("hard.json") ?? "", /remove or change kit's gate hooks/);
    for (const c of ["echo x > hard.json", "sed -i s/a/b/ hard.json", 'echo x > "$PWD/hard.json"'])
      assert.match(shell(c) ?? "", /settings file/, c);
    assert.match(approvalWriteRefusal("hard.yml", repo) ?? "", /who must approve/);
  });

  it("refuses the same through a symbolic link and a linked folder", { skip: !symlinks }, () => {
    for (const f of ["soft.json", "linked/settings.json"]) assert.ok(write(f), f);
    assert.match(write("linked/hooks/new.sh", "x") ?? "", /\.claude\/hooks/);
    for (const c of [
      "echo x > soft.json",
      "tee linked/settings.local.json",
      "rm linked/hooks/n.sh",
    ])
      assert.ok(shell(c), c);
  });

  it("guards a dotfiles copy that ~/.claude/settings.json links to", { skip: !symlinks }, () => {
    const file = join(home, "dotfiles/settings.json");
    assert.match(write(file) ?? "", /remove or change kit's gate hooks/);
    assert.equal(write(file, GATED), null);
  });

  it("refuses a link made and written in one command", () => {
    assert.ok(shell("ln -s .claude c && echo x > c/settings.json"));
    assert.ok(approvalCommandRefusal("ln .claude/approvals.yml n.yml && echo x > n.yml", repo));
  });

  it("lets reads, and links between other files, pass", () => {
    const pass = ["cat hard.json", "cat hard.json > a.txt", "echo x > b.txt", "ln a.txt c.txt"];
    for (const c of [...pass, "ln -s docs d && echo x > d/a.md"]) assert.equal(shell(c), null, c);
    assert.equal(write("b.txt"), null);
    assert.equal(approvalWriteRefusal("b.txt", repo), null);
    const plain = join(repo, "a.txt");
    assert.equal(protectedPath(plain, [{ path: join(repo, "gone.json"), name: "gone" }]), plain);
  });
});
