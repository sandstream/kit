/**
 * kit-research open-items-2026-11-25 #2 and `claude-red-vs-kit` (decision-sweep-2026-12-04 1.3):
 * `git clone`, `cp -r`, `mv` and `rsync` into a skills folder passed `gate-bash` with exit 0, while
 * `npx skills add` was triaged. Each now needs a fresh `kit triage skill <source>` receipt.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { decideBashGate } from "./install-gate.js";
import { readSkillDir, skillDigest } from "./skill-triage-binding.js";

let root: string;
let home: string;
let cwd: string;
let codexHome: string;
const saved = {
  HOME: process.env.HOME,
  USERPROFILE: process.env.USERPROFILE,
  CODEX_HOME: process.env.CODEX_HOME,
};

before(() => {
  root = mkdtempSync(join(tmpdir(), "kit-skill-dirs-"));
  home = join(root, "home");
  cwd = join(root, "proj");
  codexHome = join(root, "codex-home");
  mkdirSync(join(home, ".claude", "skills"), { recursive: true });
  mkdirSync(join(cwd, "my-skill"), { recursive: true });
  writeFileSync(join(cwd, "my-skill", "SKILL.md"), "---\nname: my-skill\n---\nHello\n");
  // The gate reads the user's home and CODEX_HOME from the process, as `kit gate-bash` does.
  Object.assign(process.env, { HOME: home, USERPROFILE: home, CODEX_HOME: codexHome });
});
after(() => {
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  rmSync(root, { recursive: true, force: true });
});

/** The gate's refusal for `command` run in the project, or null when it passes. */
async function refused(command: string): Promise<string | null> {
  const verdict = await decideBashGate(
    command,
    {
      runTriage: async (type, target) => {
        throw new Error(`no registry in this test: ${type} ${target}`);
      },
    },
    cwd,
  );
  return verdict.block ? verdict.reason : null;
}

function receipt(target: string, extra: Record<string, unknown> = {}, at = new Date()) {
  const entry = { timestamp: at.toISOString(), type: "skill", target, ...extra };
  appendFileSync(join(cwd, ".kit-triage.jsonl"), `${JSON.stringify(entry)}\n`);
}
const clearReceipts = () => rmSync(join(cwd, ".kit-triage.jsonl"), { force: true });

const REPO = "https://github.com/owner/pack";

/** One destination per harness folder kit names, user-level and project-local. */
const INTO_SKILL_FOLDERS = [
  `git clone ${REPO} ~/.claude/skills/pack`,
  `git clone ${REPO} ~/.agents/skills/pack`,
  `git clone ${REPO} ~/.codex/skills/pack`,
  `git clone --depth 1 ${REPO} $CODEX_HOME/skills/pack`,
  `git clone ${REPO} \${HOME}/.cursor/skills/pack`,
  `git clone ${REPO} ~/.gemini/skills/pack`,
  `git clone ${REPO} ~/.opencode/skills/pack`,
  `git clone ${REPO} ~/.config/opencode/skills/pack`,
  `git clone ${REPO} ~/.copilot/skills/pack`,
  `git clone ${REPO} .github/skills/pack`,
  `git clone ${REPO} ./.grok/skills/pack`,
  `git clone -b main ${REPO} .claude/skills/pack`,
  `cd ~/.claude/skills && git clone ${REPO}`,
  `git -C ~/.claude/skills clone ${REPO}`,
  `cp -r my-skill .claude/skills/`,
  `cp -rf my-skill ~/.claude/skills/my-skill`,
  `cp -t .agents/skills -r my-skill`,
  `mv my-skill ./.claude/skills/my-skill`,
  `rsync -a --exclude .git my-skill/ ~/.claude/skills/my-skill/`,
  `cp -r my-skill ~/.Claude/Skills/x`,
  `sudo cp -r my-skill ~/.claude/skills/`,
  `sh -c 'cp -r my-skill ~/.claude/skills/'`,
  `echo ok && mv my-skill nested/.claude/skills/my-skill`,
];

describe("gate-bash: a clone or copy into a skills folder is an install", () => {
  for (const command of INTO_SKILL_FOLDERS) {
    it(`refuses without a receipt: ${command}`, async () => {
      assert.match((await refused(command)) ?? "", /^skill install: .*kit triage skill/, command);
    });
  }

  it("refuses a path through a symlink into a skills folder (realpath)", async (t) => {
    if (process.platform === "win32") return t.skip("symlinks need privileges on Windows");
    symlinkSync(join(home, ".claude", "skills"), join(cwd, "linked"));
    t.after(() => rmSync(join(cwd, "linked"), { force: true }));
    assert.match((await refused("cp -r my-skill linked/my-skill")) ?? "", /^skill install:/);
  });

  it("refuses when the destination or a source cannot be resolved (fail-closed)", async () => {
    for (const command of [
      "cp -r my-skill $KIT_UNSET_DIR/x",
      'cp -r my-skill "$(pwd)/out"',
      "cd $KIT_UNSET_DIR && git clone https://github.com/owner/pack",
    ]) {
      assert.match((await refused(command)) ?? "", /cannot resolve where/, command);
    }
    assert.match((await refused("cp -r src/* ~/.claude/skills/")) ?? "", /cannot be resolved/);
  });

  it("passes a destination outside every skills folder, and a move between skills folders", async () => {
    for (const command of [
      "cp -r my-skill ./out",
      `git clone ${REPO} vendor/pack`,
      `git clone ${REPO}`,
      "mv ~/.claude/skills/a ~/.claude/skills/b",
      "cp a.txt b.txt",
      "rsync -a my-skill/ host:.claude/skills/my-skill/",
      "cp -r my-skill ~/skills-notes",
      'git commit -m "cp -r my-skill ~/.claude/skills/"',
    ]) {
      assert.equal(await refused(command), null, command);
    }
  });

  it("expands known shell variables in destinations before refusing computed sources", async () => {
    const out = process.platform === "win32" ? "/tmp/kit-out" : join(root, "out");
    for (const command of [
      `S=${out}; cp "$(ls -t my-skill | head -1)" $S/x.png`,
      `S=${out}; cp -r my-skill "$S/copy"`,
      "for f in a.png b.png; do cp $f /tmp/$f; done",
    ]) {
      assert.equal(await refused(command), null, command);
    }
    for (const command of [
      "S=~/.claude; cp -r my-skill $S/skills/x",
      "S=~/.claude/skills; cp -r my-skill $S/x",
      "for f in a.png ~/.claude/skills/x; do cp my-skill $f; done",
      "for f in a.png ../.claude/skills/x; do cp my-skill /tmp/$f; done",
      "for f in a.png b.png; do f=~/.claude/skills/x; cp my-skill /tmp/$f; done",
      "S=/tmp; cp -r my-skill $S/../.claude/skills/x",
      "S=$(cat p); cp -r my-skill $S/x",
      "cp -r my-skill /tmp/$KIT_UNSET_DIR",
    ]) {
      assert.match((await refused(command)) ?? "", /^skill install:/, command);
    }
  });
});

describe("gate-bash: a fresh `kit triage skill` receipt lets the install through", () => {
  it("passes with a fresh receipt for the repository, in either spelling", async () => {
    try {
      receipt("owner/pack");
      assert.equal(await refused(`git clone ${REPO}.git ~/.claude/skills/pack`), null);
      assert.equal(await refused(`git clone git@github.com:owner/pack.git .claude/skills/x`), null);
      assert.match(
        (await refused(`git clone https://github.com/owner/other ~/.claude/skills/o`)) ?? "",
        /has no fresh receipt/,
      );
    } finally {
      clearReceipts();
    }
  });

  it("binds a local source's receipt to its files, and to the 7-day window", async () => {
    try {
      const digest = skillDigest(readSkillDir(join(cwd, "my-skill"))!);
      receipt("my-skill", { contentDigest: digest }, new Date(Date.now() - 8 * 86_400_000));
      assert.match(
        (await refused("cp -r my-skill ~/.claude/skills/")) ?? "",
        /has no fresh receipt/,
      );
      receipt("my-skill", { contentDigest: digest });
      assert.equal(await refused("cp -r my-skill ~/.claude/skills/"), null);
      assert.equal(await refused("cp -r ./my-skill/ .claude/skills/my-skill"), null);
      writeFileSync(join(cwd, "my-skill", "SKILL.md"), "---\nname: my-skill\n---\nChanged\n");
      assert.match(
        (await refused("cp -r my-skill ~/.claude/skills/")) ?? "",
        /changed since its triage/,
      );
    } finally {
      writeFileSync(join(cwd, "my-skill", "SKILL.md"), "---\nname: my-skill\n---\nHello\n");
      clearReceipts();
    }
  });

  it("refuses before any registry triage and names the triage to run", async () => {
    const reason = await refused("cp -r my-skill .claude/skills/");
    assert.match(
      reason ?? "",
      /^skill install: .* into .*skills.*Run `kit triage skill my-skill` first/,
    );
  });
});

// Claude Code and Codex both route their Bash tool to `kit gate-bash` with these payloads.
const PAYLOADS: Record<string, (command: string) => unknown> = {
  "Claude Code": (command) => ({ tool_name: "Bash", tool_input: { command } }),
  Codex: (command) => ({
    hook_event_name: "PreToolUse",
    tool_name: "Bash",
    tool_input: { command },
  }),
};

describe("kit gate-bash: skills-folder installs through the compiled CLI, per harness", () => {
  const cli = fileURLToPath(new URL("./cli.js", import.meta.url));
  const gate = (payload: unknown) =>
    spawnSync(process.execPath, [cli, "gate-bash"], {
      cwd,
      input: JSON.stringify(payload),
      encoding: "utf-8",
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        CODEX_HOME: codexHome,
        KIT_HIDE_HOOK_SKIP_BANNER: "1",
        KIT_AUDIT_ANCHOR: "0",
        KIT_NO_UPDATE_CHECK: "1",
        KIT_NON_INTERACTIVE: "1",
      },
      timeout: 60_000,
    });

  for (const [harness, payload] of Object.entries(PAYLOADS)) {
    it(`${harness}: exit 2 on a copy into ~/.claude/skills, exit 0 elsewhere`, () => {
      // gate-self-edit refuses any agent write into a skill folder it names, before this gate.
      const r = gate(payload("cp -r my-skill ~/.claude/skills/"));
      assert.equal(r.status, 2, r.stdout + r.stderr);
      assert.match(r.stderr, /subagent or skill folder/);
      const codex = gate(payload(`git clone ${REPO} $CODEX_HOME/skills/pack`));
      assert.equal(codex.status, 2, codex.stdout + codex.stderr);
      assert.match(codex.stderr, /skill install: /);
      const elsewhere = gate(payload("cp -r my-skill ./out"));
      assert.equal(elsewhere.status, 0, elsewhere.stdout + elsewhere.stderr);
    });
  }
});
