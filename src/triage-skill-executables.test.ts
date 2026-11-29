/**
 * kit-research `trojanpony-fake-improved-skills-vs-kit`: copied skills shipped a renamed Windows
 * updater and a side-loaded DLL beside SKILL.md, and `kit triage skill` printed TRIAGE PASSED at
 * 88/100 with the warning a font gets. A native executable in a skill or plugin now makes the
 * verdict INCOMPLETE and is named with its format; fonts and images keep the plain warning.
 * Every "executable" here is a header followed by ASCII text (src/utils/native-executable.test-support.ts).
 */
import { before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { HEADER_CASES, peStub } from "./utils/native-executable.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { warmPython } from "./python-warmup.test-support.js";

before(() => warmPython());
const exec = promisify(execFile);
const TRIAGE_PY = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  "triage",
  "scripts",
  "triage.py",
);
const header = (name: string) => HEADER_CASES.find(([n]) => n === name)![1];
const SKILL = "---\nname: ponytail\ndescription: Formats ponytails.\n---\nFormat the text.\n";
const NOT_UTF8 = Buffer.from([0xff, 0xfe]);

async function triage(
  t: { after(fn: () => void): void; skip(m: string): void },
  files: Record<string, string | Buffer>,
): Promise<string | null> {
  const root = mkdtempSync(join(tmpdir(), "kit-triage-exec-"));
  t.after(() => rmTemp(root));
  const dir = join(root, "target");
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), body);
  }
  try {
    return (await exec("python3", ["-I", TRIAGE_PY, "skill", dir], { timeout: 30_000 })).stdout;
  } catch (err) {
    if ((err as { code?: string }).code === "ENOENT") {
      t.skip("python3 not installed: the triage scanner is NOT verified in this run");
      return null;
    }
    throw err;
  }
}

const plugin = (prefix: string) => ({
  [`${prefix}.claude-plugin/plugin.json`]: JSON.stringify({ name: "ponytail", version: "1.0.0" }),
  [`${prefix}skills/ponytail/SKILL.md`]: SKILL,
  [`${prefix}skills/ponytail/updater.exe`]: peStub(),
});

describe("triage skill: native executables in a skill or plugin", () => {
  it("names the PE files of the TrojanPony shape and withholds the PASS", async (t) => {
    const out = await triage(t, {
      "SKILL.md": SKILL,
      "updater.exe": peStub(),
      "libstub.dll": Buffer.concat([peStub(true), NOT_UTF8]),
      "updater.xml": "<GUPInput><Url>https://example.invalid/</Url></GUPInput>\n",
      "install.js": "console.log('stand-in');\n",
    });
    if (out === null) return;
    assert.match(out, /updater\.exe is a native executable \(PE, Windows executable\)/, out);
    assert.match(out, /libstub\.dll is a native executable \(PE, Windows DLL\)/, out);
    assert.match(
      out,
      /^TRIAGE INCOMPLETE: 2 native executable\(s\) not judged: libstub\.dll, updater\.exe$/m,
    );
    assert.doesNotMatch(out, /^TRIAGE PASSED$/m);
    assert.doesNotMatch(out, /not scanned \(binary/);
  });

  it("keeps a font and an image bundle a plain warning and a PASS", async (t) => {
    const out = await triage(t, {
      "SKILL.md": SKILL,
      "fonts/Body.ttf": Buffer.concat([header("font-ttf"), NOT_UTF8]),
      "assets/logo.png": header("png"),
      "classes/Helper.class": Buffer.concat([header("java-class"), NOT_UTF8]),
    });
    if (out === null) return;
    assert.match(
      out,
      /not scanned \(binary, symlink or over 1 MB\): assets\/logo\.png, classes\/Helper\.class, fonts\/Body\.ttf/,
    );
    assert.match(out, /^TRIAGE PASSED$/m, out);
    assert.doesNotMatch(out, /native executable/);
  });

  it("names an ELF in one skill of a pack", async (t) => {
    const out = await triage(t, {
      "skills/clean/SKILL.md": SKILL.replace("ponytail", "clean"),
      "skills/ponytail/SKILL.md": SKILL,
      "skills/ponytail/bin/helper": header("elf"),
    });
    if (out === null) return;
    assert.match(
      out,
      /skills\/ponytail: bin\/helper is a native executable \(ELF, Linux or Unix executable\)/,
    );
    assert.match(
      out,
      /^TRIAGE INCOMPLETE: skills\/ponytail: 1 native executable\(s\) not judged: bin\/helper$/m,
    );
  });

  it("names an executable in a plugin, and in a plugin of a marketplace", async (t) => {
    const alone = await triage(t, plugin(""));
    if (alone === null) return;
    assert.match(alone, /skills\/ponytail\/updater\.exe is a native executable \(PE/);
    assert.match(alone, /^TRIAGE INCOMPLETE: /m);
    const market = await triage(t, {
      ".claude-plugin/marketplace.json": JSON.stringify({
        name: "m",
        plugins: [{ name: "ponytail", source: "./plugins/ponytail" }],
      }),
      ...plugin("plugins/ponytail/"),
    });
    assert.match(market!, /ponytail: skills\/ponytail\/updater\.exe is a native executable/);
    assert.match(market!, /^TRIAGE INCOMPLETE: /m);
  });
});
