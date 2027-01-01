/** The a11y scan reads whole tags: across lines, past arrow functions, and not what it cannot know. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkDesign } from "./check-design.js";
import { hasAttribute, openTags } from "./design-tags.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** The rules `kit design` reports for one component file, as `line:rule`. */
async function found(name: string, source: string): Promise<string[]> {
  const cwd = mkdtempSync(join(tmpdir(), "kit-design-tags-"));
  try {
    mkdirSync(join(cwd, "src"));
    writeFileSync(join(cwd, "src", name), source);
    const a11y = (await checkDesign({ cwd })).find((r) => r.name.startsWith("a11y"))!;
    return (a11y.files ?? []).map((f) => /:(\d+) \[([\w-]+)\]/.exec(f)!.slice(1).join(":"));
  } finally {
    rmTemp(cwd);
  }
}

describe("kit design reads whole tags", () => {
  it("finds omissions in tags broken over several lines", async () => {
    const source = [
      "<img",
      '  src="/hero.png"',
      "/>",
      "<input",
      "  onChange={(e) => save(e)}",
      "/>",
      "<button",
      "  onClick={close}",
      "></button>",
      "<a",
      "  onClick={go}",
      ">Go</a>",
    ].join("\n");
    const rules = ["1:img-alt", "4:input-no-label", "7:button-empty", "10:anchor-no-href"];
    assert.deepEqual(await found("Multi.tsx", source), rules);
  });

  it("sees an attribute that comes after an arrow function or a quoted >", async () => {
    const source = [
      '<input onChange={(e) => save(e)} aria-label="Email" />',
      '<img onError={() => retry()} alt="Hero" />',
      '<a title="a > b" href="/x">Go</a>',
      "<button onClick={() => close()}>Close</button>",
    ].join("\n");
    assert.deepEqual(await found("Arrow.tsx", source), []);
  });

  it("does not take an attribute name inside a value for the attribute", async () => {
    const source = '<img title="alt=x" src={f({ alt: 1 })} />\n<img data-alt="x" />';
    assert.deepEqual(await found("Names.tsx", source), ["1:img-alt", "2:img-alt"]);
  });

  it("does not judge a tag that takes its attributes from elsewhere", async () => {
    const source = "<input\n  type={type}\n  {...props}\n/>\n<button {...props} />";
    assert.deepEqual(await found("Input.tsx", source), []);
    assert.deepEqual(await found("Input.vue", '<input v-bind="attrs">'), []);
  });

  it("accepts a label element around the field, or one that names its id", async () => {
    const source = [
      "<label>Name <input name='n' /></label>",
      '<label htmlFor="mail">Mail</label><input id="mail" />',
      "<label htmlFor={id}>Id</label><input id={id} />",
      '<label htmlFor="other">Other</label><input id="alone" />',
    ].join("\n");
    assert.deepEqual(await found("Labels.tsx", source), ["4:input-no-label"]);
  });

  it("reads Vue's bound names and Astro's shorthand", async () => {
    assert.deepEqual(await found("A.vue", '<img :alt="a"><a v-bind:href="b">x</a>'), []);
    assert.deepEqual(await found("A.astro", "<img {src} {alt} />"), []);
  });
});

describe("openTags", () => {
  it("still returns a tag whose quotes do not balance, ending at the first >", () => {
    const [tag] = openTags(`<img src="/a.png>\ntext`, ["img"]);
    assert.equal(tag?.end, `<img src="/a.png>`.length);
    assert.equal(hasAttribute(tag!, "alt"), false);
  });

  it("does not take a longer name for a shorter one", () => {
    assert.deepEqual(openTags("<article></article><abbr>", ["a"]), []);
  });
});
