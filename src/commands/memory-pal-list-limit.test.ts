import { it } from "node:test";
import assert from "node:assert/strict";
import { planCliFixture } from "./memory-plan-fixture.test-support.js";

it("pal list --limit prints the first items by priority and states the total", (t) => {
  const { run } = planCliFixture(t);
  for (const title of ["first item", "second item", "third item"]) {
    const added = run(["pal", "add", title]);
    assert.equal(added.status, 0, added.stderr);
  }
  const json = run(["pal", "list", "--json", "--limit", "2"]);
  assert.equal(json.status, 0, json.stderr);
  const items = JSON.parse(json.stdout) as { title: string }[];
  // Three manual items filed in the same second share a group, a folder and an age: the id decides.
  assert.equal(items.length, 2);

  const text = run(["pal", "list", "--limit", "2"]);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /3\S* open action item\(s\), the first 2 by priority:/);
  assert.equal(text.stdout.match(/ item \[/g)?.length, 2, "two items are printed");

  const all = run(["pal", "list", "--json"]);
  assert.equal((JSON.parse(all.stdout) as unknown[]).length, 3, "no --limit lists every item");
});

it("pal list refuses a --limit that is not a whole number of at least 1", (t) => {
  const { run } = planCliFixture(t);
  for (const bad of ["0", "-1", "two", "1.5"]) {
    const result = run(["pal", "list", "--limit", bad]);
    assert.notEqual(result.status, 0, `--limit ${bad} must fail`);
    assert.match(result.stderr, /Invalid --limit/);
  }
});
