/**
 * kit-research `claude-code-best-practices-rethink-vs-kit`: Anthropic's guide warns that
 * `Bash(git push *)` "also matches `git push --force`". `kit agent-audit` listed `Bash(git push *)`
 * and `Bash(gh api *)` as `[narrow]`, and `grantClass` gave `narrow` to `Bash(npm publish *)`,
 * though each sends the repository, a package or arbitrary request data off the machine.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { grantClass, legsOf } from "./agent-trifecta.js";
import { uploadLegs } from "./agent-trifecta-uploads.js";

describe("agent trifecta: commands that send data off the machine", () => {
  it("counts a push or a publish as a way out", () => {
    for (const grant of [
      "Bash(git push *)",
      "Bash(git push:*)",
      "Bash(git push origin feature)",
      "Bash(npm publish *)",
      "Bash(pnpm publish:*)",
      "Bash(yarn npm publish *)",
      "Bash(cargo publish *)",
      "Bash(twine upload *)",
      "Bash(docker push *)",
    ]) {
      assert.deepEqual(legsOf([grant]).egress, [grant], grant);
      assert.notEqual(grantClass([grant]), "narrow", grant);
    }
  });

  it("counts a wildcard gh grant as untrusted input and a way out", () => {
    for (const grant of ["Bash(gh api *)", "Bash(gh:*)", "Bash(gh *)", "Bash(gh gist create *)"]) {
      const legs = legsOf([grant]);
      assert.deepEqual(legs.egress, [grant], grant);
      assert.deepEqual(legs.vector, [grant], grant);
    }
  });

  it("keeps read-only and local git commands narrow", () => {
    for (const grant of [
      "Bash(git status)",
      "Bash(git log *)",
      "Bash(git diff *)",
      "Bash(git commit *)",
      "Bash(npm test *)",
      "Bash(gh pr view 12)",
    ]) {
      assert.equal(grantClass([grant]), "narrow", grant);
    }
  });

  it("reads the words, not the colon form", () => {
    assert.deepEqual(uploadLegs("git push:*"), { vector: false, egress: true });
    assert.deepEqual(uploadLegs("gh api *"), { vector: true, egress: true });
    assert.equal(uploadLegs("git status"), null);
    assert.equal(uploadLegs(null), null);
  });
});
