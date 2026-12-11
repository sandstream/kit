import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { HARNESS_PATHS } from "./harness-paths.js";
import {
  filterHarnessPaths,
  filterPathsReadBy,
  filterPathsUnreadBy,
  filterUnreadPaths,
  projectRel,
  shownPath,
} from "./harness-paths-queries.js";

describe("harness-paths-queries", () => {
  it("filters and formats entries from a harness path table", () => {
    const projectSkills = filterHarnessPaths(HARNESS_PATHS, { surface: "skills", base: "project" });
    assert.ok(projectSkills.length > 0);
    assert.ok(filterPathsReadBy(HARNESS_PATHS, "agent-audit", { surface: "skills" }).length > 0);
    assert.ok(Array.isArray(filterPathsUnreadBy(HARNESS_PATHS, "agent-audit")));
    assert.ok(Array.isArray(filterUnreadPaths(HARNESS_PATHS)));
    assert.equal(projectRel(projectSkills[0]), projectSkills[0].parts.join("/"));
    assert.equal(shownPath(projectSkills[0]), projectRel(projectSkills[0]));
  });
});
