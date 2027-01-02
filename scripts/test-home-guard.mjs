// A test that leaves HOME alone and wires kit writes `~/.kit/bin/kit` in the real home folder. The
// gate command kit writes depends on that file, so a test file running beside it got another answer
// between two calls: `agent-config-user-codex.test.js` failed on CI that way when a new test file
// moved it into the same shard as `agent-config-remove.test.js`.
import { lstatSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

/** What the wrapper file is now: absent, or its time and size. */
function stateOf(/** @type {string} */ path) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  return stat ? `${stat.mtimeMs}:${stat.size}` : "absent";
}

/**
 * Remember the wrapper in `home`. The returned function takes the run's exit code and gives the one
 * to end with: a run that changed the wrapper never ends with 0, and says which file it changed.
 * @param {string} [home]
 * @returns {(status: number) => number}
 */
export function watchHomeWrapper(home = homedir()) {
  const path = join(home, ".kit", "bin", "kit");
  const before = stateOf(path);
  return (status) => {
    if (stateOf(path) === before) return status;
    console.error(
      `[kit] ${path} in the real home folder changed while the tests ran. Give the test that ` +
        "writes it its own home (useTempHome in src/temp-home.test-support.ts).",
    );
    return status || 1;
  };
}
