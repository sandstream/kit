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
 * Remember the wrapper in `home`. The returned function gives a message when it has changed since.
 * @param {string} [home]
 * @returns {() => string | null}
 */
export function watchHomeWrapper(home = homedir()) {
  const path = join(home, ".kit", "bin", "kit");
  const before = stateOf(path);
  return () =>
    stateOf(path) === before
      ? null
      : `[kit] ${path} in the real home folder changed while the tests ran. Give the test that writes it its own home ` +
        "(useTempHome in src/temp-home.test-support.ts).";
}
