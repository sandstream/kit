import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { vaultReadRefusal } from "./install-gate-vault-reads.js";

const OP = "op read op://v/i/password";
const REFUSED = [
  OP,
  `${OP} | cat`,
  `${OP} | tr -d '\\n' | base64`,
  `${OP} 2>/dev/null`,
  `${OP} | tee key.txt`,
  "vault kv get -format=json secret/app | jq .data",
  `echo "$(${OP})"`,
  `echo \`${OP}\``,
  `cat <<< "$(${OP})"`,
  `X=$(${OP}); echo "len $X"`,
  `export X="$(${OP})" && printf '%s' "\${X}"`,
  `bash -c '${OP}'`,
  `sudo -u app ${OP}`,
  `if true; then ${OP}; fi`,
];
const ALLOWED = [
  `${OP} | docker login -u u --password-stdin`,
  `${OP} > key.pem`,
  `${OP} >/dev/null 2>&1 && echo ok`,
  `${OP} | wc -c`,
  `${OP} | grep -q x`,
  "doppler secrets --json | jq keys",
  `X=$(${OP}) npm run deploy`,
  `X=$(${OP}); [ -n "$X" ] && echo set`,
  `X=$(${OP}); echo "\${X:+set}"`,
  `curl -H "Authorization: Bearer $(${OP})" https://api.example/x`,
  `echo "$(${OP})" | docker login -u u --password-stdin`,
  "op run -- npm start",
  `git commit -m "${OP} is refused"`,
  `echo '$(${OP})'`,
  `grep -rn "op read" docs`,
];

describe("gate-bash: a vault secret is not printed to the agent", () => {
  for (const command of REFUSED) {
    it(`refuses: ${command}`, async () => {
      const verdict = await decideBashGate(command);
      assert.equal(verdict.block, true);
      assert.match(verdict.reason, /prints a vault secret/);
    });
  }
  for (const command of ALLOWED) {
    it(`allows: ${command}`, () =>
      assert.equal(vaultReadRefusal({ command, expansions: [] }), null));
  }
});
