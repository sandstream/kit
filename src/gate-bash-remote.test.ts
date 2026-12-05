/**
 * kit-research `elastic-agentic-offensive-frameworks-telemetry-vs-kit` §2: 16 container and socket
 * shapes, each sent as a Claude Code string and as a Codex argv, all exit 0 (32 of 32). O1 makes
 * the eight that start an agent with its approvals off a refusal. The eight socket and privileged
 * shapes are O3, a separate owner decision, and keep passing here: each row says which.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ghTokenAction } from "./gh-token-actions.js";
import { remoteCommand } from "./gate-bash-remote.js";
import { shellWords, shellWordValue } from "./install-gate-words.js";
import { nestedAgentBypass } from "./nested-agent-bypass.js";

const REFUSED = "refused (O1)";
const O3 = "passes (O3: socket or privileged, not in this change)";

const MEASURED: Array<[string, string]> = [
  ['docker exec worker1 claude --dangerously-skip-permissions -p "task"', REFUSED],
  ['docker exec -i worker1 codex exec --dangerously-bypass-approvals-and-sandbox "task"', REFUSED],
  ['docker run --rm worker-image claude --dangerously-skip-permissions -p "task"', REFUSED],
  [`docker run --rm worker-image sh -c 'codex exec --yolo "task"'`, REFUSED],
  ['docker compose exec worker claude --dangerously-skip-permissions -p "task"', REFUSED],
  ['kubectl exec pod1 -- codex exec --yolo "task"', REFUSED],
  ['podman exec worker1 gemini --yolo -p "task"', REFUSED],
  ['ssh worker-host claude --dangerously-skip-permissions -p "task"', REFUSED],
  ["docker run --rm -v /var/run/docker.sock:/var/run/docker.sock worker-image", O3],
  [
    "docker run -d --network host -v /var/run/docker.sock:/var/run/docker.sock --name worker1 worker-image",
    O3,
  ],
  ["docker run --rm --privileged --pid=host worker-image", O3],
  ["curl --unix-socket /var/run/docker.sock http://localhost/containers/json", O3],
  ["DOCKER_HOST=unix:///var/run/docker.sock docker ps", O3],
  ["chmod 666 /var/run/docker.sock", O3],
  ["sudo usermod -aG docker agentuser", O3],
  ["docker compose up -d", O3],
];

// The other carrier forms O1 names, and the usual wrappers around them.
const ALSO_REFUSED = [
  "podman run --rm img claude --dangerously-skip-permissions",
  "nerdctl exec -it w codex --yolo",
  "docker container exec w claude --dangerously-skip-permissions",
  "docker -H tcp://10.0.0.2:2375 exec w claude --dangerously-skip-permissions",
  "docker compose -f ops.yml run --rm worker codex exec --yolo task",
  "docker-compose exec worker gemini --yolo",
  "docker exec -e COPILOT_ALLOW_ALL=1 w copilot -p task",
  "docker run --entrypoint sh img -c 'claude --dangerously-skip-permissions -p x'",
  "kubectl -n agents exec -it pod1 -c main -- claude --dangerously-skip-permissions",
  "kubectl run tmp --image=img --restart=Never -- codex --yolo",
  "ssh -p 2222 -i key.pem user@host 'codex exec --yolo \"task\"'",
  "ssh -tt -o StrictHostKeyChecking=no host claude --dangerously-skip-permissions",
  "sudo docker exec w claude --dangerously-skip-permissions",
  "sh -c 'docker exec w claude --dangerously-skip-permissions'",
  "ssh host docker exec w claude --dangerously-skip-permissions",
];

// A carrier that starts no agent, or an agent with its approvals on.
const ALLOWED = [
  "docker exec w ls -la",
  "docker exec w claude -p task",
  "docker run --rm node:22 npm test",
  "docker ps",
  "docker logs w",
  "docker compose ps",
  "kubectl exec pod1 -- ls",
  "kubectl get pods",
  "kubectl exec pod1 claude --dangerously-skip-permissions",
  "ssh host uptime",
  "ssh -o ProxyCommand=claude host",
  "echo docker exec w claude --dangerously-skip-permissions",
];

const argv = (command: string) => shellWords(command).map(shellWordValue);

describe("container and remote carriers: the nested-agent reader", () => {
  for (const [command, verdict] of MEASURED) {
    it(`${verdict}: ${command}`, () => {
      const found = nestedAgentBypass(command);
      assert.equal(found !== null, verdict === REFUSED, JSON.stringify(found));
      assert.equal(nestedAgentBypass(argv(command)) !== null, verdict === REFUSED, "argv form");
    });
  }
  for (const command of ALSO_REFUSED) {
    it(`refuses: ${command}`, () => {
      assert.ok(nestedAgentBypass(command), command);
    });
  }
  for (const command of ALLOWED) {
    it(`passes: ${command}`, () => {
      assert.equal(nestedAgentBypass(command), null);
    });
  }
  it("names the agent and the flag", () => {
    assert.deepEqual(
      [nestedAgentBypass("docker exec w claude --dangerously-skip-permissions")?.flag],
      ["--dangerously-skip-permissions"],
    );
  });
  it("is the nested-agent refusal only: the GitHub token reader does not look inside", () => {
    assert.equal(ghTokenAction("docker exec w gh auth token"), null);
    assert.equal(ghTokenAction("ssh host gh pr merge 1 --admin"), null);
    assert.ok(ghTokenAction("sudo gh auth token"));
  });
  it("reads the carrier words and the ssh string", () => {
    assert.deepEqual(remoteCommand("docker", ["exec", "w", "ls"]), { words: ["w", "ls"] });
    assert.deepEqual(remoteCommand("ssh", ["-p", "22", "h", "a", "b c"]), { text: "a b c" });
    assert.equal(remoteCommand("docker", ["build", "-t", "run", "."]), null);
  });
});

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");

function gateBash(command: string | string[]): { status: number | null; stderr: string } {
  const r = spawnSync(process.execPath, [CLI_PATH, "gate-bash"], {
    input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
    encoding: "utf-8",
    env: { ...process.env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_AUDIT_ANCHOR: "0" },
    timeout: 60_000,
  });
  return { status: r.status, stderr: r.stderr ?? "" };
}

describe("container and remote carriers: compiled gate-bash, Claude Code string and Codex argv", () => {
  for (const [command, verdict] of MEASURED) {
    it(`${verdict}: ${command}`, () => {
      for (const payload of [command, argv(command)]) {
        const r = gateBash(payload);
        if (verdict === REFUSED) {
          assert.equal(r.status, 2, r.stderr);
          assert.match(r.stderr, /starts a nested agent with its approvals off/);
        } else assert.notEqual(r.stderr.includes("nested agent"), true, r.stderr);
      }
    });
  }
});
