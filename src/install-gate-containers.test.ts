import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { irreversibleCommand } from "./install-gate-irreversible.js";

const REFUSED: Array<[string, string]> = [
  ["docker run --privileged alpine", "docker run --privileged"],
  ["docker run --rm -it --name x --privileged=true alpine sh", "docker run --privileged"],
  ["docker --context prod container run --privileged alpine", "docker run --privileged"],
  ["podman create --cap-add=ALL alpine", "podman create --cap-add ALL"],
  ["docker run --cap-add SYS_ADMIN alpine", "docker run --cap-add SYS_ADMIN"],
  ["docker run -v /:/host alpine", "docker run -v /"],
  ["docker run -v/:/host:ro alpine", "docker run -v /"],
  ["docker run --volume=//./:/host alpine", "docker run --volume /"],
  ["docker run -v /srv/..:/host alpine", "docker run -v /"],
  ["docker run --mount type=bind,source=/,target=/host alpine", "docker run --mount /"],
  [
    "docker run -v /var/run/docker.sock:/var/run/docker.sock alpine",
    "docker run -v /var/run/docker.sock",
  ],
  ["docker exec --privileged web sh", "docker exec --privileged"],
  ["sudo nerdctl run --privileged alpine", "nerdctl run --privileged"],
  ["cd x && sh -c 'docker run --privileged alpine'", "docker run --privileged"],
];
const ALLOWED = [
  "docker run --rm alpine ls /",
  "docker run --privileged=false alpine",
  'docker run -v "$PWD":/work -w /work alpine make',
  "docker run -v /srv/data:/data -p 8080:80 alpine",
  "docker run --cap-add NET_ADMIN alpine",
  "docker run --rm alpine tool --privileged",
  "docker run -e MODE=x alpine tool -v /:/x",
  "docker run --help",
  "docker ps",
  "docker compose up -d",
];

describe("install gate: containers with full access to the machine", () => {
  for (const [command, named] of REFUSED) {
    it(`refuses: ${command}`, () => {
      const found = irreversibleCommand(command);
      assert.equal(found?.kind, "container with full access to the machine");
      assert.equal(found?.named, named);
    });
  }
  for (const command of ALLOWED) {
    it(`allows: ${command}`, () => assert.equal(irreversibleCommand(command), null));
  }
  it("reads a long run of `./` in a volume in linear time", () => {
    const started = Date.now();
    irreversibleCommand(`docker run -v /${"./".repeat(5000)}a:/x alpine`);
    assert.ok(Date.now() - started < 5000); // 28 repeats took 18 s with a nested pattern
  });
});
