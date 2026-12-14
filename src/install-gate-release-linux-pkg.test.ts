/**
 * A fetched `.deb` or `.rpm` installed by the system package manager is a fetch-to-execution
 * chain: its maintainer scripts run as root (kit-research `turnstone-vs-kit`). Offline: nothing
 * is fetched or installed; commands are parsed only.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseInstallCommand } from "./install-gate.js";
import { systemPackageOperands } from "./install-gate-release-linux-pkg.js";

const DEB = "https://h.example.invalid/linux/stable/app-1.0-amd64.deb";
const RPM = "https://h.example.invalid/linux/stable/app-1.0.x86_64.rpm";

const CHAINS: [string, RegExp][] = [
  [`curl -fsSLO ${DEB} && sudo dpkg -i app-1.0-amd64.deb`, /installed by dpkg/],
  [`curl -fsSLO ${DEB} && dpkg --install ./app-1.0-amd64.deb`, /installed by dpkg/],
  [`curl -fsSL ${DEB} -o /tmp/a.deb && sudo apt-get install -y /tmp/a.deb`, /installed by apt-get/],
  [`wget ${DEB} && sudo apt install ./app-1.0-amd64.deb`, /installed by apt/],
  [
    `curl -fsSLO ${DEB} && sudo apt -o Dpkg::Options::=--force-confnew install -y ./app-1.0-amd64.deb`,
    /installed by apt/,
  ],
  [`curl -fsSLO ${DEB} && sudo gdebi -n app-1.0-amd64.deb`, /installed by gdebi/],
  [`curl -fsSLO ${RPM} && sudo rpm -ivh app-1.0.x86_64.rpm`, /installed by rpm/],
  [`curl -fsSLO ${RPM} && sudo rpm -Uvh --nodeps app-1.0.x86_64.rpm`, /installed by rpm/],
  [`curl -fsSLO ${RPM} && sudo dnf install -y ./app-1.0.x86_64.rpm`, /installed by dnf/],
  [`curl -fsSLO ${RPM} && sudo yum localinstall app-1.0.x86_64.rpm`, /installed by yum/],
  [`curl -fsSLO ${RPM} && sudo zypper in ./app-1.0.x86_64.rpm`, /installed by zypper/],
  [`sudo dnf install -y ${RPM}`, /downloads it itself/],
  [`sudo rpm -i ${RPM}`, /downloads it itself/],
  [`sudo zypper install ${RPM}`, /downloads it itself/],
];

const NOT_CHAINS = [
  "sudo apt install ripgrep",
  "sudo apt-get install -y build-essential",
  "sudo dnf install -y git",
  "sudo dpkg -i ./locally-built.deb",
  "sudo rpm -ivh ./locally-built.rpm",
  `curl -fsSLO ${DEB} && dpkg -c app-1.0-amd64.deb`,
  `curl -fsSLO ${RPM} && rpm -qip app-1.0.x86_64.rpm`,
  `curl -fsSLO ${DEB} && sudo apt-get install -y curl`,
  `curl -fsSLO ${DEB} && sudo apt remove ./app-1.0-amd64.deb`,
];

describe("release gate: a fetched .deb or .rpm installed by the system package manager", () => {
  for (const [command, step] of CHAINS) {
    it(`chain: ${command.slice(0, 100)}`, () => {
      const chains = parseInstallCommand(command).releaseChains ?? [];
      assert.equal(chains.length, 1, JSON.stringify(chains));
      assert.match(chains[0]!.step, step);
    });
  }
  for (const command of NOT_CHAINS) {
    it(`no chain: ${command.slice(0, 100)}`, () => {
      assert.deepEqual(parseInstallCommand(command).releaseChains ?? [], []);
    });
  }
});

describe("systemPackageOperands", () => {
  it("reads files and URLs after the install action, skipping option values", () => {
    assert.deepEqual(systemPackageOperands(["dpkg", "--root", "/x", "-i", "a.deb", "b.deb"]), {
      files: ["a.deb", "b.deb"],
      urls: [],
    });
    assert.deepEqual(systemPackageOperands(["dnf", "install", "-y", RPM, "git"]), {
      files: [],
      urls: [RPM],
    });
  });
  it("is empty for a query, a removal or another program", () => {
    for (const argv of [
      ["rpm", "-qi", "a.rpm"],
      ["dpkg", "-l"],
      ["apt", "remove", "./a.deb"],
      ["npm", "install", "./a.deb"],
    ])
      assert.deepEqual(systemPackageOperands(argv), { files: [], urls: [] });
  });
});
