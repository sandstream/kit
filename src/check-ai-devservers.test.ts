import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  AI_DEV_PORTS,
  aiDevServerRows,
  isLoopbackHost,
  parseListenerTable,
  parseProcNetTcp,
  readListeners,
  type Listener,
} from "./check-ai-devservers.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";

const SS = [
  "LISTEN 0 4096 0.0.0.0:7860 0.0.0.0:*",
  "LISTEN 0 4096 127.0.0.1:8188 0.0.0.0:*",
  "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*",
  "LISTEN 0 511 [::]:8888 [::]:*",
  "LISTEN 0 511 *:6274 *:*",
].join("\n");

const LINUX_NETSTAT = [
  "Active Internet connections (only servers)",
  "Proto Recv-Q Send-Q Local Address           Foreign Address         State",
  "tcp        0      0 0.0.0.0:1234            0.0.0.0:*               LISTEN",
  "tcp6       0      0 :::8000                 :::*                    LISTEN",
  "tcp6       0      0 ::1:6277                :::*                    LISTEN",
].join("\n");

const MAC_NETSTAT = [
  "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)",
  "tcp4       0      0  *.8000                 *.*                    LISTEN",
  "tcp4       0      0  127.0.0.1.1234         *.*                    LISTEN",
  "tcp4       0      0  192.168.1.20.52000     17.0.0.1.443           ESTABLISHED",
].join("\n");

const WINDOWS_NETSTAT = [
  "  Proto  Local Address          Foreign Address        State",
  "  TCP    0.0.0.0:8888           0.0.0.0:0              LISTENING",
  "  TCP    127.0.0.1:7860         0.0.0.0:0              LISTENING",
  "  TCP    [::]:6277              [::]:0                 LISTENING",
  "  UDP    0.0.0.0:5353           *:*",
].join("\r\n");

// /proc/net/tcp: 0.0.0.0:8188 and 127.0.0.1:1234 listening (0A), one established (01).
const PROC_TCP = [
  "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
  "   0: 00000000:1FFC 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1",
  "   1: 0100007F:04D2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2",
  "   2: 0100007F:1FFC 0100007F:A000 01 00000000:00000000 00:00000000 00000000     0        0 3",
].join("\n");

// /proc/net/tcp6: [::]:8000 and [::1]:6274 listening.
const PROC_TCP6 = [
  "  sl  local_address                         remote_address                        st",
  "   0: 00000000000000000000000000000000:1F40 00000000000000000000000000000000:0000 0A",
  "   1: 00000000000000000000000001000000:1882 00000000000000000000000000000000:0000 0A",
].join("\n");

const exposedPorts = (ls: Listener[]) =>
  aiDevServerRows(ls)
    .filter((r) => r.status === "warn")
    .map((r) => Number(/port (\d+)/.exec(r.name)?.[1]));

describe("listener parsing", () => {
  it("reads ss -Htln", () => {
    assert.deepEqual(parseListenerTable(SS), [
      { host: "0.0.0.0", port: 7860 },
      { host: "127.0.0.1", port: 8188 },
      { host: "127.0.0.53", port: 53 },
      { host: "::", port: 8888 },
      { host: "*", port: 6274 },
    ]);
  });

  it("reads Linux, macOS and Windows netstat, listening sockets only", () => {
    assert.deepEqual(parseListenerTable(LINUX_NETSTAT), [
      { host: "0.0.0.0", port: 1234 },
      { host: "::", port: 8000 },
      { host: "::1", port: 6277 },
    ]);
    assert.deepEqual(parseListenerTable(MAC_NETSTAT), [
      { host: "*", port: 8000 },
      { host: "127.0.0.1", port: 1234 },
    ]);
    assert.deepEqual(parseListenerTable(WINDOWS_NETSTAT), [
      { host: "0.0.0.0", port: 8888 },
      { host: "127.0.0.1", port: 7860 },
      { host: "::", port: 6277 },
    ]);
  });

  it("uses the local address and exact listening state in each TCP layout", () => {
    const rows = [
      'ESTAB 0 0 0.0.0.0:8188 192.0.2.2:443 users:(("LISTEN"))',
      "LISTEN-CLOSED 0 0 0.0.0.0:8188 0.0.0.0:*",
      "LISTEN 0 128 127.0.0.1:49152 0.0.0.0:8188",
      "tcp LISTEN 0 128 192.0.2.1:8188 0.0.0.0:*",
      "tcp 0.8188 0 127.0.0.1:49152 0.0.0.0:* LISTEN",
      "tcp6 0 0 2001:db8::1:8188 :::* LISTEN",
      "tcp4 0 0 127.0.0.1.49153 192.0.2.9.8188 ESTABLISHED LISTEN",
      "TCP 127.0.0.1:49154 192.0.2.9:8188 ESTABLISHED",
      "TCP 0.0.0.0:8188 0.0.0.0:0 NOT_LISTENING",
      "UDP 0.0.0.0:8188 0.0.0.0:0 LISTENING",
      "TCP 0.0.0.0:18188 0.0.0.0:0 LISTENING",
      "TCP 192.0.2.3:8188 0.0.0.0:0 LISTENING",
    ];
    const listeners = parseListenerTable(rows.join("\r\n"));
    assert.deepEqual(listeners, [
      { host: "127.0.0.1", port: 49152 },
      { host: "192.0.2.1", port: 8188 },
      { host: "2001:db8::1", port: 8188 },
      { host: "0.0.0.0", port: 18188 },
      { host: "192.0.2.3", port: 8188 },
    ]);
    assert.deepEqual(exposedPorts(listeners), [8188]);
  });

  it("uses valid numeric endpoints, including IPv6 address scopes", () => {
    const rows = [
      "LISTEN 0 128 0.0.0.0:81880 0.0.0.0:*",
      "LISTEN 0 128 0.0.0.0:65536 0.0.0.0:*",
      "LISTEN 0 128 0.0.0.0:0 0.0.0.0:*",
      "LISTEN 0 128 127.999.0.1:8188 0.0.0.0:*",
      "LISTEN 0 128 missing-address:8188 0.0.0.0:*",
      "LISTEN 0 128 [::1:8188 [::]:*",
      "LISTEN 0 128 [fe80::1%eth0.100]:8188 [::]:*",
      "tcp6 0 0 fe80::2%en0.8188 *.* LISTEN",
      "tcp46 0 0 *.65535 *.* LISTEN",
      "TCP [fe80::3%5]:8188 [::]:0 LISTENING",
    ];
    assert.deepEqual(parseListenerTable(rows.join("\n")), [
      { host: "fe80::1", port: 8188 },
      { host: "fe80::2", port: 8188 },
      { host: "*", port: 65535 },
      { host: "fe80::3", port: 8188 },
    ]);
  });
});

describe("kernel addresses and loopback", () => {
  it("reads /proc/net/tcp and tcp6", () => {
    assert.deepEqual(parseProcNetTcp(PROC_TCP), [
      { host: "0.0.0.0", port: 8188 },
      { host: "127.0.0.1", port: 1234 },
    ]);
    assert.deepEqual(parseProcNetTcp(PROC_TCP6), [
      { host: "::", port: 8000 },
      { host: "::1", port: 6274 },
    ]);
  });

  it("skips malformed proc hex endpoints and states", () => {
    const rows = [
      "sl local_address rem_address st",
      "0: 00000000:1FFCG 00000000:0000 0A",
      "1: 0G000000:1FFC 00000000:0000 0A",
      "2: 00000000:001FFC 00000000:0000 0A",
      "3: 00000000:1FFC:0000 00000000:0000 0A",
      "4: 00000000:0000 00000000:0000 0A",
      "5: 00000000:1FFC 00000000:0000 0A0",
      "6: 00000000:1FFC 00000000:0000 0A",
    ];
    assert.deepEqual(parseProcNetTcp(rows.join("\n")), [{ host: "0.0.0.0", port: 8188 }]);
  });

  it("tells loopback from every other address", () => {
    for (const h of [
      "127.0.0.1",
      "127.1.2.3",
      "::1",
      "[::1]",
      "0:0:0:0:0:0:0:1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "[0:0:0:0:0:ffff:7f00:1%3]",
    ])
      assert.equal(isLoopbackHost(h), true, h);
    for (const h of [
      "0.0.0.0",
      "::",
      "*",
      "192.168.1.20",
      "::ffff:10.0.0.1",
      "127.999.0.1",
      "fe80::1%en0",
    ])
      assert.equal(isLoopbackHost(h), false, h);
  });
});

describe("aiDevServerRows", () => {
  it("warns once per AI dev port listening beyond loopback, naming the tool", () => {
    assert.deepEqual(exposedPorts(parseListenerTable(SS)), [7860, 8888, 6274]);
    assert.deepEqual(exposedPorts(parseListenerTable(WINDOWS_NETSTAT)), [8888, 6277]);
    assert.deepEqual(exposedPorts(parseProcNetTcp(PROC_TCP)), [8188]);
    const [row] = aiDevServerRows([{ host: "0.0.0.0", port: 8188 }]);
    assert.equal(row.name, `${AI_DEV_PORTS.get(8188)} port 8188`);
    assert.equal(row.severity, "medium");
    assert.match(row.detail, /matched the port, not the process/);
  });

  // kit-research `local-slm-harness-privacy-vs-kit`: of eight local-model runtime defaults bound to
  // 0.0.0.0, only LM Studio and 8888 warned, and 8888 named Jupyter only.
  it("warns on the local-model harness defaults: Jan, llama.cpp server, AnythingLLM, Unsloth", () => {
    const want: [number, RegExp][] = [
      [1337, /^Jan port 1337$/],
      [9931, /^llama\.cpp server port 9931$/],
      [3001, /^AnythingLLM port 3001$/],
      [8888, /^Jupyter \/ Unsloth Studio port 8888$/],
    ];
    for (const [port, name] of want) {
      const rows = aiDevServerRows([{ host: "0.0.0.0", port }]);
      assert.equal(rows.length, 1, String(port));
      assert.equal(rows[0].status, "warn", String(port));
      assert.match(rows[0].name, name);
    }
  });

  it("leaves 3000 and 8080 out: too generic to name a tool by port alone", () => {
    for (const port of [3000, 8080]) {
      assert.equal(AI_DEV_PORTS.has(port), false, String(port));
      assert.equal(aiDevServerRows([{ host: "0.0.0.0", port }])[0].status, "pass", String(port));
    }
  });

  it("passes when the AI dev ports listen on loopback only, or not at all", () => {
    const rows = aiDevServerRows([
      { host: "127.0.0.1", port: 7860 },
      { host: "::1", port: 8000 },
      { host: "0.0.0.0", port: 22 },
    ]);
    assert.deepEqual(
      rows.map((r) => r.status),
      ["pass"],
    );
    assert.equal(rows[0].hasFindings, undefined);
    assert.equal(rows[0].findingSources, undefined);
    assert.equal(aiDevServerRows([])[0].status, "pass");
  });

  it("skips, and says why, when no listener table could be read", () => {
    const [row] = aiDevServerRows(null);
    assert.equal(row.status, "skip");
    assert.match(row.detail, /could not determine/);
    assert.equal(row.hasFindings, undefined);
    assert.equal(row.findingSources, undefined);
  });

  it("reads this machine's listeners without throwing", async () => {
    const ls = await readListeners();
    assert.ok(ls === null || Array.isArray(ls));
  });
});

describe("aiDevServerRows finding evidence", () => {
  it("keeps one report-only source per observed non-loopback address", () => {
    const rows = aiDevServerRows([
      ...parseListenerTable(MAC_NETSTAT),
      ...parseListenerTable(LINUX_NETSTAT),
      ...parseProcNetTcp(PROC_TCP6),
      ...parseListenerTable(WINDOWS_NETSTAT),
      { host: "192.0.2.3", port: 8000 },
      { host: "127.0.0.1", port: 8000 },
    ]);
    const row = rows.find(({ name }) => name.endsWith("port 8000"));
    assert.ok(row);
    assert.equal(row.hasFindings, true);
    assert.equal(row.expectedReportedFindingCount, 3);
    assert.deepEqual(
      row.findingSources,
      ["*:8000", "[::]:8000", "192.0.2.3:8000"].map((endpoint) => ({
        severity: "medium",
        evidence: { status: "missing", reported: [{ pattern: `TCP listener ${endpoint}` }] },
      })),
    );
    const windows = rows.find(({ name }) => name.endsWith("port 8888"));
    assert.deepEqual(windows?.findingSources?.[0]?.evidence, {
      status: "missing",
      reported: [{ pattern: "TCP listener 0.0.0.0:8888" }],
    });
    const checked = checkFindingEvidence(row);
    assert.equal(checked.status, "warn");
    assert.equal(checked.didNotRun, undefined);
    assert.deepEqual(checked.findingSources, row.findingSources);
  });
});
