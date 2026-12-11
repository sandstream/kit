/**
 * Local AI dev servers listening on a non-loopback interface, beyond the Ollama row.
 *
 * Internet scanners probe the default ports and paths of AI tooling (kit-research
 * `huginn-honeypot-vs-kit`: at least 111 of Krawl's rules name AI and agent tools). The Ollama
 * row (`check-service-exposure.ts`) reads the same listener table and calls `0.0.0.0` / `::`
 * exposed and `127.0.0.1` local. This row does the same for the default ports below, without a shell:
 *   - Linux: `/proc/net/tcp` and `/proc/net/tcp6`, then `ss -Htln`, then `netstat -tln`;
 *   - macOS: `netstat -an -p tcp`; Windows: `netstat -an`.
 * Deterministic and local: it reads this machine's own listener table and connects to nothing.
 * It matches the port, not the process, and says so.
 */
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { BlockList, isIP } from "node:net";
import { promisify } from "node:util";
import type { SecurityCheckResult } from "./security-types.js";
import { reportedFindingLabels } from "./reported-source-evidence.js";

const exec = promisify(execFile);

/**
 * Default ports of AI dev servers. Ollama (11434) has its own row.
 *
 * The local-model harness ports cite the vendor's own page (kit-research
 * `local-slm-harness-privacy-vs-kit`, read 2026-12-05):
 *   - 1337 Jan: https://docs.jan.ai/desktop/api-server (`127.0.0.1:1337`, `0.0.0.0` allowed);
 *   - 9931 llama.cpp server: https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md
 *     (`--port` default 9931, `--host` default 127.0.0.1);
 *   - 3001 AnythingLLM: its Docker guide, https://docs.anythingllm.com (`-p 3001:3001`);
 *   - 8888 is also Unsloth Studio's: https://github.com/unslothai/unsloth README (`127.0.0.1:8888`,
 *     `-H 0.0.0.0` or LAN access exposes it).
 * Open WebUI's 3000 and 8080 are left out on purpose: half the web's dev servers use them, so a
 * port-only match would name the wrong tool. Adding them is the owner's call.
 */
export const AI_DEV_PORTS: ReadonlyMap<number, string> = new Map([
  [1234, "LM Studio"],
  [1337, "Jan"],
  [3001, "AnythingLLM"],
  [8000, "vLLM / OpenAI-compatible server"],
  [8188, "ComfyUI"],
  [7860, "Gradio"],
  [8888, "Jupyter / Unsloth Studio"],
  [9931, "llama.cpp server"],
  [6274, "MCP Inspector UI"],
  [6277, "MCP Inspector proxy"],
]);

export interface Listener {
  host: string;
  port: number;
}

const loopbackAddresses = new BlockList();
loopbackAddresses.addSubnet("127.0.0.0", 8, "ipv4");
loopbackAddresses.addAddress("::1", "ipv6");

function listenerHost(raw: string): string | null {
  const bracketed = raw.startsWith("[") && raw.endsWith("]");
  const scoped = bracketed ? raw.slice(1, -1) : raw;
  const scope = scoped.indexOf("%");
  if (scope >= 0 && !/^[\w.-]+$/.test(scoped.slice(scope + 1))) return null;
  const host = scope < 0 ? scoped : scoped.slice(0, scope);
  if (host === "*" && !bracketed && scope < 0) return host;
  const family = isIP(host);
  return family === 6 || (!bracketed && family === 4) ? host : null;
}

/** Recognize IPv4, IPv6 and IPv4-mapped IPv6 loopback addresses. Pure. */
export function isLoopbackHost(value: string): boolean {
  if (value.toLowerCase() === "localhost") return true;
  const host = listenerHost(value);
  if (!host || host === "*") return false;
  return loopbackAddresses.check(host, isIP(host) === 4 ? "ipv4" : "ipv6");
}

/** `127.0.0.1:8000`, `[::]:8000`, `*:8000`, `:::8000` or macOS's `*.8000` / `127.0.0.1.8000`. */
function splitAddress(address: string, delimiter: ":" | "."): Listener | null {
  const boundary = address.lastIndexOf(delimiter);
  if (boundary <= 0) return null;
  const digits = address.slice(boundary + 1);
  if (!/^[1-9]\d{0,4}$/.test(digits)) return null;
  const port = Number(digits);
  if (!Number.isFinite(port) || port > 65535) return null;
  const host = listenerHost(address.slice(0, boundary));
  return host ? { host, port } : null;
}

const TCP_PROTOCOL = /^tcp(?:4|6|46)?$/i;

function hasQueues(fields: string[], start: number): boolean {
  return /^\d+$/.test(fields[start]) && /^\d+$/.test(fields[start + 1]);
}

function tableListener(fields: string[]): Listener | null {
  if (fields.length < 4) return null;
  const [first, second, , fourth, fifth, sixth] = fields;
  if (first.toUpperCase() === "LISTEN") {
    return fields.length >= 5 && hasQueues(fields, 1) ? splitAddress(fourth, ":") : null;
  }
  if (!TCP_PROTOCOL.test(first)) return null;
  // Windows: TCP, local, peer, state. The Unix variants include queue columns.
  if (fourth.toUpperCase() === "LISTENING") {
    return first.toUpperCase() === "TCP" ? splitAddress(second, ":") : null;
  }
  if (fields.length < 6) return null;
  if (second.toUpperCase() === "LISTEN" && hasQueues(fields, 2)) return splitAddress(fifth, ":");
  if (sixth.toUpperCase() !== "LISTEN" || !hasQueues(fields, 1)) return null;
  // The peer wildcard uses the same separator as the local endpoint in netstat.
  return splitAddress(fourth, fifth.endsWith(".*") ? "." : ":");
}

/** Listeners in `ss -Htln`, Linux `netstat -tln`, macOS `netstat -an` or Windows `netstat -an`. Pure. */
export function parseListenerTable(text: string): Listener[] {
  const out: Listener[] = [];
  for (const line of text.split(/\r?\n/)) {
    const listener = tableListener(line.trim().split(/\s+/));
    if (listener) out.push(listener);
  }
  return out;
}

function hexIpv4(hex: string): string {
  const b = (hex.match(/../g) ?? []).map((x) => parseInt(x, 16)).reverse();
  return b.join(".");
}

function hexIpv6(hex: string): string {
  // Four 32-bit words, each in host (little-endian) byte order.
  const bytes: number[] = [];
  for (const word of hex.match(/.{8}/g) ?? []) {
    bytes.push(...(word.match(/../g) ?? []).map((x) => parseInt(x, 16)).reverse());
  }
  if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 255 && bytes[11] === 255)
    return `::ffff:${bytes.slice(12).join(".")}`;
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  const full = groups.join(":");
  if (full === "0:0:0:0:0:0:0:0") return "::";
  if (full === "0:0:0:0:0:0:0:1") return "::1";
  return full;
}

/** Listening sockets (state 0A) in `/proc/net/tcp` or `/proc/net/tcp6`. Pure. */
export function parseProcNetTcp(text: string): Listener[] {
  const out: Listener[] = [];
  for (const line of text.split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 4 || !/^\d+:$/.test(f[0]) || f[3] !== "0A") continue;
    const endpoint = /^([\da-f]{8}|[\da-f]{32}):([\da-f]{4})$/i.exec(f[1]);
    if (!endpoint) continue;
    const [, ip, digits] = endpoint;
    const port = parseInt(digits, 16);
    if (port > 0) out.push({ host: ip.length === 8 ? hexIpv4(ip) : hexIpv6(ip), port });
  }
  return out;
}

async function run(cmd: string, args: string[]): Promise<string | null> {
  try {
    return (await exec(cmd, args, { timeout: 5_000, windowsHide: true })).stdout;
  } catch {
    return null;
  }
}

function readProc(): Listener[] | null {
  const out: Listener[] = [];
  let read = false;
  for (const file of ["/proc/net/tcp", "/proc/net/tcp6"]) {
    try {
      out.push(...parseProcNetTcp(readFileSync(file, "utf8")));
      read = true;
    } catch {
      // absent (no IPv6) or not Linux
    }
  }
  return read ? out : null;
}

/** This machine's TCP listeners, or null when no source could be read. */
export async function readListeners(
  platform: NodeJS.Platform = process.platform,
): Promise<Listener[] | null> {
  if (platform === "linux") {
    const proc = readProc();
    if (proc) return proc;
    const table = (await run("ss", ["-Htln"])) ?? (await run("netstat", ["-tln"]));
    return table === null ? null : parseListenerTable(table);
  }
  // Windows' `-p TCP` would leave out IPv6; plain `-an` lists both, and only TCP rows say LISTENING.
  const table = await run("netstat", platform === "win32" ? ["-an"] : ["-an", "-p", "tcp"]);
  return table === null ? null : parseListenerTable(table);
}

/** The rows for a listener table: one warn per exposed AI dev port, or one pass. Pure. */
export function aiDevServerRows(listeners: Listener[] | null): SecurityCheckResult[] {
  const name = "AI dev servers";
  if (listeners === null)
    return [
      {
        category: "exposure",
        name,
        status: "skip",
        detail: "could not determine exposure: no /proc/net/tcp, ss or netstat",
      },
    ];
  const rows: SecurityCheckResult[] = [];
  for (const [port, tool] of AI_DEV_PORTS) {
    const hosts = [
      ...new Set(
        listeners.filter((l) => l.port === port && !isLoopbackHost(l.host)).map((l) => l.host),
      ),
    ];
    if (hosts.length === 0) continue;
    const shown = hosts.map((h) => (h === "*" ? "all interfaces" : h)).join(", ");
    rows.push({
      category: "exposure",
      name: `${tool} port ${port}`,
      status: "warn",
      severity: "medium",
      hasFindings: true,
      expectedReportedFindingCount: hosts.length,
      findingSources: hosts.map((host) => {
        const address = host.includes(":") ? `[${host}]` : host;
        return {
          severity: "medium",
          evidence: reportedFindingLabels(undefined, `TCP listener ${address}:${port}`),
        };
      }),
      detail: `port ${port} (${tool} default) is listening on ${shown}, not only 127.0.0.1: other hosts on the network can reach it. kit matched the port, not the process`,
      suggestion: `bind the server to 127.0.0.1 (for example --host 127.0.0.1), or firewall port ${port}`,
    });
  }
  if (rows.length > 0) return rows;
  const ports = [...AI_DEV_PORTS.keys()].join(", ");
  return [
    {
      category: "exposure",
      name,
      status: "pass",
      detail: `no listener on a non-loopback interface on ports ${ports}`,
    },
  ];
}
