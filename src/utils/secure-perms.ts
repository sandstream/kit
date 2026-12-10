// Cross-platform "restrict to the current user" for sensitive files and directories.
//
// Ordinary helpers are fail-soft because many callers protect data only after a successful
// write. Authority-bearing callers use strict variants and verify the ACL before trusting a
// local marker.
import * as cp from "node:child_process";
import { chmodSync, readFileSync, statSync } from "node:fs";
import { type as osType } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  MessageChannel,
  Worker,
  isMainThread,
  parentPort,
  receiveMessageOnPort,
  workerData,
  type MessagePort,
} from "node:worker_threads";

type PrivatePathKind = "file" | "dir";

type WorkerVerdict =
  { status: "private" } | { status: "not_private" } | { status: "err"; detail: string };

type WorkerRequest =
  | {
      mode: "sync";
      syncId: number;
      systemRoot: string;
      path: string;
      kind: PrivatePathKind;
      repair: boolean;
      state: Int32Array;
    }
  | {
      mode: "async";
      reqId: number;
      systemRoot: string;
      path: string;
      kind: PrivatePathKind;
      repair: boolean;
    };

interface WorkerInitData {
  kitWindowsAclWorker: true;
  encodedScript: string;
  syncPort: MessagePort;
  asyncPort: MessagePort;
}

const ACL_TIMEOUT_MS = 10_000;
const INITIAL_EXEC_FILE_SYNC = cp.execFileSync;
const INITIAL_PROCESS_ENV: NodeJS.ProcessEnv = { ...process.env };
const IS_NATIVE_WINDOWS = osType() === "Windows_NT";
const WORKER_SCRIPT_PATH = fileURLToPath(import.meta.url);

let cachedEncodedScript: string | undefined;

function windowsAclScript(): string {
  return readFileSync(new URL("../../scripts/windows-private-acl.ps1", import.meta.url), "utf8");
}

function encodedWindowsAclScript(): string {
  cachedEncodedScript ??= Buffer.from(windowsAclScript(), "utf16le").toString("base64");
  return cachedEncodedScript;
}

function windowsPowerShellPath(systemRoot: string): string {
  // Absolute system path avoids PATH search for an authority-bearing subprocess.
  return join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

function windowsAclErrorDetail(error: unknown): string {
  if (!error || typeof error !== "object" || !("stderr" in error)) return "";
  const stderr = (error as { stderr?: unknown }).stderr;
  const detail = Buffer.isBuffer(stderr) ? stderr.toString("utf8") : String(stderr ?? "");
  return detail.replaceAll(/\s+/g, " ").trim().slice(0, 500);
}

function posixPathIsControlled(path: string, kind: PrivatePathKind): boolean {
  const info = statSync(path, { bigint: true });
  const uid = process.getuid?.();
  return (
    (kind === "file" ? info.isFile() : info.isDirectory()) &&
    (info.mode & 0o022n) === 0n &&
    (uid === undefined || info.uid === BigInt(uid))
  );
}

function securePrivatePath(path: string, kind: PrivatePathKind): void {
  if (process.platform === "win32") windowsAcl(path, kind, true);
  else chmodSync(path, kind === "file" ? 0o600 : 0o700);
}

function privatePathIsControlled(path: string, kind: PrivatePathKind): boolean {
  try {
    return process.platform === "win32"
      ? windowsAcl(path, kind, false)
      : posixPathIsControlled(path, kind);
  } catch {
    return false;
  }
}

/** Establish owner-only access or throw. Used where filesystem integrity grants authority. */
export function secureFileStrict(path: string): void {
  securePrivatePath(path, "file");
}

/** Establish the same owner-only access without blocking concurrent writes. */
export async function secureFileStrictAsync(path: string): Promise<void> {
  if (process.platform !== "win32") {
    secureFileStrict(path);
    return;
  }
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  if (!systemRoot) throw new Error("Cannot establish Windows ACL: SystemRoot is unavailable");
  if (usePersistentWindowsAcl()) {
    const verdict = await requestWindowsAclAsync(systemRoot, path, "file", true);
    if (verdict.status === "private") return;
    if (verdict.status === "err") throw aclEstablishError(path, { stderr: verdict.detail });
    throw new Error(`Cannot verify owner-only Windows ACL for ${path}`);
  }
  const command = windowsAclCommand(path, "file", true);
  if (!command) throw new Error("Cannot establish Windows ACL: SystemRoot is unavailable");
  let output: string;
  try {
    ({ stdout: output } = await promisify(cp.execFile)(
      command.file,
      command.args,
      command.options,
    ));
  } catch (error) {
    throw aclEstablishError(path, error);
  }
  if (output.trim() !== "PRIVATE")
    throw new Error(`Cannot verify owner-only Windows ACL for ${path}`);
}

/** Establish owner-only directory access or throw. */
export function secureDirStrict(path: string): void {
  securePrivatePath(path, "dir");
}

export function privateFileIsControlled(path: string): boolean {
  return privatePathIsControlled(path, "file");
}

export function privateDirIsControlled(path: string): boolean {
  return privatePathIsControlled(path, "dir");
}

/** Restrict a sensitive file; fail-soft for callers whose primary write already succeeded. */
export function secureFile(path: string): void {
  try {
    secureFileStrict(path);
  } catch {
    // Authority-bearing callers use secureFileStrict and fail closed.
  }
}

/** Restrict a sensitive directory; fail-soft for ordinary storage hardening. */
export function secureDir(path: string): void {
  try {
    secureDirStrict(path);
  } catch {
    // Authority-bearing callers use secureDirStrict and fail closed.
  }
}

function windowsAclCommand(path: string, kind: PrivatePathKind, repair: boolean) {
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  if (!systemRoot) return undefined;
  return {
    file: windowsPowerShellPath(systemRoot),
    args: [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      encodedWindowsAclScript(),
    ],
    options: {
      encoding: "utf8" as const,
      timeout: ACL_TIMEOUT_MS,
      env: {
        ...process.env,
        KIT_PRIVATE_ACL_PATH: path,
        KIT_PRIVATE_ACL_KIND: kind,
        KIT_PRIVATE_ACL_REPAIR: repair ? "1" : "0",
      },
    },
  };
}

function aclEstablishError(path: string, error: unknown): Error {
  const detail = windowsAclErrorDetail(error);
  return new Error(
    `Cannot establish owner-only Windows ACL for ${path}${detail ? `: ${detail}` : ""}`,
    {
      cause: error,
    },
  );
}

function usePersistentWindowsAcl(): boolean {
  if (process.env.KIT_WINDOWS_ACL_SINGLE_SHOT === "1") return false;
  if (process.env.KIT_WINDOWS_ACL_WORKER === "1") return true;
  return IS_NATIVE_WINDOWS && cp.execFileSync === INITIAL_EXEC_FILE_SYNC;
}

interface AclWorkerClient {
  worker: Worker;
  syncPort: MessagePort;
  asyncPort: MessagePort;
  nextId: number;
  pendingAsync: Map<number, (verdict: WorkerVerdict) => void>;
}

let activeClient: AclWorkerClient | null = null;

function teardownClient(client: AclWorkerClient, detail: string): void {
  if (activeClient === client) activeClient = null;
  const callbacks = [...client.pendingAsync.values()];
  client.pendingAsync.clear();
  client.asyncPort.close();
  client.syncPort.close();
  void client.worker.terminate();
  for (const resolve of callbacks) resolve({ status: "err", detail });
}

const LOADER_HOOK_RE = /^--(?:import|loader)$/;
const LOADER_INLINE_RE = /^--(?:import|loader)=/;

function workerExecArgv(scriptPath: string, argv: readonly string[]): string[] {
  if (!scriptPath.endsWith(".ts")) return [];
  const out: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (LOADER_HOOK_RE.test(arg) && argv[i + 1]) {
      out.push(arg, argv[i + 1]!);
      i++;
    } else if (LOADER_INLINE_RE.test(arg)) {
      out.push(arg);
    }
  }
  return out;
}

function ensureAclWorkerClient(): AclWorkerClient {
  if (activeClient) return activeClient;
  const syncChannel = new MessageChannel();
  const asyncChannel = new MessageChannel();
  const initData: WorkerInitData = {
    kitWindowsAclWorker: true,
    encodedScript: encodedWindowsAclScript(),
    syncPort: syncChannel.port2,
    asyncPort: asyncChannel.port2,
  };
  const worker = new Worker(WORKER_SCRIPT_PATH, {
    env: INITIAL_PROCESS_ENV,
    execArgv: workerExecArgv(WORKER_SCRIPT_PATH, process.execArgv),
    workerData: initData,
    transferList: [syncChannel.port2, asyncChannel.port2],
  });
  syncChannel.port1.unref();
  const client: AclWorkerClient = {
    worker,
    syncPort: syncChannel.port1,
    asyncPort: asyncChannel.port1,
    nextId: 0,
    pendingAsync: new Map(),
  };
  asyncChannel.port1.on("message", (msg: { reqId: number; verdict: WorkerVerdict }) => {
    const done = client.pendingAsync.get(msg.reqId);
    if (!done) return;
    client.pendingAsync.delete(msg.reqId);
    if (client.pendingAsync.size === 0) {
      client.asyncPort.unref();
      client.worker.unref();
    }
    done(msg.verdict);
  });
  asyncChannel.port1.unref();
  worker.on("error", (err) => teardownClient(client, err.message));
  worker.on("exit", (code) => teardownClient(client, `Windows ACL worker exited (${code})`));
  worker.unref();
  activeClient = client;
  return client;
}

function requestWindowsAclSync(
  systemRoot: string,
  path: string,
  kind: PrivatePathKind,
  repair: boolean,
): WorkerVerdict {
  const client = ensureAclWorkerClient();
  const syncId = ++client.nextId;
  const state = new Int32Array(new SharedArrayBuffer(4));
  const msg: WorkerRequest = { mode: "sync", syncId, systemRoot, path, kind, repair, state };
  client.worker.postMessage(msg);
  const wait = Atomics.wait(state, 0, 0, ACL_TIMEOUT_MS);
  let matched: WorkerVerdict | undefined;
  let queued = receiveMessageOnPort(client.syncPort);
  while (queued !== undefined) {
    const payload = queued.message as { syncId: number; verdict: WorkerVerdict };
    if (payload.syncId === syncId) matched = payload.verdict;
    queued = receiveMessageOnPort(client.syncPort);
  }
  if (wait === "timed-out" || !matched) {
    teardownClient(client, "Windows ACL worker timed out");
    return { status: "err", detail: "Windows ACL worker timed out" };
  }
  return matched;
}

function requestWindowsAclAsync(
  systemRoot: string,
  path: string,
  kind: PrivatePathKind,
  repair: boolean,
): Promise<WorkerVerdict> {
  const client = ensureAclWorkerClient();
  const reqId = ++client.nextId;
  client.worker.ref();
  client.asyncPort.ref();
  return new Promise<WorkerVerdict>((resolve) => {
    const timer = setTimeout(() => {
      if (!client.pendingAsync.has(reqId)) return;
      teardownClient(client, "Windows ACL worker timed out");
    }, ACL_TIMEOUT_MS);
    timer.unref();
    client.pendingAsync.set(reqId, (verdict) => {
      clearTimeout(timer);
      resolve(verdict);
    });
    const msg: WorkerRequest = { mode: "async", reqId, systemRoot, path, kind, repair };
    client.worker.postMessage(msg);
  });
}

function windowsAcl(path: string, kind: PrivatePathKind, repair: boolean): boolean {
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  if (!systemRoot) {
    if (repair) throw new Error("Cannot establish Windows ACL: SystemRoot is unavailable");
    return false;
  }
  if (usePersistentWindowsAcl()) {
    const verdict = requestWindowsAclSync(systemRoot, path, kind, repair);
    if (verdict.status === "private") return true;
    if (!repair) return false;
    if (verdict.status === "err") throw aclEstablishError(path, { stderr: verdict.detail });
    throw new Error(`Cannot verify owner-only Windows ACL for ${path}`);
  }
  try {
    const command = windowsAclCommand(path, kind, repair);
    if (
      command &&
      cp
        .execFileSync(command.file, command.args, {
          ...command.options,
          stdio: ["ignore", "pipe", "pipe"],
        })
        .trim() === "PRIVATE"
    )
      return true;
  } catch (err) {
    if (repair) throw aclEstablishError(path, err);
    return false;
  }
  if (repair) throw new Error(`Cannot verify owner-only Windows ACL for ${path}`);
  return false;
}

// --- Persistent background worker loop (runs off the main thread) ---

interface InflightCall {
  timer: ReturnType<typeof setTimeout>;
  finish: (verdict: WorkerVerdict) => void;
}

interface PowerShellServer {
  systemRoot: string;
  child: cp.ChildProcessWithoutNullStreams;
  inflight: Map<number, InflightCall>;
  stdoutRest: string;
  stderrTail: string;
}

function parseServerLine(line: string): { id: number; verdict: WorkerVerdict } | null {
  const parts = line.split("\t");
  const id = Number(parts[0]);
  if (!Number.isInteger(id) || id <= 0) return null;
  if (parts[1] === "PRIVATE") return { id, verdict: { status: "private" } };
  if (parts[1] === "NOT_PRIVATE") return { id, verdict: { status: "not_private" } };
  if (parts[1] === "ERR") {
    let detail = "PowerShell ACL error";
    try {
      detail = Buffer.from(parts[2] ?? "", "base64").toString("utf8") || detail;
    } catch {
      // Keep fallback detail on malformed base64.
    }
    return { id, verdict: { status: "err", detail } };
  }
  return { id, verdict: { status: "err", detail: `Unexpected ACL response: ${parts[1] ?? ""}` } };
}

function drainServer(target: PowerShellServer, detail: string): void {
  const entries = [...target.inflight.values()];
  target.inflight.clear();
  for (const entry of entries) {
    clearTimeout(entry.timer);
    entry.finish({ status: "err", detail });
  }
}

function handleServerStdout(current: PowerShellServer, chunk: Buffer): void {
  current.stdoutRest += chunk.toString("utf8");
  const lines = current.stdoutRest.split(/\r?\n/);
  current.stdoutRest = lines.pop() ?? "";
  for (const line of lines) {
    if (!line) continue;
    const parsed = parseServerLine(line);
    if (!parsed) continue;
    const pending = current.inflight.get(parsed.id);
    if (!pending) continue;
    current.inflight.delete(parsed.id);
    clearTimeout(pending.timer);
    pending.finish(parsed.verdict);
  }
}

function spawnPowerShellServer(
  systemRoot: string,
  encodedScript: string,
  onClearCurrent: (srv: PowerShellServer) => void,
): PowerShellServer {
  // Anchor cwd to systemRoot so the long-lived helper never holds a Win32 handle on a caller's temp directory.
  const child = cp.spawn(
    windowsPowerShellPath(systemRoot),
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedScript],
    {
      cwd: systemRoot,
      env: {
        ...process.env,
        SystemRoot: systemRoot,
        WINDIR: systemRoot,
        KIT_PRIVATE_ACL_SERVER: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    },
  );
  child.unref();
  const current: PowerShellServer = {
    systemRoot,
    child,
    inflight: new Map(),
    stdoutRest: "",
    stderrTail: "",
  };
  child.stderr.on("data", (chunk: Buffer) => {
    current.stderrTail = `${current.stderrTail}${chunk.toString("utf8")}`.slice(-500);
  });
  child.stdout.on("data", (chunk: Buffer) => handleServerStdout(current, chunk));
  const onDead = (reason: string) => {
    onClearCurrent(current);
    drainServer(current, current.stderrTail.trim() || reason);
  };
  child.on("error", (err) => onDead(err.message));
  child.on("exit", (code) => onDead(`PowerShell ACL server exited (${code ?? "signal"})`));
  child.on("close", (code) => onDead(`PowerShell ACL server exited (${code ?? "signal"})`));
  return current;
}

function replyFromWorker(init: WorkerInitData, req: WorkerRequest, verdict: WorkerVerdict): void {
  if (req.mode === "sync") {
    init.syncPort.postMessage({ syncId: req.syncId, verdict });
    Atomics.store(req.state, 0, 1);
    Atomics.notify(req.state, 0);
  } else {
    init.asyncPort.postMessage({ reqId: req.reqId, verdict });
  }
}

function runWindowsAclWorker(port: MessagePort, init: WorkerInitData): void {
  let server: PowerShellServer | null = null;
  let seq = 0;

  const stopServer = (detail?: string) => {
    if (!server) return;
    const old = server;
    server = null;
    old.child.kill();
    if (detail) drainServer(old, detail);
  };

  const ensureServer = (systemRoot: string): PowerShellServer => {
    if (
      server &&
      server.systemRoot === systemRoot &&
      server.child.exitCode === null &&
      !server.child.killed
    ) {
      return server;
    }
    stopServer("PowerShell ACL server restarted");
    server = spawnPowerShellServer(systemRoot, init.encodedScript, (dead) => {
      if (server === dead) server = null;
    });
    return server;
  };

  port.on("message", (req: WorkerRequest) => {
    let srv: PowerShellServer;
    try {
      srv = ensureServer(req.systemRoot);
    } catch (err) {
      replyFromWorker(init, req, {
        status: "err",
        detail: err instanceof Error ? err.message : String(err),
      });
      return;
    }
    const id = ++seq;
    const timer = setTimeout(() => {
      if (!srv.inflight.delete(id)) return;
      if (server === srv) stopServer("Windows ACL helper timed out");
      else drainServer(srv, "Windows ACL helper timed out");
      replyFromWorker(init, req, { status: "err", detail: "Windows ACL helper timed out" });
    }, ACL_TIMEOUT_MS);
    timer.unref();
    srv.inflight.set(id, { timer, finish: (verdict) => replyFromWorker(init, req, verdict) });
    const b64Path = Buffer.from(req.path, "utf8").toString("base64");
    srv.child.stdin.write(`${id}\t${req.kind}\t${req.repair ? "1" : "0"}\t${b64Path}\n`, (err) => {
      if (!err || !srv.inflight.delete(id)) return;
      clearTimeout(timer);
      if (server === srv) stopServer(err.message);
      replyFromWorker(init, req, { status: "err", detail: err.message });
    });
  });
}

if (
  !isMainThread &&
  parentPort &&
  typeof workerData === "object" &&
  workerData !== null &&
  (workerData as { kitWindowsAclWorker?: unknown }).kitWindowsAclWorker === true
) {
  runWindowsAclWorker(parentPort, workerData as WorkerInitData);
}
