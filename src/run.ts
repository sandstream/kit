import { execFile, spawn, type ChildProcess } from "node:child_process";
import { readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { parse as parseToml } from "smol-toml";
import { parseEnvFile } from "./env-inspect.js";
import { mergeInjected, resolveInjectedSecrets } from "./run-inject.js";
import { recordSecretRead } from "./secrets-read-record.js";
import {
  createRedactingLineWriter,
  redactSecrets,
  secretValuesFromEnv,
} from "./utils/redactSecrets.js";

export interface RunOptions {
  /** Command and arguments to execute */
  commandArgs: string[];
  /** Project directory (defaults to cwd) */
  cwd?: string;
  /** Environment variable overrides (e.g., from .kit.toml) */
  envOverrides?: Record<string, string>;
  /** Inherit parent process environment */
  inheritEnv?: boolean;
  /** Stream redacted child output to this process (default true). Disable for protocol servers. */
  streamOutput?: boolean;
  /** Child standard input (default inherit). Protocol servers must use ignore. */
  stdin?: "inherit" | "ignore";
  /** Stop the process tree after this many ms, plus at most 1000ms for cleanup. 0 disables. */
  timeoutMs?: number;
  /** Cap captured stdout+stderr; kill once exceeded (default 10 MiB). 0 disables. */
  maxOutputBytes?: number;
  /** `[governance.agent]`, stamped on the record of the `.env.local` names handed to the child. */
  agent?: { id?: string; name?: string };
  /**
   * Resolve `[secrets.keys]` and pass them only in the child's environment (`kit run --inject`).
   * `.env.local` is then neither read nor written; an unresolved key stops the run.
   */
  inject?: boolean;
  consumer?: string;
}

export interface RunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  /** True when the subprocess was killed for exceeding timeoutMs. */
  timedOut?: boolean;
  /** True when output was capped at maxOutputBytes and the process killed. */
  truncated?: boolean;
}

export async function requireWorkingDirectory(cwd?: string): Promise<string> {
  const workDir = cwd ?? process.cwd();
  let directory;
  try {
    directory = await stat(workDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT")
      throw new Error(`working directory ${workDir} does not exist`, { cause: error });
    throw error;
  }
  if (!directory.isDirectory()) throw new Error(`working directory ${workDir} is not a directory`);
  return workDir;
}

/** Default wall-clock limit for a subprocess (2 minutes). */
const DEFAULT_TIMEOUT_MS = 120_000;
/** Default cap on combined captured output (10 MiB). */
const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024;
const CLEANUP_TIMEOUT_MS = 1000;
type RunSignal = "SIGINT" | "SIGTERM";
type StopRun = (signal: RunSignal) => Promise<void>;
const activeRuns = new Set<StopRun>();
let parentSignal: RunSignal | undefined;
const onInterrupt = (): void => stopActiveRuns("SIGINT");
const onTerminate = (): void => stopActiveRuns("SIGTERM");

function removeSignalHandlers(): void {
  process.off("SIGINT", onInterrupt);
  process.off("SIGTERM", onTerminate);
}

function stopActiveRuns(signal: RunSignal): void {
  if (parentSignal) return;
  parentSignal = signal;
  const restoreDefaultExit = process.listenerCount(signal) === 1;
  // One listener coordinates concurrent runs. No command can exit the parent
  // while another command still owns a process tree that needs cleanup.
  void Promise.all([...activeRuns].map((stop) => stop(signal))).then(() => {
    removeSignalHandlers();
    parentSignal = undefined;
    if (restoreDefaultExit) process.kill(process.pid, signal);
  });
}

function registerRun(stop: StopRun): () => void {
  activeRuns.add(stop);
  if (activeRuns.size === 1) {
    process.on("SIGINT", onInterrupt);
    process.on("SIGTERM", onTerminate);
  }
  return () => {
    activeRuns.delete(stop);
    if (activeRuns.size === 0 && !parentSignal) removeSignalHandlers();
  };
}

/** POSIX descendants must stay in the process group. Windows needs a live parent. */
async function terminateProcessTree(
  child: ChildProcess,
  signal?: RunSignal,
): Promise<string | undefined> {
  if (!child.pid) return;
  if (process.platform === "win32") {
    if (child.exitCode !== null || child.signalCode !== null) {
      return "descendant cleanup unavailable after the parent exited";
    }
    return new Promise((resolveKill) => {
      execFile(
        resolve(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe"),
        ["/PID", String(child.pid), "/T", "/F"],
        { timeout: CLEANUP_TIMEOUT_MS, killSignal: "SIGKILL", windowsHide: true },
        (error) => {
          if (error) {
            child.kill("SIGKILL");
            resolveKill("process-tree termination could not be confirmed; descendants may remain");
          } else resolveKill(undefined);
        },
      );
    });
  }
  try {
    if (signal) {
      process.kill(-child.pid, signal);
      await new Promise<void>((resolveGrace) => setTimeout(resolveGrace, 250));
    }
    process.kill(-child.pid, "SIGKILL");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") {
      child.kill("SIGKILL");
      return "process-group termination failed; descendants may remain";
    }
  }
}

/** Values kit must redact: secret-shaped env values, plus every value declared in `[secrets.keys]`. */
interface KnownSecrets {
  known: string[];
  declared: string[];
}

/**
 * Values of the keys `.kit.toml` declares in `[secrets.keys]`, whatever their names: kit wrote them
 * to `.env.local` itself, so it holds them and must not log them. An unreadable config declares none;
 * the governed path refuses an invalid config before this runs.
 */
async function declaredSecretValues(cwd: string, env: Record<string, string>): Promise<string[]> {
  let keys: Record<string, { value?: unknown }>;
  try {
    const raw = parseToml(await readFile(resolve(cwd, ".kit.toml"), "utf-8")) as {
      secrets?: { keys?: Record<string, { value?: unknown }> };
    };
    keys = raw.secrets?.keys ?? {};
  } catch {
    return [];
  }
  const values: unknown[] = [];
  for (const [name, declaration] of Object.entries(keys))
    values.push(env[name], declaration?.value);
  return values.filter((value): value is string => typeof value === "string" && value !== "");
}

/** The `.env.local` names not overridden, merged into `env`. A missing file adds none. */
async function mergeEnvLocal(
  cwd: string,
  env: Record<string, string>,
  overrides: Record<string, string>,
): Promise<string[]> {
  try {
    const parsed = parseEnvFile(await readFile(resolve(cwd, ".env.local"), "utf-8"));
    Object.assign(env, parsed);
    return Object.keys(parsed).filter((name) => !Object.hasOwn(overrides, name));
  } catch {
    return []; // .env.local is optional.
  }
}

/** With `injected` (`kit run --inject`), those values replace `.env.local`, which is not read. */
async function loadCommandEnvironment(
  cwd: string,
  inheritEnv: boolean,
  overrides: Record<string, string>,
  injected?: ReadonlyMap<string, string>,
  exclude?: Set<string>,
): Promise<{ env: Record<string, string>; knownSecrets: KnownSecrets; fromEnvLocal: string[] }> {
  const inherited = inheritEnv ? { ...(process.env as Record<string, string>) } : {};
  if (exclude?.size) {
    const fold = (s: string) => (process.platform === "win32" ? s.toUpperCase() : s);
    const declared = new Set([...exclude].map(fold));
    for (const name of Object.keys(inherited)) if (declared.has(fold(name))) delete inherited[name];
    if (Object.keys(overrides).some((name) => declared.has(fold(name))))
      throw new Error("Cannot override a consumer credential.");
  }
  const env = injected ? mergeInjected(inherited, injected) : inherited;
  const fromEnvLocal = injected ? [] : await mergeEnvLocal(cwd, env, overrides);
  Object.assign(env, overrides);
  const knownSecrets = {
    known: secretValuesFromEnv(env),
    declared: await declaredSecretValues(cwd, env),
  };
  return { env, knownSecrets, fromEnvLocal };
}

/** Redact raw arguments before a caller adds display quotes or JSON escapes. */
export async function redactArgumentsForEnvironment(
  commandArgs: readonly string[],
  cwd = process.cwd(),
  options: Pick<RunOptions, "envOverrides" | "inheritEnv"> = {},
): Promise<string[]> {
  const { knownSecrets } = await loadCommandEnvironment(
    cwd,
    options.inheritEnv ?? true,
    options.envOverrides ?? {},
  );
  return commandArgs.map((arg) => redactSecrets(arg, knownSecrets.known, knownSecrets.declared));
}

type ProcessOptions = Required<
  Pick<
    RunOptions,
    "commandArgs" | "cwd" | "streamOutput" | "stdin" | "timeoutMs" | "maxOutputBytes"
  >
>;
type OutputStream = "stdout" | "stderr";

/** Decode, cap, redact, and forward both child output streams. */
class CommandOutput {
  private readonly text = { stdout: "", stderr: "" };
  private readonly decoders = {
    stdout: new StringDecoder("utf8"),
    stderr: new StringDecoder("utf8"),
  };
  private readonly writers: Record<OutputStream, ReturnType<typeof createRedactingLineWriter>>;
  private captured = 0;

  constructor(
    private readonly maxBytes: number,
    private readonly stream: boolean,
    private readonly secrets: KnownSecrets,
  ) {
    const { known, declared } = secrets;
    this.writers = {
      stdout: createRedactingLineWriter(
        (text) => {
          if (stream) process.stdout.write(text);
        },
        known,
        declared,
      ),
      stderr: createRedactingLineWriter(
        (text) => {
          if (stream) process.stderr.write(text);
        },
        known,
        declared,
      ),
    };
  }

  private appendText(target: OutputStream, text: string): void {
    this.text[target] += text;
    this.writers[target].append(text);
  }

  /** Return true only when the chunk exceeds the shared byte cap. */
  append(target: OutputStream, chunk: Buffer): boolean {
    const remaining = this.maxBytes > 0 ? this.maxBytes - this.captured : Infinity;
    const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
    this.appendText(target, this.decoders[target].write(slice));
    this.captured += slice.length;
    return this.maxBytes > 0 && chunk.length > remaining;
  }

  private redact(text: string): string {
    return redactSecrets(text, this.secrets.known, this.secrets.declared);
  }

  private flush(): void {
    this.writers.stdout.flush();
    this.writers.stderr.flush();
  }

  finish(discardIncomplete: boolean, diagnostics: string[]): Pick<RunResult, "stdout" | "stderr"> {
    // Limits can cut a valid character mid-sequence. Ordinary EOF still replaces invalid bytes.
    if (!discardIncomplete) {
      this.appendText("stdout", this.decoders.stdout.end());
      this.appendText("stderr", this.decoders.stderr.end());
    }
    for (const detail of diagnostics) this.appendText("stderr", `\n[kit] ${detail}`);
    this.flush();
    return {
      stdout: this.redact(this.text.stdout),
      stderr: this.redact(this.text.stderr),
    };
  }

  spawnError(error: Error): RunResult {
    this.flush();
    const message = this.redact(error.message);
    if (this.stream) console.error(`Failed to execute command: ${message}`);
    return { exitCode: 127, stdout: "", stderr: message };
  }
}

/** Own one child's limits, signal registration, completion, and bounded cleanup. */
class CommandProcess {
  private readonly child: ChildProcess;
  private readonly output: CommandOutput;
  private readonly timer: NodeJS.Timeout | null;
  private readonly unregister: () => void;
  private cleanupTimer: NodeJS.Timeout | undefined;
  private timedOut = false;
  private truncated = false;
  private settled = false;
  private stopping = false;
  private killPending = false;
  private closed = false;
  private closeExitCode: number | null = null;
  private cleanupIssue: string | undefined;
  private interrupted: RunSignal | undefined;
  private notifyStopped!: () => void;
  private resolveResult!: (result: RunResult) => void;
  private readonly stopped = new Promise<void>((resolve) => {
    this.notifyStopped = resolve;
  });
  readonly result = new Promise<RunResult>((resolve) => {
    this.resolveResult = resolve;
  });

  constructor(
    private readonly opts: ProcessOptions,
    env: Record<string, string>,
    knownSecrets: KnownSecrets,
  ) {
    const [command, ...args] = opts.commandArgs;
    this.child = spawn(command, args, {
      cwd: opts.cwd,
      env,
      stdio: [opts.stdin, "pipe", "pipe"],
      detached: process.platform !== "win32",
      windowsHide: true,
    });
    this.output = new CommandOutput(opts.maxOutputBytes, opts.streamOutput, knownSecrets);
    // Keep the timer active after the leader exits until its pipes close.
    this.timer =
      opts.timeoutMs > 0
        ? setTimeout(() => {
            this.timedOut = true;
            this.stop();
          }, opts.timeoutMs)
        : null;
    this.timer?.unref();
    this.unregister = registerRun((signal) => this.interrupt(signal));
    this.child.stdout?.on("data", (chunk: Buffer) => this.capture("stdout", chunk));
    this.child.stderr?.on("data", (chunk: Buffer) => this.capture("stderr", chunk));
    this.child.on("close", (code) => this.onClose(code));
    this.child.on("error", (error) => this.onError(error));
  }

  private interrupt(signal: RunSignal): Promise<void> {
    this.interrupted = signal;
    this.stop();
    return this.stopped;
  }

  private stop(): void {
    if (this.stopping || this.settled) return;
    this.stopping = true;
    if (this.timer) clearTimeout(this.timer);
    this.cleanupTimer = setTimeout(() => this.forceCleanup(), CLEANUP_TIMEOUT_MS);
    this.killPending = true;
    void terminateProcessTree(this.child, this.interrupted)
      .catch(() => {
        this.child.kill("SIGKILL");
        return "process-tree termination failed; descendants may remain";
      })
      .then((issue) => {
        this.cleanupIssue ??= issue;
        this.killPending = false;
        if (this.closed) this.complete(this.closeExitCode);
      });
  }

  private forceCleanup(): void {
    // Escaped descendants can retain pipes. They must not make this wait unbounded.
    this.cleanupIssue ??= "cleanup deadline reached; output pipes closed; descendants may remain";
    this.child.stdout?.destroy();
    this.child.stderr?.destroy();
    this.child.unref();
    this.complete(this.closeExitCode);
  }

  private capture(target: OutputStream, chunk: Buffer): void {
    if (this.stopping || this.settled) return;
    if (this.output.append(target, chunk)) {
      this.truncated = true;
      this.stop();
    }
  }

  private finish(result: RunResult): void {
    if (this.settled) return;
    this.settled = true;
    if (this.timer) clearTimeout(this.timer);
    clearTimeout(this.cleanupTimer);
    this.unregister();
    this.notifyStopped();
    this.resolveResult(result);
  }

  private diagnostics(): string[] {
    const details: string[] = [];
    if (this.interrupted) {
      details.push(`command interrupted by ${this.interrupted}; termination requested`);
    } else if (this.timedOut) {
      details.push(`command timed out after ${this.opts.timeoutMs}ms; termination requested`);
    } else if (this.truncated) {
      details.push(
        `output exceeded ${this.opts.maxOutputBytes} bytes; termination requested, output truncated`,
      );
    }
    if (this.cleanupIssue) details.push(this.cleanupIssue);
    return details;
  }

  private exitCode(code: number | null): number {
    if (this.interrupted) return this.interrupted === "SIGINT" ? 130 : 143;
    // A normal exit can race with a limit. Exceeding a limit still means failure.
    return this.timedOut || this.truncated ? 124 : (code ?? 1);
  }

  private complete(code: number | null): void {
    if (this.settled) return;
    const discardIncomplete = this.timedOut || this.truncated || this.interrupted !== undefined;
    this.finish({
      exitCode: this.exitCode(code),
      ...this.output.finish(discardIncomplete, this.diagnostics()),
      ...(this.timedOut && { timedOut: true }),
      ...(this.truncated && { truncated: true }),
    });
  }

  private onClose(code: number | null): void {
    this.closed = true;
    this.closeExitCode = code;
    if (!this.killPending) this.complete(code);
  }

  private onError(error: Error): void {
    if (this.stopping) {
      this.cleanupIssue = "process termination failed; descendants may remain";
      return;
    }
    this.finish(this.output.spawnError(error));
  }
}

/** Execute a command with parent environment, optional .env.local or injected secrets, and overrides. */
export async function executeCommand(opts: RunOptions): Promise<RunResult> {
  const {
    commandArgs,
    cwd = process.cwd(),
    envOverrides = {},
    inheritEnv = true,
    streamOutput = true,
    stdin = "inherit",
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
  } = opts;
  if (commandArgs.length === 0) throw new Error("No command provided");
  // Resolved and recorded as `secrets.read` via "kit run" before the child exists; throws if not.
  if (opts.consumer !== undefined && !opts.inject)
    throw new Error("Consumer selection requires injection.");
  const exclude = new Set<string>();
  const injected = opts.inject
    ? await resolveInjectedSecrets(cwd, opts.consumer, exclude)
    : undefined;
  const { env, knownSecrets, fromEnvLocal } = await loadCommandEnvironment(
    cwd,
    inheritEnv,
    envOverrides,
    injected,
    exclude,
  );
  if (parentSignal) throw new Error(`Cannot start a command during ${parentSignal} cleanup`);
  // The names kit hands the child from .env.local, recorded before the spawn; unrecordable → throw.
  await recordSecretRead(
    { keys: fromEnvLocal, storeOf: () => ".env.local", via: "kit run" },
    { cwd, agent: opts.agent },
  );
  return new CommandProcess(
    { commandArgs, cwd, streamOutput, stdin, timeoutMs, maxOutputBytes },
    env,
    knownSecrets,
  ).result;
}
