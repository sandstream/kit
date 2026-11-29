/**
 * Is the wired gate kit? `enforcement gate liveness` checks that a gate command parses, is
 * absolute and is executable; `enforcement evidence` runs its negative controls against kit's own
 * build. Neither looked at what the wired command is, so a settings entry pointing at any
 * executable that exits 0 passed both (kit-research `verify-against-real-state-vs-kit`).
 *
 * This resolves each gate command to the kit entrypoint it would start, by reading files only:
 *   - `node <cli.js> …`;
 *   - a kit-managed wrapper (POSIX or `.cmd`) whose exec line names node and a `cli.js`;
 *   - a link or npm shim that resolves to a `cli.js`.
 * The entrypoint counts as kit when the nearest `package.json` above it is named `sandstream-kit`.
 * Nothing the settings file names is executed: the file is repository content.
 */
import {
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";

import {
  GATE_SUBCOMMANDS,
  commandIncludesSubcommand,
  expandHomePath,
  kitVersionAt,
  parseHookCommand,
} from "./agent-config-hook-liveness.js";
import { claudeManagedDir } from "./agent-rule-sources.js";
import { matcherSelects } from "./gate-bash-matcher.js";
import { resolveGateProofCommand, type GateProofCommand } from "./gate-proof-command.js";
import { gateCommandsIn, readGateSettingsForProof } from "./gate-settings.js";
import { WRAPPER_MARKER } from "./kit-wrapper.js";
import { readRegularFileDigest, sameFileObservation } from "./regular-file-digest.js";

export type GateIdentity =
  | { command: string; kit: true; version: string; cliPath: string }
  | { command: string; kit: false; target: string; why: string };

const WRAPPER_READ_LIMIT = 64 * 1024;

function realOrSelf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

/** A small file's text, read through one descriptor (size and content from the same file), or null. */
function readSmall(path: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    if (fstatSync(fd).size > WRAPPER_READ_LIMIT) return null;
    return readFileSync(fd, "utf-8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** The node + cli.js a kit-managed wrapper runs, or null when `path` is not one. */
function wrapperEntry(path: string): string | null {
  const body = readSmall(path);
  if (body === null || !body.includes(WRAPPER_MARKER)) return null;
  const posix = body.match(/exec "[^"]+" "([^"]+)" "\$@"/);
  if (posix) return posix[1];
  const cmd = body.match(/^"[^"]+" "([^"]+)" %\*\s*$/m);
  return cmd ? cmd[1] : null;
}

/** The cli.js an npm `.cmd` shim runs (`"%dp0%\…\cli.js"`), resolved against the shim's folder. */
function npmCmdShimEntry(path: string): string | null {
  if (!/\.cmd$/i.test(path)) return null;
  const body = readSmall(path);
  const m = body?.match(/"%~?dp0%?\\?([^"]*?cli\.js)"/i);
  return m ? resolve(dirname(path), m[1].replace(/\\/g, "/")) : null;
}

/** The kit entrypoint a gate command would start, or why none can be named. */
function entryOf(command: string): { entry: string } | { why: string; target: string } {
  let argv: string[];
  try {
    argv = parseHookCommand(command);
  } catch {
    return { why: "the command cannot be parsed", target: command };
  }
  let i = argv[0] === "exec" ? 1 : 0;
  const exe = expandHomePath(argv[i] ?? "");
  if (!isAbsolute(exe)) return { why: "the executable is not an absolute path", target: exe };
  if (/^node(?:\.exe)?$/i.test(basename(exe))) {
    i += 1;
    const cli = argv[i] ? expandHomePath(argv[i]) : "";
    return cli && isAbsolute(cli)
      ? { entry: cli }
      : { why: "node is not given an absolute script", target: exe };
  }
  const fromWrapper = wrapperEntry(exe) ?? npmCmdShimEntry(exe);
  if (fromWrapper) return { entry: fromWrapper };
  const real = realOrSelf(exe);
  if (/\.(?:c|m)?js$/i.test(real)) return { entry: real };
  return {
    why: "it is not node, a kit-managed wrapper, or a link to a kit entrypoint",
    target: exe,
  };
}

/** Resolve one gate command to the kit it runs, by reading files only. */
export function identifyGate(command: string): GateIdentity {
  const found = entryOf(command);
  if ("why" in found) return { command, kit: false, target: found.target, why: found.why };
  if (!existsSync(found.entry)) {
    return { command, kit: false, target: found.entry, why: "its entrypoint does not exist" };
  }
  const version = kitVersionAt(found.entry);
  if (version === null) {
    return {
      command,
      kit: false,
      target: found.entry,
      why: "the entrypoint is not in the sandstream-kit package",
    };
  }
  return { command, kit: true, version, cliPath: realOrSelf(found.entry) };
}

type SettingsFile = { path: string; file: string };
type ProofOptions = { target: GateProofCommand; userSettings?: SettingsFile; managedDir?: string };
const PROOF_GATES = ["gate-bash", "gate-env"] as const;
type ProofGate = (typeof PROOF_GATES)[number];
export type GateProofLaunches = Record<ProofGate, GateProofCommand>;

function settingsFiles(root: string, home: string, user?: SettingsFile): SettingsFile[] {
  return [
    { path: join(root, ".claude", "settings.json"), file: ".claude/settings.json" },
    { path: join(root, ".claude", "settings.local.json"), file: ".claude/settings.local.json" },
    user ?? { path: join(home, ".claude", "settings.json"), file: "~/.claude/settings.json" },
  ];
}

function managedSettingsFiles(dir: string): SettingsFile[] | undefined {
  const main = { path: join(dir, "managed-settings.json"), file: "managed-settings.json" };
  const dropIns = join(dir, "managed-settings.d");
  try {
    return [
      main,
      ...readdirSync(dropIns)
        .filter((name) => name.endsWith(".json") && !name.startsWith("."))
        .sort()
        .map((name) => ({ path: join(dropIns, name), file: "managed-settings.d/" + name })),
    ];
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? [main] : undefined;
  }
}

function wiredGateCommands(files: SettingsFile[]) {
  const wanted = GATE_SUBCOMMANDS.filter((s) => s === "gate-bash" || s === "gate-env");
  return files
    .flatMap(({ path, file }) => gateCommandsIn(path).map((hook) => ({ ...hook, file })))
    .filter(({ command }) => wanted.some((sub) => commandIncludesSubcommand(command, sub)));
}

export interface GateCommandSource {
  file: string;
  line?: number;
}

export interface GateIdentityFacts {
  /** Gate commands that do not resolve to kit, with the reason. */
  notKit: { target: string; why: string; source?: GateCommandSource }[];
  /** Kit versions other than the running one that a gate runs. */
  otherVersions: string[];
  otherVersionSources?: Map<string, GateCommandSource[]>;
  otherEntrypointSources?: GateCommandSource[];
  proofBinding?: "matched" | "unverified" | "unwired";
  /** Private observation carried between the two reads around the controls. */
  proofWitness?: string;
  proofLaunches?: GateProofLaunches;
}

type ScopedHook = {
  command: string;
  file: string;
  line?: number;
  matcher?: string;
  synchronous: boolean;
};

function namesProofGate(command: string, gate: ProofGate): boolean {
  return new RegExp(`(^|[^\\w-])${gate}($|[^\\w-])`).test(command);
}

function observeSettings(files: SettingsFile[]) {
  const scopes = files.map(({ path, file }) => ({
    file,
    snapshot: readGateSettingsForProof(path),
  }));
  const hooks: ScopedHook[] = scopes
    .flatMap(({ file, snapshot }) => (snapshot?.hooks ?? []).map((hook) => ({ ...hook, file })))
    .filter(({ command }) => PROOF_GATES.some((gate) => namesProofGate(command, gate)));
  const witnesses = scopes.map(({ snapshot }) => snapshot?.witness);
  return {
    hooks,
    witnesses: witnesses.every((witness) => witness !== undefined) ? witnesses : null,
  };
}

function observeProofSettings(files: SettingsFile[], requestedDir?: string) {
  const managed = managedSettingsFiles(
    requestedDir ?? claudeManagedDir(process.platform, process.env),
  );
  const settings = observeSettings([...files, ...(managed ?? [])]);
  return managed === undefined ? { ...settings, witnesses: null } : settings;
}

function proofFile(path: string, digestLimit?: number) {
  try {
    const canonical = realpathSync(path);
    const stat = lstatSync(canonical, { bigint: true });
    if (!stat.isFile()) return undefined;
    const digest =
      digestLimit === undefined
        ? undefined
        : readRegularFileDigest(canonical, stat, digestLimit).sha256;
    if (
      realpathSync(path) !== canonical ||
      !sameFileObservation(stat, lstatSync(canonical, { bigint: true }))
    )
      return undefined;
    const witness = JSON.stringify(
      [canonical, stat.dev, stat.ino, stat.mode, stat.size, stat.mtimeNs, stat.ctimeNs, digest].map(
        String,
      ),
    );
    return { canonical, witness };
  } catch {
    return undefined;
  }
}

function matchesProofTool(hook: ScopedHook, gate: ProofGate): boolean {
  const matcher = hook.matcher;
  if (matcher && matcher !== "*" && !/^[\w\- ,|]+$/.test(matcher)) return false;
  return hook.synchronous && matcherSelects(matcher, gate === "gate-bash" ? "Bash" : "Write");
}

type ProgramObservation = NonNullable<ReturnType<typeof observedProgram>>;
function observedProgram(target: GateProofCommand) {
  const node = proofFile(target.nodePath);
  const cli = proofFile(target.cliPath, 8 * 1024 * 1024);
  return node && cli ? { node, cli } : undefined;
}

function compareGateLaunch(
  gate: ProofGate,
  hooks: ScopedHook[],
  program: ProgramObservation,
  home: string,
) {
  const relevant = hooks.filter(({ command }) => namesProofGate(command, gate));
  const launches = relevant.map(({ command }) => resolveGateProofCommand(command, gate, home));
  const { node, cli } = program;
  const matches = (launch: GateProofCommand) =>
    launch.nodePath === node.canonical && launch.cliPath === cli.canonical;
  const otherSources = relevant.flatMap(({ file, line }, index) => {
    const launch = launches[index];
    return launch && !matches(launch) ? [{ file, line }] : [];
  });
  const first = launches[0];
  const comparable =
    first !== undefined &&
    launches.every(
      (launch) => launch && matches(launch) && launch.pathPrefix === first.pathPrefix,
    ) &&
    relevant.every(({ synchronous }) => synchronous) &&
    relevant.some((hook) => matchesProofTool(hook, gate));
  return { otherSources, launch: comparable ? first : undefined, observed: launches };
}

function gateProofFacts(
  settings: ReturnType<typeof observeSettings>,
  home: string,
  target: GateProofCommand,
): Pick<
  GateIdentityFacts,
  "proofBinding" | "proofLaunches" | "otherEntrypointSources" | "proofWitness"
> {
  if (settings.witnesses && settings.hooks.length === 0) {
    return { proofBinding: "unwired", proofWitness: JSON.stringify(settings.witnesses) };
  }
  const program = observedProgram(target);
  if (!program) return { proofBinding: "unverified" };
  const [install, env] = PROOF_GATES.map((gate) =>
    compareGateLaunch(gate, settings.hooks, program, home),
  );
  const otherEntrypointSources = [...install.otherSources, ...env.otherSources];
  if (!settings.witnesses || !install.launch || !env.launch) {
    return {
      proofBinding: "unverified",
      ...(otherEntrypointSources.length > 0 && { otherEntrypointSources }),
    };
  }
  return {
    proofBinding: "matched",
    proofLaunches: { "gate-bash": install.launch, "gate-env": env.launch },
    proofWitness: JSON.stringify([
      program.node.witness,
      program.cli.witness,
      settings.witnesses,
      install.observed,
      env.observed,
      process.env.PATH,
    ]),
  };
}

/** Every wired gate checked against the kit that is running. */
export function gateIdentityFacts(
  root: string,
  runningVersion: string,
  home: string = homedir(),
  proof?: ProofOptions,
): GateIdentityFacts {
  const notKit: GateIdentityFacts["notKit"] = [];
  const otherVersionSources = new Map<string, GateCommandSource[]>();
  const files = settingsFiles(root, home, proof?.userSettings);
  const settings = proof ? observeProofSettings(files, proof.managedDir) : undefined;
  for (const { command, file, line } of settings?.hooks ?? wiredGateCommands(files)) {
    const source = { file, line };
    const identity = identifyGate(command);
    if (!identity.kit) {
      notKit.push({ target: identity.target, why: identity.why, source });
    } else if (runningVersion !== "unknown" && identity.version !== runningVersion) {
      const sources = otherVersionSources.get(identity.version);
      if (sources) sources.push(source);
      else otherVersionSources.set(identity.version, [source]);
    }
  }
  return {
    notKit,
    otherVersions: [...otherVersionSources.keys()],
    ...(otherVersionSources.size ? { otherVersionSources } : {}),
    ...(proof && settings ? gateProofFacts(settings, home, proof.target) : {}),
  };
}
