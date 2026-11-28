import { createHash } from "node:crypto";
import { lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { basename, delimiter, join } from "node:path";
import { generateKitCmdWrapper, generateKitWrapper, kitWrapperPath } from "./kit-wrapper.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

export interface GateProofCommand {
  nodePath: string;
  cliPath: string;
  pathPrefix?: string;
  wrapperWitness?: string;
}

type Gate = "gate-bash" | "gate-env";

const WINDOWS = process.platform === "win32";
const READ_LIMIT = 64 * 1024;
const WORD = /(?:"[^"]+"|'[^']+'|[^ \t"']+)/.source;
const HOOK = new RegExp(
  "^[ \\t]*(" + WORD + ")(?:[ \\t]+(" + WORD + "))?[ \\t]+(gate-bash|gate-env)[ \\t]*$",
);
const HOME_WRAPPER = '"$HOME/.kit/bin/kit"';

function absoluteLiteralPath(path: string): boolean {
  // The recipe parser already requires quoting for an apostrophe.
  if (/[\u0000-\u001f\u007f"$`%!^&|<>;*?[\]{}~]/u.test(path)) return false;
  // cmd drive-relative paths depend on the shell's current drive. Remote and device paths
  // are outside the local identity proof.
  if (WINDOWS) return /^[A-Za-z]:[\\/]/.test(path) && !path.slice(2).includes(":");
  return path.startsWith("/") && !path.includes("\\");
}

function literalArgument(word: string): string | undefined {
  const quote = word[0];
  if (WINDOWS && quote !== '"') return undefined;
  const quoted = quote === '"' || quote === "'";
  if (!quoted && !/^[\p{L}\p{M}\p{N}._/+:,@=-]+$/u.test(word)) return undefined;
  const path = quoted ? word.slice(1, -1) : word;
  return absoluteLiteralPath(path) ? path : undefined;
}

function executable(info: BigIntStats): boolean {
  return info.isFile() && (WINDOWS || (info.mode & 0o111n) !== 0n);
}

function canonicalFile(path: string, mustBeExecutable: boolean): string | undefined {
  const canonical = realpathSync(path);
  const info = lstatSync(canonical, { bigint: true });
  if (!info.isFile() || (mustBeExecutable && !executable(info))) return undefined;
  return canonical;
}

function launchPaths(node: string, cli: string): GateProofCommand | undefined {
  const interpreter = basename(node);
  if (WINDOWS ? !/^node\.exe$/i.test(interpreter) : interpreter !== "node") return undefined;
  if (!absoluteLiteralPath(node) || !absoluteLiteralPath(cli) || !/\.[cm]?js$/i.test(cli)) {
    return undefined;
  }
  const nodePath = canonicalFile(node, true);
  const cliPath = canonicalFile(cli, false);
  return nodePath && cliPath ? { nodePath, cliPath } : undefined;
}

function readWrapper(path: string): { bytes: Buffer; wrapperWitness: string } | undefined {
  const canonical = realpathSync(path);
  const before = lstatSync(canonical, { bigint: true });
  if (!executable(before)) return undefined;
  const bytes = readRegularFileBytesIfPresent(canonical, READ_LIMIT, before);
  if (!bytes || realpathSync(path) !== canonical) return undefined;
  if (!sameFileObservation(before, lstatSync(canonical, { bigint: true }))) return undefined;
  const generation = [
    before.dev,
    before.ino,
    before.birthtimeNs,
    before.ctimeNs,
    before.mtimeNs,
    before.mode,
  ].join(":");
  const wrapperWitness = createHash("sha256")
    .update(canonical)
    .update("\0")
    .update(generation)
    .update("\0")
    .update(bytes)
    .digest("hex");
  return { bytes, wrapperWitness };
}

function wrapperSpec(body: string) {
  const line = WINDOWS
    ? /^"([^"\r\n]+)" "([^"\r\n]+)" %\*\r?$/m.exec(body)
    : /^exec "([^"\r\n]+)" "([^"\r\n]+)" "\$@"$/m.exec(body);
  if (!line) return undefined;
  const [, nodePath, cliPath] = line;
  const pathLine = WINDOWS
    ? /^set "PATH=([^"\r\n]+);%PATH%"\r?$/m.exec(body)
    : /^export PATH="([^"\r\n]+):\$PATH"$/m.exec(body);
  const pathPrefix = pathLine?.[1];
  const dirs = pathPrefix?.split(delimiter) ?? [];
  if (dirs.length > 2 || dirs.some((dir) => !absoluteLiteralPath(dir))) return undefined;
  return { nodePath, cliPath, miseShimsDir: dirs[0], npmGlobalBin: dirs[1], dirs, pathPrefix };
}

/** A repository cannot introduce a new executable search directory into the proof. */
function usesTrustedPath(dirs: string[], home: string): boolean {
  const ambient = (process.env.PATH ?? "").split(delimiter);
  const installed = new Set([
    join(home, ".local", "share", "mise", "shims"),
    join(home, ".npm-global", "bin"),
  ]);
  return (
    dirs.every((dir) => installed.has(dir)) || dirs.every((dir, index) => dir === ambient[index])
  );
}

function wrapperRecipe(path: string, home: string): GateProofCommand | undefined {
  if (!absoluteLiteralPath(path) || (WINDOWS && !/\.cmd$/i.test(path))) return undefined;
  const observed = readWrapper(path);
  if (!observed) return undefined;
  const { bytes, wrapperWitness } = observed;
  const spec = wrapperSpec(bytes.toString("utf8"));
  if (!spec || !usesTrustedPath(spec.dirs, home)) return undefined;
  const generate = WINDOWS ? generateKitCmdWrapper : generateKitWrapper;
  if (!bytes.equals(Buffer.from(generate(spec)))) return undefined;
  const { nodePath, cliPath, pathPrefix } = spec;
  const launch = launchPaths(nodePath, cliPath);
  if (!launch) return undefined;
  return { ...launch, ...(pathPrefix && { pathPrefix }), wrapperWitness };
}

/** Recognize local launch recipes by reading files. A settings command is never executed. */
export function resolveGateProofCommand(
  command: string,
  subcommand: Gate,
  home: string,
): GateProofCommand | undefined {
  if (command.length > READ_LIMIT || /[\u0000-\u0008\u000a-\u001f\u007f]/u.test(command)) {
    return undefined;
  }
  const match = HOOK.exec(command);
  if (!match || match[3] !== subcommand) return undefined;
  const [, first, second] = match;
  try {
    if (!WINDOWS && first === HOME_WRAPPER && !second)
      return wrapperRecipe(kitWrapperPath(home), home);
    const path = literalArgument(first);
    if (!path) return undefined;
    if (!second) return wrapperRecipe(path, home);
    const cli = literalArgument(second);
    return cli ? launchPaths(path, cli) : undefined;
  } catch {
    return undefined;
  }
}
