import { isUtf8 } from "node:buffer";
import { join, resolve } from "node:path";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

type NpmPath = "prefix" | "userconfig" | "globalconfig";
type NpmPaths = Partial<Record<NpmPath, string>>;
type Env = NodeJS.ProcessEnv;

const MAX_CONFIG_BYTES = 512 * 1024;
const PATH_FIELD = /^(prefix|userconfig|globalconfig)$/;

function environmentPaths(env: Env): NpmPaths {
  const paths: NpmPaths = {};
  for (const [key, value] of Object.entries(env)) {
    const match = /^npm_config_(prefix|userconfig|globalconfig)$/i.exec(key);
    if (match && value) paths[match[1].toLowerCase() as NpmPath] = value;
  }
  return paths;
}

function iniValue(raw: string): string {
  const value = raw.trim();
  if (value.startsWith('"') && value.endsWith('"')) {
    const parsed: unknown = JSON.parse(value);
    if (typeof parsed === "string") return parsed;
    throw new Error("unsupported npm config path");
  }
  if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1);
  const uncommented = /^(?:\\.|[^\\#;])*(?:\\$)?/.exec(value)?.[0] ?? "";
  return uncommented.replace(/\\([\\#;])/g, "$1").trim();
}

/** Read just npm's top-level paths. Repository config does not apply to global installs. */
function readPaths(file: string): NpmPaths {
  const bytes = readRegularFileBytesIfPresent(file, MAX_CONFIG_BYTES);
  if (bytes === null) return {};
  if (!isUtf8(bytes)) throw new Error("unsupported npm config encoding");
  const paths: NpmPaths = {};
  for (const line of bytes.toString("utf8").split(/[\r\n]+/)) {
    if (/^\[[^\]]*\]\s*$/.test(line)) break;
    const separator = line.indexOf("=");
    const key = iniValue(separator < 0 ? line : line.slice(0, separator));
    if (/^(prefix|userconfig|globalconfig)\[\]$/.test(key))
      throw new Error("unsupported npm config path list");
    if (!PATH_FIELD.test(key)) continue;
    if (separator < 0) throw new Error("missing npm config path");
    paths[key as NpmPath] = iniValue(line.slice(separator + 1));
  }
  return paths;
}

function configPath(raw: string, home: string, env: Env): string {
  const value = raw
    .trim()
    .replace(/(?<!\\)(\\*)\$\{([^$}{?]+)(\?)?\}/g, (match, escapes, name, optional) => {
      if (escapes.length % 2) return match.slice((escapes.length + 1) / 2);
      const replacement = env[name] ?? (name === "HOME" ? home : undefined);
      if (replacement === undefined && !optional) throw new Error("unresolved npm config path");
      return escapes.slice(0, escapes.length / 2) + (replacement ?? "");
    });
  if (!value || /[\x00-\x1f\x7f]/.test(value)) throw new Error("invalid npm config path");
  return value.startsWith("~/") && home ? resolve(home, value.slice(2)) : resolve(value);
}

/** Resolve configured prefixes for the Node installations in scope without running npm. */
export function npmGlobalPrefixes(
  home: string,
  env: Env,
  defaults: string[],
  noteUnreadable: () => void,
): string[] {
  try {
    const settings = environmentPaths(env);
    const path = (raw: string) => configPath(raw, home, env);
    if (settings.prefix !== undefined) return [path(settings.prefix)];
    const userFile =
      settings.userconfig === undefined ? join(home, ".npmrc") : path(settings.userconfig);
    const user = readPaths(userFile);
    if (user.prefix !== undefined) return [path(user.prefix)];
    const explicitGlobal = settings.globalconfig ?? user.globalconfig;
    const override = env.PREFIX ? path(env.PREFIX) : undefined;
    const destdir = !override && env.DESTDIR ? path(env.DESTDIR) : undefined;
    const prefixes = override ? [override] : defaults;
    const effectiveDefaults = destdir ? prefixes.map((prefix) => join(destdir, prefix)) : prefixes;
    const files =
      explicitGlobal === undefined
        ? effectiveDefaults.map((prefix) => join(prefix, "etc", "npmrc"))
        : [path(explicitGlobal)];
    return globalPrefixes(
      files,
      path,
      noteUnreadable,
      override || destdir ? effectiveDefaults : [],
    );
  } catch {
    noteUnreadable();
    return [];
  }
}

function globalPrefixes(
  files: string[],
  resolvePath: (raw: string) => string,
  noteUnreadable: () => void,
  extra: string[],
): string[] {
  const prefixes = new Set(extra);
  for (const file of new Set(files)) {
    try {
      const { prefix } = readPaths(file);
      if (prefix !== undefined) prefixes.add(resolvePath(prefix));
    } catch {
      noteUnreadable();
    }
  }
  return [...prefixes];
}
