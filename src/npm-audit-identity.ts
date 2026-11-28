import { createHash } from "node:crypto";
import { exactNpmVersion } from "./incoming-trust/npm-artifact.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { relativePath } from "./incoming-trust/npm-lock-workspaces.js";

export type NpmAuditIdentity = [path: string, name: string, version: string];

export function npmAuditVersion(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const version = value.replace(/^v/, "");
  return exactNpmVersion(version) ? version : undefined;
}

export function legacyNpmIdentity(key: string, value: unknown) {
  if (typeof value !== "string" || !packageName(key)) return undefined;
  const alias = value.startsWith("npm:") ? value.slice(4).lastIndexOf("@") : -1;
  const name = alias > 0 ? value.slice(4, alias + 4) : key;
  const version = alias > 0 ? value.slice(alias + 5) : value;
  return packageName(name) && npmAuditVersion(version) !== undefined
    ? { name, version }
    : undefined;
}

function matchingLegacyArchive(name: string, version: string, value: unknown): boolean {
  if (typeof value !== "string" || !/^https?:\/\//.test(value) || /[?#\\%]/.test(value))
    return false;
  const url = new URL(value);
  const archive = `${name.split("/").at(-1)}-${version}.tgz`;
  return url.pathname.includes("/-/")
    ? url.pathname.endsWith(`/${name}/-/${archive}`)
    : url.pathname.endsWith(`/${archive}`);
}

export function verifiedLegacyNpmIdentity(key: string, row: Record<string, unknown>) {
  const identity = legacyNpmIdentity(key, row.version);
  if (!identity) return undefined;
  const integrity = typeof row.integrity === "string" && row.integrity.trim().length > 0;
  if (integrity || row.from === `${key}@${identity.version}`) return identity;
  if (row.from !== undefined) return undefined;
  if (row.resolved === undefined) return identity;
  try {
    return matchingLegacyArchive(identity.name, identity.version, row.resolved)
      ? identity
      : undefined;
  } catch {
    return undefined;
  }
}

export function npmAuditIdentity(
  path: unknown,
  name: unknown,
  value: unknown,
): NpmAuditIdentity | undefined {
  if (typeof path !== "string" || !relativePath(path)) return undefined;
  if (typeof name !== "string" || !packageName(name)) return undefined;
  const version = npmAuditVersion(value);
  return version ? [path, name, version] : undefined;
}

export function npmAuditJsonDigest(data: unknown): string {
  return createHash("sha256").update(JSON.stringify(data)).digest("hex");
}

export function npmAuditInventoryDigest(identities: readonly NpmAuditIdentity[]): string {
  return npmAuditJsonDigest([...identities].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}
