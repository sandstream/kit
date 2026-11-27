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
