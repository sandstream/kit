import { randomBytes } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import type { ExecResult } from "./utils/execFileNoThrow.js";
import { scannerObject, type ScannerGap } from "./check-scanner-evidence.js";
import { npmAuditJsonDigest } from "./npm-audit-identity.js";

type Invocation = { env: NodeJS.ProcessEnv; nonce: string };

/** Preserve the selected npm wrapper and all of its ordinary configuration. */
export function prepareNpmAuditObservation(env: NodeJS.ProcessEnv = process.env): Invocation {
  const nonce = randomBytes(16).toString("hex");
  const observer = new URL(
    import.meta.url.endsWith(".ts") ? "../dist/npm-audit-observer.js" : "./npm-audit-observer.js",
    import.meta.url,
  );
  const preserved = { ...env };
  let nodeOptions = env.NODE_OPTIONS ?? "";
  if (process.platform === "win32") {
    const aliases = Object.keys(env).filter((name) => name.toUpperCase() === "NODE_OPTIONS");
    if (aliases.length > 1) return { env, nonce };
    if (aliases[0]) {
      nodeOptions = env[aliases[0]] ?? "";
      delete preserved[aliases[0]];
    }
  }
  if (!existsSync(observer)) return { env, nonce };
  if (
    /(?:^|[\s"'])-(?:r|-(?:require|import|(?:experimental-)?loader|experimental-(?:default-)?config-file)\b)/.test(
      nodeOptions,
    )
  ) {
    return { env, nonce };
  }
  return {
    env: {
      ...preserved,
      NODE_OPTIONS: `${nodeOptions} --import=${observer.href}`.trim(),
      KIT_NPM_AUDIT_OBSERVATION: nonce,
    },
    nonce,
  };
}

export function verifyNpmAuditObservation(
  execution: ExecResult,
  nonce: string,
  path: string,
  inventory: string,
): { bound: boolean; inventoryMatches: boolean; gap?: ScannerGap } {
  const prefix = `KIT_NPM_AUDIT_OBSERVATION ${nonce} `;
  const lines = execution.stderr.split(/\r?\n/).filter((line) => line.startsWith(prefix));
  const observation = lines.length === 1 && scannerObject(lines[0].slice(prefix.length));
  const report = scannerObject(execution.stdout);
  let bound = false;
  let inventoryMatches = false;
  try {
    if (
      observation &&
      report &&
      observation.report === npmAuditJsonDigest(report) &&
      observation.lock === npmAuditJsonDigest(realpathSync(path))
    ) {
      bound = true;
      if (observation.inventory === inventory) {
        inventoryMatches = true;
        if (observation.state === "complete") return { bound, inventoryMatches };
        if (observation.state === "offline") {
          return {
            bound,
            inventoryMatches,
            gap: { status: "partial", reason: "npm audited in offline mode" },
          };
        }
        if (observation.state === "filtered") {
          return {
            bound,
            inventoryMatches,
            gap: { status: "partial", reason: "npm audit skipped part of the lockfile inventory" },
          };
        }
      }
    }
  } catch {
    // Missing input, missing observation or changed source cannot establish completeness.
  }
  return {
    bound,
    inventoryMatches,
    gap: { status: "partial", reason: "npm audit did not verify the complete registry request" },
  };
}
