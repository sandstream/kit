/**
 * The active-keystore facade: resolve the backend, ENFORCE a hardware requirement when
 * one is in force, and sign through it. This is the seam that turns the KeyStore port
 * from an unused abstraction into kit's real signing path.
 *
 * Enforcement is the half that makes hardware-root meaningful: without it, a
 * hardware-required org could still silently sign with the same-UID-readable file key
 * (a false green). `assertHardwareIdentity` fails CLOSED — it refuses to sign, with the
 * honest degradation reason — whenever hardware is required but the resolved backend
 * isn't hardware-rooted.
 *
 * The requirement comes from the environment (KIT_REQUIRE_HARDWARE_IDENTITY) OR from the
 * governing `.kit-policy.toml` (`require_hardware_identity`, found at the root or any
 * ancestor). `hardwareRequired` below ORs the two, so a policy can add the mandate but never
 * relax the env one.
 *
 * HONEST SCOPE: the env mandate enforces OPERATOR INTENT — it stops kit from silently
 * auto-using the same-UID file key when the operator wants hardware. It is NOT itself a
 * defense against a same-UID attacker, who can unset the env var (and could read the file
 * key directly anyway — the boundary the threat model documents). What actually raises the
 * bar is the `command` backend keeping the key off the box; the mandate makes kit refuse
 * to fall back off it. Deterministic, offline, never network.
 */
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { identityId } from "../identity.js";
import { loadPolicy, POLICY_FILE } from "../policy-doc.js";
import { resolveKeyStore } from "./resolve.js";
import { hardwareRequiredByEnv } from "./mandate.js";
import type { KeyStoreResolution } from "./types.js";

export { hardwareRequiredByEnv } from "./mandate.js";

/** Nearest ancestor of `start` (inclusive) that holds a `.kit-policy.toml`, or null. Cheap
 *  fs walk (no git exec) so it's safe on the audit hot path — and it means a mandate at the
 *  repo root applies even when kit is invoked from a subdirectory (closes the cwd-vs-root
 *  gap where a policy mandate would otherwise be silently skipped). */
function findPolicyDir(start: string): string | null {
  let dir = start;
  for (let i = 0; i < 64; i++) {
    if (existsSync(join(dir, POLICY_FILE))) return dir;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

/** True when the governing org policy (at `root` or any ancestor) mandates a hardware
 *  identity via `.kit-policy.toml require_hardware_identity`. Fail-closed on a present-but-
 *  non-boolean value (a typo like `= 1` / `= "true"`): the operator clearly intended to set
 *  the mandate, so we treat it as ON rather than silently OFF (kit policy validate still
 *  flags it). Only a strict `false`/absent value means "not mandated". */
export function policyRequiresHardware(root: string): boolean {
  let dir: string | null;
  try {
    dir = findPolicyDir(root);
  } catch {
    return true;
  }
  if (dir === null) return false;
  try {
    const policy = loadPolicy(dir);
    if (!policy) return true; // policy file exists in `dir` but failed to parse/load: fail-closed ON
    const v = policy.require_hardware_identity;
    if (v === undefined || v === false) return false;
    return true; // true, or present-but-non-boolean → fail-closed ON
  } catch {
    return true;
  }
}

/**
 * The EFFECTIVE mandate: the environment mandate OR the org policy mandate. Tightening-only
 * by construction (an OR) — a `false`/absent policy value can never relax the env mandate,
 * so a repo-local policy can add the requirement fleet-wide but never disable it. This is
 * what the enforcement call sites pass as `required`.
 */
export function hardwareRequired(root?: string): boolean {
  return hardwareRequiredByEnv() || (root ? policyRequiresHardware(root) : false);
}

/**
 * Is the resolved backend genuinely hardware-rooted — i.e. the private key is NOT a
 * same-UID-readable file? True only for a non-file backend that is available and not
 * degraded. The file backend is never hardware-rooted; an unavailable/degraded forced
 * hardware backend is not either (it is failing closed, not protecting a key).
 */
export function isHardwareRooted(res: KeyStoreResolution): boolean {
  return res.store.kind !== "file" && res.availability.ok && !res.degraded;
}

/**
 * Fail closed if a hardware-rooted identity is required but the resolved keystore isn't
 * one. `required` defaults to the env mandate; a caller that also honors a policy/config
 * flag should pass `envRequired || policyRequired`. Throws with the honest reason so the
 * operator knows exactly why and how to fix it. No-op when not required.
 */
export function assertHardwareIdentity(
  res: KeyStoreResolution,
  required: boolean = hardwareRequiredByEnv(),
): void {
  if (!required || isHardwareRooted(res)) return;
  throw new Error(
    "hardware-rooted identity is REQUIRED but the active keystore is not hardware-rooted: " +
      (res.reason ??
        `the "${res.store.kind}" backend does not protect the key from same-UID theft`) +
      ". Configure a hardware backend — KIT_KEYSTORE=command with KIT_KEYSTORE_SIGN_CMD + " +
      "KIT_KEYSTORE_PUBKEY (TPM/HSM/enclave/YubiKey), or a Secure Enclave/TPM binding.",
  );
}

/**
 * Resolve + enforce + sign. The single high-level signing entry point callers should
 * use instead of reaching for the file primitive directly, so a hardware mandate is
 * honored everywhere. `required` lets a caller fold in a policy/config mandate on top of
 * the env one. Fail-closed: throws if the requirement isn't met or the backend can't sign.
 */
export function keystoreSign(
  data: Buffer | string,
  opts: { dir?: string; required?: boolean } = {},
): Buffer {
  const res = resolveKeyStore({ dir: opts.dir });
  assertHardwareIdentity(res, opts.required ?? hardwareRequiredByEnv());
  return res.store.sign(data);
}

export interface KeyStoreStatus {
  kind: KeyStoreResolution["store"]["kind"];
  hardwareRooted: boolean;
  available: boolean;
  degraded: boolean;
  reason?: string;
  /** kid of the active identity, when the backend can surface a public key. */
  kid: string | null;
}

/** A compact, honest status summary for surfacing in `kit identity` / statusline. */
export function activeKeyStoreStatus(dir?: string): KeyStoreStatus {
  const res = resolveKeyStore({ dir });
  let kid: string | null = null;
  try {
    const pub = res.store.publicKeyPem();
    if (pub) kid = identityId(pub); // pure; derives the kid, never touches the private key
  } catch {
    kid = null;
  }
  return {
    kind: res.store.kind,
    hardwareRooted: isHardwareRooted(res),
    available: res.availability.ok,
    degraded: res.degraded,
    reason: res.reason,
    kid,
  };
}
