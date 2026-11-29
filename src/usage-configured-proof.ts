import { existsSync } from "node:fs";
import { gateMarkerPath } from "./agent-config.js";
import { readConfiguredGateIdentity, runBoundGateControls } from "./configured-gate-controls.js";
import type { GateIdentityFacts } from "./gate-identity.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { proveFloor, usageProofTarget, type Control } from "./usage-prove.js";

export interface UsageConfiguredProof {
  controls: Control[];
  /** True when the configuration matched and every raw control held. */
  ok: boolean;
  configuration: "matched" | "unwired" | "unverified";
  /** Null when the controls did not run. */
  controlsHeld: boolean | null;
  note?: string;
}

interface UsageProofDeps {
  identity: (root: string) => GateIdentityFacts;
  expectedWiring: (root: string) => boolean;
  canRun: () => boolean;
  prove: typeof proveFloor;
}

const defaults: UsageProofDeps = {
  identity: (root) => readConfiguredGateIdentity(root, usageProofTarget()),
  expectedWiring: (root) => existsSync(gateMarkerPath(root)),
  canRun: () => !isReadOnlyMode(),
  prove: proveFloor,
};

function configuration(
  identity: GateIdentityFacts | undefined,
  expectedWiring: boolean,
): UsageConfiguredProof["configuration"] {
  if (identity?.proofBinding === "unwired" && !expectedWiring) return "unwired";
  if (
    identity?.proofBinding === "matched" &&
    identity.notKit.length === 0 &&
    identity.otherVersions.length === 0
  )
    return "matched";
  return "unverified";
}

export function proveConfiguredUsage(
  root: string,
  { deep }: { deep?: boolean } = {},
  deps: UsageProofDeps = defaults,
): UsageConfiguredProof {
  const run = runBoundGateControls(root, {
    read: deps.identity,
    run: (cwd, launches) => deps.prove(cwd, { deep, launches }),
    canRun: deps.canRun(),
  });
  const status = configuration(run.identity, deps.expectedWiring(root));
  const controls = run.proof?.controls ?? [];
  const controlsHeld = controls.length > 0 ? (run.proof?.ok ?? null) : null;
  return {
    controls,
    configuration: status,
    controlsHeld,
    ok: status === "matched" && controlsHeld === true,
    ...(run.refreshNote && { note: run.refreshNote }),
  };
}
