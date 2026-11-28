import {
  gateIdentityFacts,
  type GateIdentityFacts,
  type GateProofLaunches,
} from "./gate-identity.js";
import { activeClaudeGateSettings } from "./gate-liveness-user.js";
import type { GateProofCommand } from "./gate-proof-command.js";
import { getKitVersionSync } from "./update-check.js";

type GateIdentityReader = (root: string) => GateIdentityFacts;

export interface BoundGateControls<T> {
  proof: T | null;
  identity?: GateIdentityFacts;
  refreshNote?: string;
}

export function readConfiguredGateIdentity(
  root: string,
  target: GateProofCommand,
): GateIdentityFacts {
  return gateIdentityFacts(root, getKitVersionSync(), undefined, {
    target,
    userSettings: activeClaudeGateSettings(),
  });
}

function readObservation(root: string, read?: GateIdentityReader): GateIdentityFacts | undefined {
  try {
    return read?.(root);
  } catch {
    return undefined;
  }
}

function checkContinuity(
  before: GateIdentityFacts | undefined,
  after: GateIdentityFacts | undefined,
  dispatchedBoundControls: boolean,
): GateIdentityFacts | undefined {
  if (after?.proofBinding !== "matched" && after?.proofBinding !== "unwired") return after;
  if (
    after.proofWitness &&
    before?.proofBinding === after.proofBinding &&
    before.proofWitness === after.proofWitness &&
    (after.proofBinding === "unwired" || dispatchedBoundControls)
  )
    return after;
  return { ...after, proofBinding: "unverified", proofLaunches: undefined };
}

/** Use only resolved launches. The test of Kit's own code can still run without a binding. */
export function runBoundGateControls<T>(
  root: string,
  options: {
    read?: GateIdentityReader;
    run: (root: string, launches?: GateProofLaunches) => T;
    canRun: boolean;
  },
): BoundGateControls<T> {
  const before = readObservation(root, options.read);
  if (!options.canRun) {
    return {
      proof: null,
      identity: before,
      refreshNote: "read-only mode: the controls were not run",
    };
  }
  try {
    const launches =
      before?.proofBinding === "matched" && before.proofWitness ? before.proofLaunches : undefined;
    const proof = options.run(root, launches);
    return {
      proof,
      identity: checkContinuity(
        before,
        readObservation(root, options.read),
        launches !== undefined,
      ),
    };
  } catch (err) {
    return {
      proof: null,
      identity: before,
      refreshNote: `the controls could not run: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
