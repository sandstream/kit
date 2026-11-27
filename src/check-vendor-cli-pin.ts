/**
 * `kit check` rows for the vendor-CLI identity pin (see `vendor-cli-pin.ts`).
 *
 * They sit in the security dimension, category `supply-chain`, not in `tools`: `tools` answers
 * "is the declared version installed" and only runs when `[tools]` is declared, while this answers
 * "is the vault CLI the binary the team accepted", a supply-chain integrity question whose failure
 * must move the security verdict (and `--category security`, which the agent instructions run
 * after every batch of edits).
 *
 * - fail: the hash changed and the reported version did not (the tampering signal); also when the
 *   version cannot be read, since then a new release cannot be told apart from a swap.
 * - warn: the version changed (a new release); the row prints the new hash and the accept command.
 * - warn: the CLI resolves to a different file than the pinned one (PATH shadowing).
 * - fail: win32 npm shim — the `.cmd` shim changed while the program it starts did not (a shim
 *   edited to start something else), or the shim cannot be read (kit cannot run the CLI at all).
 * - warn: unpinned — kit runs whatever the tool is first on PATH; the row prints the pin command.
 * - pass: the pinned file, hash and version.
 * - skip: the project uses no vault/cloud CLI and nothing is pinned, or the CLI is not installed.
 *
 * Only a changed hash costs a `--version` run; an unchanged binary is hashed and never executed.
 */
import type { SecurityCheckResult } from "./check-security.js";
import { locateJsonObjectPropertyLines } from "./json-property-lines.js";
import { CLI_LOCK_SOURCE, readCliLockSnapshot } from "./lock.js";
import {
  collectSourceEvidence,
  reportedFindingLabels,
  reportedPositionOrLabels,
} from "./reported-source-evidence.js";
import {
  PINNABLE_CLIS,
  defaultPinDeps,
  expandPath,
  measureCli,
  platformKey,
  projectVendorClis,
  readCliVersion,
  sameShim,
  samePath,
  ShimUnreadable,
  type CliIdentity,
  type Measured,
  type PinDeps,
} from "./vendor-cli-pin.js";

type Row = SecurityCheckResult;
type VersionOf = (bin: string) => Promise<string | null>;

function row(
  tool: string | undefined,
  status: Row["status"],
  detail: string,
  extra: Partial<Row> = {},
): Row {
  return {
    category: "supply-chain",
    name: tool ? `vendor CLI: ${tool}` : "vendor CLI pin",
    status,
    detail,
    ...extra,
  };
}

const short = (sha: string) => sha.slice(0, 12);
const accept = (tool: string) => `kit tools pin --accept ${tool}`;
const versionLabel = (version: string) =>
  /^\d[\d.]*$/.test(version) ? version : "version label omitted";

const driftPatterns = {
  sha256: "vendor-cli-hash-drift",
  version: "vendor-cli-version-drift",
  path: "vendor-cli-path-drift",
  shim: "vendor-cli-shim-drift",
};

type PinSource = { label: string; lines: ReadonlyMap<string, number> | undefined };

function drift(
  severity: "high" | "medium",
  field: keyof typeof driftPatterns,
  source: PinSource,
): Partial<Row> {
  const position = reportedPositionOrLabels(
    CLI_LOCK_SOURCE,
    source.lines?.get(field),
    driftPatterns[field],
  );
  const evidence =
    position.status === "located"
      ? position
      : collectSourceEvidence([position, reportedFindingLabels(undefined, source.label)]);
  return {
    severity,
    hasFindings: true,
    ...(evidence.status === "located"
      ? { expectedLocatedFindingCount: 1 }
      : { expectedReportedFindingCount: 1 }),
    findingSources: [{ severity, evidence }],
  };
}

function unverified(
  tool: string | undefined,
  status: "malformed" | "unavailable",
  detail: string,
): Row {
  return row(tool, "warn", detail, { severity: "medium", didNotRun: true, evidenceStatus: status });
}

function validPin(pin: CliIdentity | undefined): pin is CliIdentity {
  return (
    !!pin &&
    typeof pin.path === "string" &&
    typeof pin.version === "string" &&
    typeof pin.sha256 === "string" &&
    /^[a-f\d]{64}$/i.test(pin.sha256) &&
    (pin.shim === undefined ||
      (!!pin.shim &&
        typeof pin.shim.path === "string" &&
        typeof pin.shim.sha256 === "string" &&
        /^[a-f\d]{64}$/i.test(pin.shim.sha256)))
  );
}

function unpinnedRow(tool: string, m: Measured | null, pinnedElsewhere: boolean): Row {
  if (!m) return row(tool, "skip", `${tool} is not installed here; nothing to pin`);
  const elsewhere = pinnedElsewhere ? " (pinned for other platforms only)" : "";
  return row(tool, "warn", `unpinned: kit runs whatever ${tool} is first on PATH${elsewhere}`, {
    severity: "medium",
    suggestion: `kit tools pin ${tool}`,
  });
}

async function changedHashRow(
  tool: string,
  pin: CliIdentity,
  m: Measured,
  { pathChanged, source }: { pathChanged: boolean; source: PinSource },
  versionOf: VersionOf | undefined,
): Promise<Row> {
  const version = await (versionOf ? versionOf(m.realpath) : readCliVersion(m.launch));
  const moved = pathChanged ? " The resolved path also changed." : "";
  if (version !== null && version !== pin.version) {
    return row(
      tool,
      "warn",
      `${tool} ${versionLabel(pin.version)} → ${versionLabel(version)} (new release). New sha256 ${m.sha256}.${moved} Kit refuses to run it until accepted.`,
      { ...drift("medium", "version", source), suggestion: accept(tool) },
    );
  }
  const said =
    version === null
      ? "its version is unreadable"
      : `the version is still ${versionLabel(pin.version)}`;
  return row(
    tool,
    "fail",
    `${tool} sha256 changed but ${said}. Possible tampering. Pinned hash ${short(pin.sha256)}. Current hash ${short(m.sha256)}.${moved}`,
    {
      ...drift("high", "sha256", source),
      suggestion: `Investigate before trusting it; only then: ${accept(tool)}. Vendor signatures are a manual check (docs/THREAT_MODEL.md).`,
    },
  );
}

type PinCheckContext = {
  deps: PinDeps;
  versionOf?: VersionOf;
  content?: string;
};

function shimChangedRow(tool: string, pin: CliIdentity, m: Measured, source: PinSource): Row {
  const was = pin.shim ? short(pin.shim.sha256) : "no shim";
  const now = m.shim ? short(m.shim.sha256) : "no shim";
  return row(
    tool,
    "fail",
    `${tool}'s Windows .cmd shim changed (pinned ${was}, now ${now}). Possible tampering. Kit refuses to run it until accepted.`,
    {
      ...drift("high", "shim", source),
      suggestion: `Read the shim before trusting it; only then: ${accept(tool)}`,
    },
  );
}

/** One tool's row. `versionOf` is only called when the hash changed. */
async function judgeVendorCli(
  tool: string,
  pins: Record<string, CliIdentity>,
  m: Measured | null,
  { deps, versionOf, content }: PinCheckContext,
): Promise<Row> {
  const key = platformKey(deps);
  const pin = pins[key];
  if (pin === undefined) return unpinnedRow(tool, m, Object.keys(pins).length > 0);
  if (!validPin(pin))
    return unverified(tool, "malformed", `The pin for ${tool} in ${CLI_LOCK_SOURCE} is malformed.`);
  if (!m) {
    return row(tool, "warn", `${tool} is pinned (${versionLabel(pin.version)}) but not found`, {
      severity: "medium",
    });
  }
  const pinnedPath = expandPath(pin.path, deps.home);
  const isMoved = !samePath(pinnedPath, m.realpath, deps.platform);
  const hashChanged = m.sha256 !== pin.sha256;
  const shimChanged = !sameShim(pin, m, deps);
  if (!hashChanged && !isMoved && !shimChanged) {
    return row(
      tool,
      "pass",
      `${tool} ${versionLabel(pin.version)} matches its pin (sha256 ${short(pin.sha256)})`,
    );
  }
  const source = {
    label: `${tool}@${key}`,
    lines:
      content === undefined
        ? undefined
        : locateJsonObjectPropertyLines(content, ["identity", tool, key]),
  };
  if (hashChanged) return changedHashRow(tool, pin, m, { pathChanged: isMoved, source }, versionOf);
  if (shimChanged) return shimChangedRow(tool, pin, m, source);
  return row(
    tool,
    "warn",
    `${tool} resolves to a different file (possible PATH shadowing). The sha256 is unchanged. Kit refuses to run it until accepted.`,
    { ...drift("medium", "path", source), suggestion: accept(tool) },
  );
}

async function checkVendorCliPin(
  tool: string,
  all: Record<string, Record<string, CliIdentity>>,
  context: PinCheckContext,
): Promise<Row> {
  if (!PINNABLE_CLIS.includes(tool)) {
    return unverified(
      undefined,
      "malformed",
      `${CLI_LOCK_SOURCE} contains an unsupported vendor CLI pin.`,
    );
  }
  const pins = all[tool];
  if (pins !== undefined && (!pins || typeof pins !== "object" || Array.isArray(pins))) {
    return unverified(
      tool,
      "malformed",
      `The pins for ${tool} in ${CLI_LOCK_SOURCE} are malformed.`,
    );
  }
  let measured: Measured | null;
  try {
    measured = await measureCli(tool, context.deps);
  } catch (error) {
    if (error instanceof ShimUnreadable) {
      return row(tool, "fail", `Kit could not read the Windows .cmd shim for ${tool}.`, {
        severity: "high",
        didNotRun: true,
        evidenceStatus: "unavailable",
        suggestion: "Install the CLI as an .exe or reinstall it with npm, pnpm or yarn.",
      });
    }
    return unverified(tool, "unavailable", `Could not measure the resolved ${tool} file.`);
  }
  return judgeVendorCli(tool, pins ?? {}, measured, context);
}

export async function checkVendorCliPins(
  cwd: string,
  secrets: { store?: string; keys?: Record<string, { source?: string }> } | undefined,
  deps: PinDeps = defaultPinDeps(cwd),
  versionOf?: VersionOf,
): Promise<Row[]> {
  const snapshot = await readCliLockSnapshot(cwd);
  if (snapshot.status === "unavailable" || snapshot.status === "malformed") {
    return [
      unverified(
        undefined,
        snapshot.status,
        `${CLI_LOCK_SOURCE} could not be used to verify vendor CLI pins.`,
      ),
    ];
  }
  const all = snapshot.status === "complete" ? (snapshot.lock.identity ?? {}) : {};
  const tools = [...new Set([...projectVendorClis(secrets ?? {}), ...Object.keys(all)])].sort();
  if (tools.length === 0) {
    return [
      row(
        undefined,
        "skip",
        `no vault or cloud CLI in [secrets] and nothing pinned in ${CLI_LOCK_SOURCE}`,
      ),
    ];
  }
  const context = {
    deps,
    versionOf,
    content: snapshot.status === "complete" ? snapshot.text : undefined,
  };
  const rows: Row[] = [];
  for (const tool of tools) rows.push(await checkVendorCliPin(tool, all, context));
  return rows;
}
