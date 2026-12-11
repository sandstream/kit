import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli, type CliResult } from "../cli-run.test-support.js";

export const EMPTY_SARIF = JSON.stringify({
  version: "2.1.0",
  runs: [{ tool: { driver: { name: "grype", rules: [] } }, results: [] }],
});

export function socketReport(healthy: boolean) {
  return {
    ok: true,
    data: {
      includeLicensePolicy: true,
      healthy,
      orgSlug: "fixture",
      scanId: "fixture-scan",
      options: { fold: "version", reportLevel: "error" },
      alerts: healthy
        ? {}
        : {
            npm: {
              "fixture-dependency": {
                "1.0.0": {
                  type: "fixturePolicy",
                  policy: "error",
                  url: "https://example.invalid/alert",
                  manifest: [],
                },
              },
            },
          },
    },
  };
}

export const SOCKET_PASS = `echo '${JSON.stringify(socketReport(true))}'; exit 0`;
export const SOCKET_FAIL = `echo '${JSON.stringify(socketReport(false))}'; exit 1`;

export interface Fixture {
  dir: string;
  bin: string;
}

export function makeFixture(): Fixture {
  const dir = mkdtempSync(join(tmpdir(), "kit-scan-char-"));
  const bin = join(dir, ".fakebin");
  mkdirSync(bin);
  writeFileSync(join(dir, "package.json"), '{"name":"t","dependencies":{}}');
  // `which <tool>` prints the fake's path when a fake exists, else exits 1 (not installed).
  tool(
    { dir, bin },
    "which",
    `[ -x "${bin}/$1" ] && [ "$1" != which ] && { echo "${bin}/$1"; exit 0; }\nexit 1`,
  );
  return { dir, bin };
}

const GRYPE_PACKAGE = "fixture";
const GRYPE_VERSION = "1.0.0";

function shellQuote(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

function grypeInventory(advisory?: string): string {
  const report = {
    components: [
      {
        type: "library",
        name: GRYPE_PACKAGE,
        version: GRYPE_VERSION,
        "bom-ref": GRYPE_PACKAGE,
        purl: `pkg:npm/${GRYPE_PACKAGE}@${GRYPE_VERSION}`,
        properties: [{ name: "syft:location:0:path", value: "/package.json" }],
      },
    ],
    ...(advisory && { vulnerabilities: [{ id: advisory, affects: [{ ref: GRYPE_PACKAGE }] }] }),
  };
  const fields = shellQuote(JSON.stringify(report).slice(1));
  return `
for arg in "$@"; do
  case "$arg" in
    cyclonedx-json=*) printf '{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"%s","type":"file"},"tools":{"components":[{"name":"grype"}]}},%s' "$PWD" ${fields} > "\${arg#*=}" ;;
  esac
done
`;
}

export function tool(f: Fixture, name: string, body: string, withInventory = true): void {
  const p = join(f.bin, name);
  const witness = name === "grype" && withInventory ? grypeInventory() : "";
  writeFileSync(p, `#!/bin/sh\n${witness}${body}\n`);
  chmodSync(p, 0o755);
}

export function grypeFindingTool(
  f: Fixture,
  advisory: string,
  level: "error" | "warning",
  securitySeverity?: string,
): void {
  const ruleId = `${advisory}-${GRYPE_PACKAGE}`;
  const rules = securitySeverity
    ? [{ id: ruleId, properties: { "security-severity": securitySeverity } }]
    : [];
  const report = JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "grype", rules } },
        results: [
          {
            ruleId,
            level,
            message: { text: `Package ${GRYPE_PACKAGE}, version ${GRYPE_VERSION} was found` },
          },
        ],
      },
    ],
  });
  tool(f, "grype", grypeInventory(advisory) + `printf '%s\\n' ${shellQuote(report)}`, false);
}

export function toml(f: Fixture, text: string): void {
  writeFileSync(join(f.dir, ".kit.toml"), text);
}

export function scan(
  f: Fixture,
  args: string[],
  env: Record<string, string> = {},
): Promise<CliResult> {
  return runCli(["scan", ...args], f.dir, {
    PATH: f.bin,
    SOCKET_SECURITY_API_TOKEN: "",
    SNYK_TOKEN: "",
    KIT_SEMGREP_CONFIG: "",
    KIT_AIRGAP: "",
    KIT_CI_STRICT: "",
    KIT_THREAT_DATA_DIR: "",
    KIT_THREAT_DATA_PUBKEY: "",
    ...env,
  });
}
