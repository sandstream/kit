#!/usr/bin/env node
// Runs only the bumblebee (known-compromise catalog) check.
// Other supply-chain checks (semgrep, socket, trivy, license) run as their
// own dedicated stages in the workflow — avoid running them twice.
import { checkSecurity } from "../dist/check-security.js";
import { BUMBLEBEE_VERSION } from "../dist/bumblebee.js";
import {
  coolingHold,
  isStaleCatalogWarning,
  stableReleases,
} from "../dist/bumblebee-cooling-hold.js";
import { limitFrom, supplyChainConfig } from "../dist/triage-cooling.js";

const all = await checkSecurity();
const bumblebee = all.filter((r) => r.name && r.name.startsWith("bumblebee"));

console.log(JSON.stringify(bumblebee, null, 2));

// Publish gate: by default only a hard "fail" blocks. But scanner-unavailable /
// download-failed / scan-incomplete return "warn" — an UNSCANNED release would
// then ship green. KIT_BUMBLEBEE_REQUIRED=1 makes "warn" block too (fail-closed),
// so a release can never ship without a completed, clean scan.
const required = ["1", "true", "on", "yes"].includes(
  (process.env.KIT_BUMBLEBEE_REQUIRED ?? "").trim().toLowerCase(),
);

// The catalog-age warning is held, not fatal, only while every newer bumblebee release is still
// inside the cooling period that forbids pinning it (src/bumblebee-cooling-hold.ts). Any lookup
// failure is no hold. The committed config sets the period; the environment cannot widen it.
async function releases() {
  try {
    const token = process.env.GITHUB_TOKEN;
    const resp = await fetch(
      "https://api.github.com/repos/perplexityai/bumblebee/releases?per_page=30",
      {
        signal: AbortSignal.timeout(15_000),
        headers: {
          Accept: "application/vnd.github+json",
          ...(token && { Authorization: `Bearer ${token}` }),
        },
      },
    );
    return resp.ok ? stableReleases(await resp.json()) : null;
  } catch {
    return null;
  }
}

let hold = null;
if (required && bumblebee.some(isStaleCatalogWarning)) {
  const days = limitFrom(await supplyChainConfig(process.cwd()), {});
  hold = coolingHold(BUMBLEBEE_VERSION, await releases(), days, Date.now());
  if (hold.held) {
    console.log(
      `::warning title=bumblebee catalog age held::catalogs are past the age limit, but every newer release (${hold.versions.join(", ")}) is inside the ${days}-day cooling period; the hold ends ${hold.endsAt}`,
    );
  } else {
    console.error(`No cooling hold for the catalog age: ${hold.reason}`);
  }
}
const held = (r) => hold?.held === true && isStaleCatalogWarning(r);
const blocking = bumblebee.filter(
  (r) => r.status === "fail" || (required && r.status === "warn" && !held(r)),
);
if (blocking.length > 0) {
  console.error(`\nFAIL: ${blocking.length} bumblebee check(s) blocked the publish gate:`);
  for (const f of blocking) console.error(`  - ${f.name} [${f.status}]: ${f.detail}`);
  if (required) console.error("(KIT_BUMBLEBEE_REQUIRED=1 — warnings are fatal)");
  process.exit(1);
}
console.log(`\nPASS: bumblebee scan ok (${bumblebee.length} result(s))`);
