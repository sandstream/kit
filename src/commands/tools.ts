/**
 * `kit tools list` — what is actually installed, where it came from, and whether it is current.
 *
 * The inventory nobody had. `[tools]` covered five declared pins; the tools an agent actually
 * decides from (`gh`, `op`, `docker`, `gcloud`, `psql`, …) were not declared, therefore not
 * checked, therefore invisible — and the declared ones were reported without their source or
 * their currency, so `✓ vercel 53.1.1 (need latest)` sat next to a registry that said 59.1.4
 * (#500).
 *
 * Currency lookups are opt-in per run (`--latest`) and cached with a TTL, because putting a
 * registry call per tool on the default path is how a check becomes something people skip.
 * Air-gap reports `unchecked` with the reason, never a version it did not verify.
 */

import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import { loadConfig } from "../config.js";
import { resolveConfigPath } from "../cli-shared.js";
import type { ServiceConfig } from "../config.js";
import type { AuthResult } from "../tool-auth.js";

function authNote(result: AuthResult | null): string {
  if (!result) return `  ${c.dim}auth: no probe${c.reset}`;
  return result.status === "authenticated"
    ? `  ${c.green}auth: logged in${c.reset}`
    : `  ${c.yellow}auth: not logged in (${result.command})${c.reset}`;
}

/** Probes run in parallel: each is a network round trip, and a slow one must not serialize the rest. */
async function authFor(
  facts: { name: string; path: string | null }[],
  services: Record<string, ServiceConfig>,
): Promise<Map<string, AuthResult | null>> {
  const { authProbeFor, probeAuth } = await import("../tool-auth.js");
  const { checkServices } = await import("../check-services.js");
  const run = async (command: string) => {
    const [status] = await checkServices({ probe: { login: "", check: command } });
    return { authenticated: status.authenticated, output: status.output };
  };
  const entries = await Promise.all(
    facts.map(async (f): Promise<[string, AuthResult | null]> => {
      const probe = f.path ? authProbeFor(f.name, services) : null;
      return [f.name, probe ? await probeAuth(probe, run) : null];
    }),
  );
  return new Map(entries);
}

function pad(s: string, n: number): string {
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}

type Fact = Awaited<ReturnType<(typeof import("../tool-inventory.js"))["inventoryTools"]>>[number];

async function declaredAndServices(): Promise<{
  declared: Record<string, string>;
  services: Record<string, ServiceConfig>;
}> {
  try {
    const config = await loadConfig(resolveConfigPath());
    return {
      declared: (config.tools ?? {}) as Record<string, string>,
      services: config.services ?? {},
    };
  } catch {
    return { declared: {}, services: {} }; // no config here: the undeclared inventory still prints
  }
}

function printJson(
  facts: Fact[],
  auth: Map<string, AuthResult | null>,
  withCurrency: boolean,
  withAuth: boolean,
): void {
  const tools = facts.map((f) => ({
    name: f.name,
    declared: f.declared ?? null,
    path: f.path,
    source: f.provenance?.source ?? null,
    shimmed: f.provenance?.shimmed ?? null,
    installed: f.installed,
    currency: f.currency ?? null,
    ...(withAuth ? { auth: auth.get(f.name) ?? null } : {}),
  }));
  console.log(
    JSON.stringify({ checkedCurrency: withCurrency, checkedAuth: withAuth, tools }, null, 2),
  );
}

function currencyIcon(drift: Fact["currency"]): string {
  if (drift?.drift === "behind") return `${c.yellow}!${c.reset}`;
  if (drift?.drift === "unknown") return `${c.dim}−${c.reset}`;
  return `${c.green}✓${c.reset}`;
}

function currencyNote(drift: Fact["currency"]): string {
  if (drift?.drift === "behind") return `  ${c.yellow}→ ${drift.latest} available${c.reset}`;
  if (drift?.drift === "ahead") return `  ${c.dim}ahead of ${drift.latest}${c.reset}`;
  if (drift?.drift === "unknown") return `  ${c.dim}unchecked: ${drift.reason}${c.reset}`;
  return "";
}

/** One printed row of the inventory: a missing tool, or an installed one with source and currency. */
export function toolRow(
  f: Fact,
  nameW: number,
  auth: { on: boolean; result: AuthResult | null },
): string {
  const declaredMark = f.declared ? `${c.dim}(pin ${f.declared})${c.reset}` : "";
  if (!f.path) {
    return `  ${c.red}✗${c.reset} ${pad(f.name, nameW)} ${c.red}not installed${c.reset}  ${declaredMark}`;
  }
  const source = f.provenance?.source ?? "unknown";
  const shim = f.provenance?.shimmed ? `${c.dim}(shim)${c.reset}` : "";
  const version = f.installed ?? `${c.yellow}version unreadable${c.reset}`;
  const note = currencyNote(f.currency);
  const login = auth.on ? authNote(auth.result) : "";
  return `  ${currencyIcon(f.currency)} ${pad(f.name, nameW)} ${pad(String(version), 14)} ${c.dim}${pad(source, 10)}${c.reset} ${shim} ${declaredMark}${note}${login}`;
}

function printList(
  facts: Fact[],
  auth: Map<string, AuthResult | null>,
  withCurrency: boolean,
  withAuth: boolean,
): void {
  console.log(`${c.bold}${c.cyan}kit tools list${c.reset}`);
  console.log(`${c.dim}${"─".repeat(64)}${c.reset}`);
  const nameW = Math.max(10, ...facts.map((f) => f.name.length)) + 2;
  for (const f of facts) {
    console.log(toolRow(f, nameW, { on: withAuth, result: auth.get(f.name) ?? null }));
    if (f.path && process.env.KIT_TOOLS_PATHS === "1")
      console.log(`      ${c.dim}${f.path}${c.reset}`);
  }
  console.log();
  const declaredCount = facts.filter((f) => f.declared).length;
  console.log(
    `${c.dim}${facts.length} tool(s): ${declaredCount} declared in .kit.toml, ${facts.length - declaredCount} found on PATH.${c.reset}`,
  );
  if (!withCurrency) {
    console.log(
      `${c.dim}Currency not checked — pass ${c.bold}--latest${c.reset}${c.dim} to compare against each installer's newest version (cached ${process.env.KIT_TOOL_LATEST_TTL_H ?? 24}h).${c.reset}`,
    );
  }
  if (!withAuth) {
    console.log(
      `${c.dim}Login not checked — pass ${c.bold}--auth${c.reset}${c.dim} to run each CLI's non-interactive login probe.${c.reset}`,
    );
  }
  console.log(`${c.dim}Paths: KIT_TOOLS_PATHS=1${c.reset}`);
}

export async function cmdTools(): Promise<boolean> {
  const args = process.argv.slice(3);
  const sub = args[0] && !args[0].startsWith("--") ? args[0] : "list";
  if (sub === "pin") return (await import("./tools-pin.js")).cmdToolsPin(args.slice(1));
  if (sub !== "list") {
    console.error(`${c.red}unknown subcommand: kit tools ${sub}${c.reset}`);
    console.error(
      `${c.dim}available: kit tools list [--latest] [--auth] [--json] | kit tools pin [--accept] <tool>...${c.reset}`,
    );
    return false;
  }
  const jsonMode = hasFlag(process.argv, "--json");
  const withCurrency = hasFlag(process.argv, "--latest");
  const withAuth = hasFlag(process.argv, "--auth");

  const { declared, services } = await declaredAndServices();
  const { inventoryTools } = await import("../tool-inventory.js");
  const facts = await inventoryTools(declared, { withCurrency });
  if (withCurrency) {
    // `kit check` reads this, so it warns about tools that are behind without a lookup of its own.
    const { reportFromFacts, writeCurrencyReport } = await import("../tool-currency-report.js");
    writeCurrencyReport(reportFromFacts(facts, Date.now()));
  }
  const auth = withAuth ? await authFor(facts, services) : new Map<string, AuthResult | null>();

  if (jsonMode) printJson(facts, auth, withCurrency, withAuth);
  else printList(facts, auth, withCurrency, withAuth);
  return true;
}
