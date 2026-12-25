/**
 * What a guess at an emailed sign-in code costs, from `supabase/config.toml` (owner decision
 * 2026-12-25; kit-research `otp-guessing-swarm-vs-kit`).
 *
 * Supabase limits code checks per IP address ("30 requests per 5 minutes") and documents no limit per
 * code or account, so many addresses together can guess: one reported attack made 2.3 million guesses
 * from 1,438 addresses in seven hours. What the project controls is the code's length
 * (`auth.email.otp_length`, 6 to 10, default 6), its life (`otp_expiry`, default 3600 s) and the limit
 * (`auth.rate_limit.token_verifications`, default 30 per 5 minutes). The row says what 1,000 addresses
 * get out of those three numbers, so a person can judge them.
 *
 * Warns when that chance is 1 in 100 or more per live code. Severity low; medium when the project has
 * raised the limit or the life above the default. The file sets the local stack, and the hosted project
 * only when it is pushed: the hosted values are in the dashboard, which kit does not read, and the row
 * says so. Not read: captcha, SMS and MFA codes. No network, no model.
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { parse } from "smol-toml";
import type { SecurityCheckResult } from "./security-types.js";

const FILE = "supabase/config.toml";
const NAME = "Supabase sign-in codes";
const ADDRESSES = 1000;
const DEFAULTS = { length: 6, expiry: 3600, checks: 30 };

const GUESS_RULE = {
  id: "CWE-307",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/307.html",
  title: "Improper Restriction of Excessive Authentication Attempts",
};

type Table = Record<string, unknown>;
const table = (v: unknown): Table =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Table) : {};
/** A whole positive number, else the default Supabase uses when the key is absent. */
const count = (v: unknown, otherwise: number): number =>
  typeof v === "number" && Number.isInteger(v) && v > 0 ? v : otherwise;

/** The share of all codes that `ADDRESSES` addresses can try while one code lives, 0 to 1. */
export function guessChance(length: number, expirySeconds: number, checksPer5Min: number): number {
  const guesses = ADDRESSES * checksPer5Min * (expirySeconds / 300);
  return Math.min(1, guesses / 10 ** length);
}

const percent = (p: number): string => `${Number((p * 100).toPrecision(2))}%`;

function judge(auth: Table): SecurityCheckResult {
  const email = table(auth.email);
  const length = count(email.otp_length, DEFAULTS.length);
  const expiry = count(email.otp_expiry, DEFAULTS.expiry);
  const checks = count(table(auth.rate_limit).token_verifications, DEFAULTS.checks);
  const chance = guessChance(length, expiry, checks);
  const eight = guessChance(Math.max(8, length), expiry, checks);
  const base = { category: "exposure" as const, name: NAME };
  const facts =
    `${FILE}: codes have ${length} digits and live ${expiry} s, and each address may check ${checks} ` +
    `per 5 minutes. ${ADDRESSES} addresses can try ${percent(chance)} of all codes while one lives`;
  const hosted =
    "The hosted project can differ: its values are in the dashboard, which kit does not read";
  if (chance < 0.01) return { ...base, status: "pass", detail: `${facts}. ${hosted}` };
  const raised = checks > DEFAULTS.checks || expiry > DEFAULTS.expiry;
  return {
    ...base,
    status: "warn",
    severity: raised ? "medium" : "low",
    detail: `${facts}. Supabase documents no limit per code. ${hosted}`,
    suggestion:
      `set otp_length = 8 or more under [auth.email] (8 digits here: ${percent(eight)}), keep otp_expiry ` +
      "and token_verifications at or under their defaults (3600 and 30), and turn on captcha for sign-in",
    rule: GUESS_RULE,
  };
}

/** The row for a Supabase project, or null when there is no config file or email sign-in is off. */
export async function checkSupabaseSignInCodes(root: string): Promise<SecurityCheckResult | null> {
  let text: string;
  try {
    text = await readFile(join(root, "supabase", "config.toml"), "utf8");
  } catch {
    return null; // not a Supabase CLI project
  }
  try {
    const auth = table(table(parse(text)).auth);
    if (auth.enabled === false || table(auth.email).enable_signup === false) return null;
    return judge(auth);
  } catch {
    const detail = `${FILE} is not valid TOML; the sign-in code settings were not read`;
    return {
      category: "exposure",
      name: NAME,
      status: "warn",
      severity: "low",
      detail,
      didNotRun: true,
    };
  }
}
