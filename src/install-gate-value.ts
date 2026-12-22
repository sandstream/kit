/**
 * Moving value: commands that send or sign with a wallet, or print a wallet's key, for `gate-bash`
 * (ADR-0012 class 6; the owner's decision of 2026-12-21).
 *
 * kit-research `privy-agent-wallets-vs-kit` measured `cast send`, `solana transfer`,
 * `privy-agent-wallet rpc|fund` and `echo $PRIVATE_KEY` passing with exit 0. A transfer on a chain
 * cannot be taken back. kit's refusal is a floor that makes a person look first; a spending limit
 * belongs at the signer (a wallet policy, a hardware key), where the command text cannot change it.
 *
 * Refused, each command as the tool's own source or README gives it:
 *   - Foundry `cast send|publish|batch-send`, `mktx` and `batch-mktx` (signed), `erc20
 *     transfer|approve|mint|burn`, `wallet sign|sign-auth`, `rpc eth_send…`, and the two that print
 *     a key, `wallet private-key|decrypt-keystore`, under their aliases; `forge script|create` with
 *     `--broadcast`;
 *   - `solana transfer`, `create-stake-account`, `withdraw-stake`, `sign-offchain-message`;
 *     `spl-token transfer|approve|burn`;
 *   - `privy-agent-wallet` (`paw`) `rpc` and `fund`, and a `curl`-like request to Privy's wallet RPC
 *     endpoint, which only sends and signs;
 *   - printing a variable named like a key (`PRIVATE_KEY`, `DEPLOYER_PRIVATE_KEY`, `MNEMONIC`,
 *     `SEED_PHRASE`): `echo`, `printenv NAME`, `declare -p`, `Get-Item env:`, inline interpreter
 *     code, and a filter over the whole environment (`env | grep PRIVATE_KEY`).
 * Wallet key files are home credential stores (`home-credential-stores`).
 *
 * Passing on purpose: reads (`cast call`, `solana balance`, `solana address`), `--help`, a
 * transaction to a node the command names on this machine (`--rpc-url http://127.0.0.1:8545`,
 * `solana --url localhost`), which moves nothing of value, a key handed to the tool that uses it
 * (`--private-key $PK`), and a test that a variable is set (`${PRIVATE_KEY:+set}`, `${#NAME}`).
 *
 * Not covered: a transaction sent by a script or by a wallet or exchange CLI not named here, a raw
 * JSON-RPC body sent with `curl`, `spl-token mint`, `solana program deploy`, Privy's server named by
 * an environment variable, and a key under a name without one of the endings above (`$PK`). An
 * RPC alias from `foundry.toml` is not read, so it counts as remote, and so does a test network.
 *
 * Read without execution, through the carriers in `gate-bash-carriers`. Pure.
 */
import { readThroughCarriers } from "./gate-bash-carriers.js";
import { bin } from "./install-gate-hooks.js";
import type { Refusal } from "./install-gate-next-step.js";
import {
  ENV_ITEM,
  filterPattern,
  FILTERS,
  forgeTokenRefusal,
  INLINE,
  OUTPUT,
  PRINTS,
} from "./install-gate-token-reads.js";

/** What was caught: a transaction or signature, or a key that reaches the transcript. */
export interface ValueHit {
  kind: "moves value" | "reads wallet key material";
  named: string;
}

const moves = (named: string): ValueHit => ({ kind: "moves value", named });
const reads = (named: string): ValueHit => ({ kind: "reads wallet key material", named });

/** Non-option words, skipping the values of `valueOptions`. */
function wordsOf(args: string[], valueOptions: ReadonlySet<string>): string[] {
  const words: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (valueOptions.has(args[i]!)) i++;
    else if (!args[i]!.startsWith("-")) words.push(args[i]!);
  }
  return words;
}

/** Every value given to one of `names`, as `--name value`, `--name=value` or `-nvalue`. */
function valuesOf(args: string[], names: string[]): string[] {
  return args.flatMap((a, i) => {
    if (names.includes(a)) return [args[i + 1] ?? ""];
    const name = names.find((n) => a.startsWith(n.startsWith("--") ? `${n}=` : n));
    if (name === undefined || (a.startsWith("--") && !name.startsWith("--"))) return [];
    return [a.slice(name.length).replace(/^=/, "")];
  });
}

const LOOPBACK = /^(?:https?|wss?):\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)/i;
/** Whether every node the command names is on this machine; naming none is not local. */
const allLocal = (urls: string[], local = LOOPBACK) =>
  urls.length > 0 && urls.every((u) => local.test(u));
const asksHelp = (args: string[]) => args.some((a) => a === "--help" || a === "-h");

// ── Foundry ──────────────────────────────────────────────────────────────────────────────────

const CAST_GLOBAL_VALUES = new Set(["--color", "--threads", "--jobs", "-j", "--profile"]);
/** `cast` commands that send or sign, by name and alias (Foundry `crates/cast/src/opts.rs`). */
const CAST_SENDS = new Map([
  ["send", "send"],
  ["s", "send"],
  ["publish", "publish"],
  ["p", "publish"],
  ["batch-send", "batch-send"],
  ["bs", "batch-send"],
  ["mktx", "mktx"],
  ["m", "mktx"],
  ["batch-mktx", "batch-mktx"],
  ["bm", "batch-mktx"],
]);
const CAST_ERC20 = /^(transfer|t|send|approve|a|mint|m|burn|bu)$/;
const CAST_SIGNS = /^(sign|s|sign-auth|sa)$/;
const CAST_PRINTS_KEY = /^(private-key|pk|derive-private-key|decrypt-keystore|dk)$/;
const RPC_SENDS = /^(eth_send(Raw)?Transaction(Sync)?|eth_sign\w*|personal_sign)$/;

/** Whether the node is named and on this machine: `--rpc-url`, or `ETH_RPC_URL=` before the command. */
function foundryLocal(args: string[], env: string[]): boolean {
  const flags = valuesOf(args, ["--rpc-url", "-r", "--fork-url", "-f"]);
  const set = env.filter((e) => e.startsWith("ETH_RPC_URL=")).map((e) => e.slice(12));
  return allLocal(flags.length > 0 ? flags : set);
}

function castWallet(sub: string): ValueHit | null {
  if (CAST_PRINTS_KEY.test(sub)) return reads(`cast wallet ${sub}`);
  return CAST_SIGNS.test(sub) ? moves(`cast wallet ${sub}`) : null;
}

function cast(args: string[], env: string[]): ValueHit | null {
  const [sub = "", next = ""] = wordsOf(args, CAST_GLOBAL_VALUES);
  if (asksHelp(args)) return null;
  if (sub === "wallet" || sub === "w") return castWallet(next);
  if (foundryLocal(args, env)) return null;
  const send = CAST_SENDS.get(sub);
  if (send) return args.includes("--raw-unsigned") ? null : moves(`cast ${send}`);
  if (/^erc20(-token)?$/.test(sub))
    return CAST_ERC20.test(next) ? moves(`cast erc20 ${next}`) : null;
  return sub === "rpc" && RPC_SENDS.test(next) ? moves(`cast rpc ${next}`) : null;
}

/** `forge script` and `forge create` only simulate until `--broadcast` sends the transactions. */
function forge(args: string[], env: string[]): ValueHit | null {
  const [sub = ""] = wordsOf(args, CAST_GLOBAL_VALUES);
  const sends = /^(script|create|c)$/.test(sub) && args.includes("--broadcast");
  return sends && !asksHelp(args) && !foundryLocal(args, env)
    ? moves(`forge ${sub} --broadcast`)
    : null;
}

// ── Solana ───────────────────────────────────────────────────────────────────────────────────

/** Options that take a value and may stand before the command (`cli/src/clap_app.rs`). */
const SOLANA_VALUES = new Set(
  (
    "-C --config -u --url --ws -k --keypair --commitment --output --rpc-timeout " +
    "--confirm-timeout -p --program-id --program-2022 --fee-payer"
  ).split(" "),
);
const SOLANA_LOCAL = /^(?:l|localhost|https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?\/?)$/i;
const SOLANA_SENDS = /^(transfer|create-stake-account(-checked)?|withdraw-stake)$/;
const SPL_SENDS = /^(transfer|approve|burn)$/;

/** `solana` and `spl-token`: a command that sends, unless it names a validator on this machine. */
function solana(head: string, args: string[]): ValueHit | null {
  const [sub = ""] = wordsOf(args, SOLANA_VALUES);
  if (asksHelp(args)) return null;
  if (sub === "sign-offchain-message") return moves(`${head} ${sub}`);
  const sends = (head === "solana" ? SOLANA_SENDS : SPL_SENDS).test(sub);
  return sends && !allLocal(valuesOf(args, ["--url", "-u"]), SOLANA_LOCAL)
    ? moves(`${head} ${sub}`)
    : null;
}

// ── Privy ────────────────────────────────────────────────────────────────────────────────────

function privy(args: string[]): ValueHit | null {
  const sub = wordsOf(args, new Set(["--api-url"])).find(
    (w) => !/^(paw|privy-agent-wallet)$/.test(w),
  );
  if (asksHelp(args) || (sub !== "rpc" && sub !== "fund")) return null;
  return moves(`privy-agent-wallet ${sub}`);
}

/** Privy's wallet RPC endpoint; every method it takes sends or signs (docs.privy.io). */
const PRIVY_RPC = /^https:\/\/api\.privy\.io\/v1\/wallets\/[^/]+\/rpc(?:[?#]|$)/i;

function request(head: string, args: string[]): ValueHit | null {
  return args.some((a) => PRIVY_RPC.test(a)) ? moves(`${head} to Privy's wallet RPC`) : null;
}

const SENDERS = new Map<string, (args: string[], env: string[]) => ValueHit | null>([
  ["cast", cast],
  ["forge", forge],
  ["solana", (a) => solana("solana", a)],
  ["spl-token", (a) => solana("spl-token", a)],
  ["privy-agent-wallet", privy],
  ["agent-wallet-cli", privy],
  ["paw", privy],
  ...["curl", "wget", "http", "https", "xh"].map(
    (h): [string, (args: string[]) => ValueHit | null] => [h, (a) => request(h, a)],
  ),
]);

// ── Printing a key variable ──────────────────────────────────────────────────────────────────

/** A variable named like a wallet key: one of these endings, alone or after a prefix and `_`. */
const KEY_NAME = String.raw`(?:[A-Z0-9_]*_)?(?:PRIVATE_KEY|MNEMONIC|SEED_PHRASE)(?![A-Za-z0-9_])`;
const IS_KEY_NAME = new RegExp(`^${KEY_NAME}$`);
/** `$NAME` or `${NAME…}`, but not `${NAME:+set}`, which prints only whether it is set. */
const SHELL_KEY = new RegExp(String.raw`\$(?:${KEY_NAME}|\{!?${KEY_NAME}(?!:?\+))`);
/** `$env:NAME` and `%NAME%`; Windows reads variable names in any case. */
const WINDOWS_KEY = new RegExp(String.raw`\$\{?env:${KEY_NAME}|%${KEY_NAME}%`, "i");
const KEY_DRIVE = new RegExp(`^env:${KEY_NAME}$`, "i");
const KEY_IN_CODE = new RegExp(`(?<![A-Za-z0-9_])${KEY_NAME}`);

/** A command that prints every variable, piped on. Text from elsewhere (`git diff |`) is not a key. */
const DUMPS_ENV =
  /(?:^|[;&|(\s])(?:env|printenv|set|export(?:\s+-p)?|declare(?:\s+-\w+)?|(?:gci|dir|ls|Get-ChildItem)\s+env:)\s*\|/i;

/** `env | grep PRIVATE_KEY`: a filter on standard input whose pattern names a key. */
function keyFilter(head: string, args: string[]): ValueHit | null {
  const found = filterPattern(head, args);
  return found?.stdin && /PRIVATE_KEY|MNEMONIC|SEED_PHRASE/i.test(found.pattern)
    ? reads(`${head} ${found.pattern} (on standard input)`)
    : null;
}

/** `node -e 'console.log(process.env.PRIVATE_KEY)'`. */
function keyInline(head: string, args: string[]): ValueHit | null {
  const flag = INLINE.get(head);
  const at = flag ? args.findIndex((a) => flag.test(a)) : -1;
  const code = at < 0 ? "" : (args[at + 1] ?? "");
  const prints = PRINTS.test(code) || /^(-p|--print)$/.test(args[at] ?? "");
  return prints && KEY_IN_CODE.test(code) ? reads(`${head} ${args[at]} …`) : null;
}

function keyRead(head: string, args: string[]): ValueHit | null {
  const names = head === "printenv" || head === "declare" || head === "typeset";
  if (names)
    return args.some((a) => IS_KEY_NAME.test(a)) ? reads(`${head} ${args.join(" ")}`) : null;
  if (ENV_ITEM.has(head) && args.some((a) => KEY_DRIVE.test(a)))
    return reads(`${head} ${args.join(" ")}`);
  if (OUTPUT.has(head) && args.some((a) => SHELL_KEY.test(a) || WINDOWS_KEY.test(a)))
    return reads(`${head} of a key variable`);
  return keyInline(head, args);
}

const KEY_READERS = new Set([
  "printenv",
  "declare",
  "typeset",
  ...OUTPUT,
  ...ENV_ITEM,
  ...FILTERS,
  ...INLINE.keys(),
]);

/** The command in `command` that moves value or prints a wallet key, or null. Pure. */
export function valueCommand(command: string): ValueHit | null {
  const dumped = DUMPS_ENV.test(command);
  return readThroughCarriers(command, {
    isTarget: (word) => SENDERS.has(headOf(word)) || KEY_READERS.has(bin(word)),
    read: (word, args, env) => {
      const head = bin(word);
      const sent = SENDERS.get(headOf(word))?.(args, env) ?? keyRead(head, args);
      return sent ?? (dumped && FILTERS.has(head) ? keyFilter(head, args) : null);
    },
  });
}

/** The command name without a path, `.exe` or a runner's `@version`. */
function headOf(word: string): string {
  return bin(word).replace(/^([^@]+)@.*$/, "$1");
}

/** The refusal, read from the command with data-only here-documents removed. */
export function valueRefusal(heredocs: { command: string; expansions: string[] }): Refusal | null {
  const found = [heredocs.command, ...heredocs.expansions]
    .map((c) => valueCommand(c))
    .find(Boolean);
  if (!found) return null;
  if (found.kind === "reads wallet key material") {
    return {
      reason:
        `prints a wallet key (${found.named}); whoever reads the transcript or a log of it can ` +
        "move everything the wallet holds (fail-closed)",
      refusal: found.kind,
    };
  }
  return {
    reason:
      `cannot be undone: moves value (${found.named}). Ask the person to run it themselves; ` +
      "an agent does not send or sign with a wallet (fail-closed)",
    refusal: found.kind,
  };
}

/** The forge-token refusals, then the value class above. */
export function tokenOrValueRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  return forgeTokenRefusal(heredocs) ?? valueRefusal(heredocs);
}
