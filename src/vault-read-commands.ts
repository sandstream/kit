/**
 * Which vault command lines write a secret's value to standard output.
 *
 * Read from each tool's own documentation on 2026-12-25: 1Password `op`, HashiCorp `vault` and
 * OpenBao `bao`, Infisical, Doppler, Bitwarden `bw`, Keeper `ksm` and `keeper`, AWS, Google Cloud and
 * Azure, `pass` and `gopass`, and macOS `security`. A form that hides the value (`op item get` without
 * `--reveal`), names only (`doppler secrets --only-names`), copies to the clipboard or writes to a file
 * is not one. Not listed: `kubectl get secret`, `pass <name>` without `show`, other vaults. Pure.
 */
interface Call {
  /** The words that are not options, joined with single spaces and padded, to look for a subcommand. */
  words: string;
  has(...options: string[]): boolean;
  /** The value of an option, as `--x v` or `--x=v`; "" when it is absent. */
  value(...options: string[]): string;
}

function callOf(args: readonly string[]): Call {
  const named = (a: string, option: string) => a === option || a.startsWith(`${option}=`);
  return {
    words: ` ${args.filter((a) => !a.startsWith("-")).join(" ")} `,
    has: (...options) => args.some((a) => options.some((o) => named(a, o))),
    value: (...options) => {
      const i = args.findIndex((a) => options.some((o) => named(a, o)));
      if (i < 0) return "";
      return args[i]!.includes("=")
        ? args[i]!.slice(args[i]!.indexOf("=") + 1)
        : (args[i + 1] ?? "");
    },
  };
}

const says = (call: Call, sub: string): boolean => call.words.includes(` ${sub} `);
const TO_FILE = ["-o", "--out-file"];

/** An AWS or Azure `--query` that leaves the value out (`--query ARN`, `--query id`). */
const queriesOther = (call: Call): boolean =>
  call.has("--query") && !/value|secret(?:string|binary)|[*@]/i.test(call.value("--query"));

function onePassword(c: Call): string | null {
  if (c.has(...TO_FILE)) return null;
  for (const sub of ["read", "inject", "document get"]) if (says(c, sub)) return sub;
  const shown = c.has("--reveal", "--otp") || c.value("--format") === "json";
  return says(c, "item get") && shown ? "item get" : null;
}

function hashicorp(c: Call): string | null {
  if (says(c, "kv get")) return "kv get";
  return /^ read (?!(?:sys|auth|identity)\/)\S/.test(c.words) ? "read" : null;
}

function doppler(c: Call): string | null {
  if (says(c, "secrets get")) return "secrets get";
  if (says(c, "secrets download")) return c.has("--no-file") ? "secrets download --no-file" : null;
  return c.words === " secrets " && !c.has("--only-names") ? "secrets" : null;
}

function infisical(c: Call): string | null {
  if (says(c, "secrets get")) return "secrets get";
  if (says(c, "export")) return c.has("--output-file") ? null : "export";
  return c.words === " secrets " ? "secrets" : null;
}

function keeperSecrets(c: Call): string | null {
  if (says(c, "secret notation")) return "secret notation";
  const shown = c.has("--unmask", "--json", "-f", "--field");
  return says(c, "secret get") && shown ? "secret get" : null;
}

function keeper(c: Call): string | null {
  if (says(c, "find-password")) return c.value("--output") === "clipboard" ? null : "find-password";
  return says(c, "get") && c.has("--unmask") ? "get --unmask" : null;
}

function aws(c: Call): string | null {
  if (queriesOther(c)) return null;
  for (const sub of ["get-secret-value", "batch-get-secret-value"])
    if (says(c, `secretsmanager ${sub}`)) return `secretsmanager ${sub}`;
  const sub = / ssm (get-parameter\S*) /.exec(c.words)?.[1];
  return sub && c.has("--with-decryption") ? `ssm ${sub} --with-decryption` : null;
}

const bitwarden = (c: Call): string | null =>
  / (get (?:password|totp|item|notes)|list items) /.exec(c.words)?.[1] ?? null;
const passwordStore = (c: Call): string | null =>
  says(c, "show") && !c.has("-c", "--clip") ? "show" : null;

const TOOLS: Record<string, (call: Call) => string | null> = {
  op: onePassword,
  vault: hashicorp,
  bao: hashicorp,
  doppler,
  infisical,
  bw: bitwarden,
  ksm: keeperSecrets,
  keeper,
  aws,
  gcloud: (c) =>
    says(c, "secrets versions access") && !c.has("--out-file") ? "secrets versions access" : null,
  az: (c) => (says(c, "keyvault secret show") && !queriesOther(c) ? "keyvault secret show" : null),
  pass: passwordStore,
  gopass: passwordStore,
  security: (c) =>
    / (find-(?:generic|internet)-password) /.exec(c.words)?.[1] && c.has("-w", "-g")
      ? "find-generic-password -w"
      : null,
};

/** `op read` and the like when this command prints a secret's value, or null. */
export function vaultReadCommand(tool: string, args: readonly string[]): string | null {
  const read = Object.hasOwn(TOOLS, tool) ? TOOLS[tool] : undefined;
  if (!read || args.some((a) => a === "--help" || a === "-h")) return null;
  const sub = read(callOf(args));
  return sub ? `${tool} ${sub}` : null;
}
