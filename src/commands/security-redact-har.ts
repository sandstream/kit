/**
 * `kit security redact-har <file.har> [--out <out.har> | --in-place] [--json]`
 *
 * Redacts auth headers, cookies, sensitive query/form params, and secret-shaped tokens from a
 * browser/mitmproxy HAR archive before sharing or inspecting with an agent.
 */
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { flagValue, hasFlag } from "../utils/flags.js";
import { redactHar } from "../har-redact.js";
import { readRegularFileBytesIfPresent } from "../upstream-safe-read.js";

const MAX_HAR_BYTES = 50 * 1024 * 1024;

function positionalHar(argv: string[]): string | undefined {
  for (let i = 4; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--out") {
      i++;
      continue;
    }
    if (a.startsWith("-")) continue;
    return a;
  }
  return undefined;
}

export function cmdSecurityRedactHar(argv: string[]): boolean {
  const inputArg = positionalHar(argv);
  if (!inputArg) {
    console.error(
      "Usage: kit security redact-har <file.har> [--out <out.har> | --in-place] [--json]",
    );
    return false;
  }
  const inPlace = hasFlag(argv, "--in-place");
  const outArg = flagValue(argv, "--out");
  if (inPlace && outArg) {
    console.error("kit security redact-har: pass either --in-place or --out, not both");
    return false;
  }
  const srcPath = resolve(inputArg);
  const bytes = readRegularFileBytesIfPresent(srcPath, MAX_HAR_BYTES);
  if (!bytes) {
    console.error(
      `kit security redact-har: cannot read ${inputArg} (missing, non-regular, or >50 MB)`,
    );
    return false;
  }
  let result: ReturnType<typeof redactHar>;
  try {
    result = redactHar(bytes.toString("utf8"));
  } catch (err) {
    console.error(`kit security redact-har: ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
  const destPath = inPlace ? srcPath : outArg ? resolve(outArg) : undefined;
  if (destPath) {
    writeFileSync(destPath, result.redacted, { encoding: "utf8", mode: 0o600 });
    if (hasFlag(argv, "--json")) console.log(JSON.stringify({ file: destPath, ...result.stats }));
    else
      console.log(
        `Redacted ${destPath} (${result.stats.entries} entries, ${result.stats.headersRedacted} headers, ${result.stats.cookiesRedacted} cookies)`,
      );
  } else {
    process.stdout.write(result.redacted);
  }
  return true;
}
