import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const DOCS = resolve(import.meta.dirname, "..", "docs");

/** The command reference: the start page docs/COMMANDS.md and its docs/COMMANDS_<AREA>.md pages. */
export function commandDocPages(): string[] {
  return readdirSync(DOCS)
    .filter((name) => /^COMMANDS(?:_[A-Z_]+)?\.md$/.test(name))
    .sort();
}

/** The text of the whole command reference. */
export function commandDocs(): string {
  return commandDocPages()
    .map((name) => readFileSync(join(DOCS, name), "utf8"))
    .join("\n");
}
