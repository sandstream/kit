/**
 * Where Gemini CLI sends its prompts, read from the `.env` files it loads. magpie (kit-research
 * `magpie-vs-kit`) writes `GOOGLE_GEMINI_BASE_URL` into `~/.gemini/.env`, and `runAgentEndpoint`
 * read only the process environment, Claude Code's settings and Codex's config, so a Gemini CLI
 * pointed at a gateway gave no row.
 *
 * From google-gemini/gemini-cli main, read 2026-12-13 (`packages/core/src/core/contentGenerator.ts`,
 * `packages/core/src/code_assist/server.ts`, `packages/cli/src/config/settings.ts`,
 * `docs/reference/configuration.md`):
 *   - `GOOGLE_GEMINI_BASE_URL` overrides the Gemini API base URL (and alone selects the `gateway`
 *     auth type); `GOOGLE_VERTEX_BASE_URL` does the same for Vertex AI; `CODE_ASSIST_ENDPOINT`
 *     replaces `https://cloudcode-pa.googleapis.com`, the server behind "Login with Google". The
 *     docs say a base URL must be HTTPS off loopback; the code checks only that it parses.
 *   - `.env` lookup (`findEnvFile`): from the working directory up, `<dir>/.gemini/.env` (trusted
 *     folders only), then `<dir>/.env`; at the top, `~/.gemini/.env` then `~/.env`. Only the first
 *     file found is loaded, and a variable already in the environment wins over it.
 *
 * Both `.gemini/.env` files are read here, each reported on its own, as Codex's layers are: which
 * one Gemini CLI loads depends on trust and on the folder it starts in. A plain `.env` is not read
 * (it is an app's file as often as Gemini's); the coverage line says so. Only the endpoint keys are
 * taken from the file, and `runAgentEndpoint` shows their host, never a value.
 */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseEnvFile } from "./env-inspect.js";

/** Google's API hosts, where each Gemini CLI endpoint points by default. */
const GOOGLE_VENDOR = [".googleapis.com"];

/** Gemini CLI's endpoint variables and the vendor host suffixes they normally point at. */
export const GEMINI_ENDPOINT_VARS: { name: string; vendor: string[] }[] = [
  { name: "GOOGLE_GEMINI_BASE_URL", vendor: GOOGLE_VENDOR },
  { name: "GOOGLE_VERTEX_BASE_URL", vendor: GOOGLE_VENDOR },
  { name: "CODE_ASSIST_ENDPOINT", vendor: GOOGLE_VENDOR },
];

const NAMES = new Set(GEMINI_ENDPOINT_VARS.map((v) => v.name));

/** One `.gemini/.env` file: where it is shown, its endpoint keys, and when Gemini CLI loads it. */
export interface GeminiEnvSource {
  where: string;
  env: Record<string, string>;
  note: string;
}

/** The endpoint keys of a `.env` text, nothing else: other values (API keys) are never kept. Pure. */
export function geminiEndpointKeys(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(parseEnvFile(text.replace(/\r/g, "")))) {
    const key = rawKey.replace(/^export\s+/, "");
    if (!NAMES.has(key)) continue;
    // dotenv drops an unquoted value's trailing ` # comment`; a quoted value was unwrapped already.
    out[key] = rawValue.replace(/\s+#.*$/, "").trim();
  }
  return out;
}

function readKeys(path: string): Record<string, string> | null {
  if (!existsSync(path)) return null;
  try {
    return geminiEndpointKeys(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

function real(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

/** The project and user `.gemini/.env` files that exist; the project one once when it is the user's. */
export function geminiEnvSources(root: string, home: string): GeminiEnvSource[] {
  const out: GeminiEnvSource[] = [];
  const projectDir = join(root, ".gemini");
  const userDir = join(home, ".gemini");
  const project = real(projectDir) === real(userDir) ? null : readKeys(join(projectDir, ".env"));
  if (project) {
    out.push({
      where: ".gemini/.env",
      env: project,
      note: "Gemini CLI loads it in a trusted folder, unless the shell already sets the variable",
    });
  }
  const user = readKeys(join(userDir, ".env"));
  if (user) {
    out.push({
      where: "~/.gemini/.env",
      env: user,
      note: "Gemini CLI loads it in a trusted folder when no .env nearer the folder it starts in is found first, unless the shell already sets the variable",
    });
  }
  return out;
}
