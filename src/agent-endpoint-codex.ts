/**
 * Where Codex sends its prompts, read from its config files. `OPENAI_BASE_URL` in the environment is
 * one way to redirect Codex; its own `config.toml` is the usual one, and `runAgentEndpoint` read
 * only the environment and Claude Code's settings, so a Codex provider on `localhost` or on a
 * third-party host over plain HTTP gave no row (kit-research `llm-os-wasm-browser-inference-vs-kit`).
 *
 * Keys, from developers.openai.com/codex/config-reference and /config-advanced (read 2026-11-29):
 *   - `model_provider`: "Provider id from `model_providers` (default: `openai`)."
 *   - `model_providers.<id>.base_url`: "API base URL for the model provider." Built-in ids
 *     (`openai`, `ollama`, `lmstudio`, `amazon-bedrock`, `amazon-bedrock-runtime`, `gcp`) are
 *     reserved and cannot be overridden.
 *   - `openai_base_url`: "Base URL override for the built-in `openai` model provider."
 *   - Codex "ignores the following keys in project-local `.codex/config.toml` and prints a startup
 *     warning": among them `openai_base_url`, `model_provider` and `model_providers`. The project
 *     file is still read here, with the same severity, and the row says Codex ignores it: an older
 *     Codex may obey it, and a copy into the user config would.
 *   - Profiles: `--profile <name>` overlays `$CODEX_HOME/<name>.config.toml`; Codex before 0.134.0
 *     read `[profiles.<name>]` tables (layers from `codexLayers`).
 *
 * Every provider with a `base_url` is reported, selected or not: a profile or `-c model_provider=`
 * selects it per run. `runAgentEndpoint` classifies them and shows the host only, never the URL.
 */
import { codexLayers, type CodexLayer } from "./agent-codex-approvals.js";

/** Built-in providers that send every prompt to a model server on this machine. */
const LOCAL_BUILTINS = new Set(["ollama", "lmstudio"]);

/** One endpoint a Codex layer sets: a URL to classify, or a built-in local provider. */
export interface CodexEndpoint {
  variable: string;
  where: string;
  /** The configured URL; absent for a built-in local provider, which has no URL in the file. */
  url?: string;
  /** For a built-in local provider, the host to show. */
  local?: string;
  /** What else the reader needs: whether the provider is selected, or that Codex ignores the file. */
  note: string;
}

type Table = Record<string, unknown>;

function asTable(v: unknown): Table {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Table) : {};
}

function selection(layer: CodexLayer, id: string): string {
  const chosen = layer.table.model_provider ?? layer.base.model_provider;
  return chosen === id
    ? `selected by model_provider = "${id}"`
    : `defined, not selected here; --profile or -c model_provider=${id} selects it`;
}

function nonEmpty(v: unknown): v is string {
  return typeof v === "string" && v.trim() !== "";
}

/** The endpoints one layer sets. Pure. */
export function codexLayerEndpoints(layer: CodexLayer): CodexEndpoint[] {
  const ignored = layer.project
    ? "; current Codex ignores this key in a project .codex/config.toml and warns at startup, an older Codex may obey it"
    : "";
  const out: CodexEndpoint[] = [];
  const { where, table } = layer;
  if (nonEmpty(table.openai_base_url)) {
    out.push({
      variable: "openai_base_url",
      where,
      url: table.openai_base_url,
      note: "the built-in openai provider" + ignored,
    });
  }
  for (const [id, p] of Object.entries(asTable(table.model_providers))) {
    const url = asTable(p).base_url;
    if (nonEmpty(url)) {
      out.push({
        variable: `model_providers.${id}.base_url`,
        where,
        url,
        note: selection(layer, id) + ignored,
      });
    }
  }
  const id = table.model_provider;
  if (typeof id === "string" && LOCAL_BUILTINS.has(id)) {
    out.push({
      variable: `model_provider = "${id}"`,
      where,
      local: `a local ${id} server`,
      note: `the built-in ${id} provider` + ignored,
    });
  }
  return out;
}

/** The endpoints every Codex config layer under `root` and the Codex home sets. */
export function codexEndpoints(
  root: string,
  home: string,
  env: Record<string, unknown>,
): CodexEndpoint[] {
  return codexLayers(root, home, env).flatMap(codexLayerEndpoints);
}
