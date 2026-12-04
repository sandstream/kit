/**
 * What in a project shows that it uses a service or a language that an agent plugin is for.
 *
 * `kit agent-plugins` compares this with the plugins that are on in the project. A plugin is
 * suggested off only when kit has signals for it and none is present, and suggested for a look only
 * when one is present. A plugin with no row here gets no suggestion either way: kit says it cannot
 * judge it instead of guessing (ADR-0001: no model in kit's core, so no reading of descriptions).
 *
 * Signals are facts a reader can check in the repository: a file or folder at the root, a
 * dependency in a manifest, or source files with an extension. Read-only, and no network.
 */
import { existsSync, readdirSync } from "node:fs";
import { extname, join } from "node:path";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

/** One plugin and what shows that a project uses what it is for. */
export interface PluginSignals {
  /** `<plugin>@<marketplace>`, as Claude Code's `enabledPlugins` names it. */
  id: string;
  /** Paths relative to the project root; a trailing `/` means a folder. */
  files?: string[];
  /** Names of entries at the root or one level down that end with one of these (`.xcodeproj`). */
  suffixes?: string[];
  /** npm dependency names; a name ending with `/` is a scope (`@sentry/`). */
  npm?: string[];
  /** Python distribution names, as `requirements*.txt` or `pyproject.toml` write them. */
  pypi?: string[];
  /** Composer package names. */
  composer?: string[];
  /** Source file extensions, with the dot. */
  ext?: string[];
}

const OFFICIAL = "claude-plugins-official";
const row = (name: string, s: Omit<PluginSignals, "id">): PluginSignals => ({
  id: `${name}@${OFFICIAL}`,
  ...s,
});

/** The plugins kit can judge. Add a row only with signals a reader can check in a repository. */
export const PLUGIN_SIGNALS: readonly PluginSignals[] = [
  row("xcode", { suffixes: [".xcodeproj", ".xcworkspace"], files: ["Package.swift"] }),
  row("swift-lsp", { ext: [".swift"] }),
  row("typescript-lsp", { ext: [".ts", ".tsx"] }),
  row("pyright-lsp", { ext: [".py"] }),
  row("rust-analyzer-lsp", { files: ["Cargo.toml"] }),
  row("gopls-lsp", { files: ["go.mod"] }),
  row("php-lsp", { files: ["composer.json"] }),
  row("vercel", { files: ["vercel.json", ".vercel/"] }),
  row("supabase", { files: ["supabase/config.toml"], npm: ["@supabase/"], pypi: ["supabase"] }),
  row("stripe", { npm: ["stripe", "@stripe/"], pypi: ["stripe"], composer: ["stripe/stripe-php"] }),
  row("sentry", { npm: ["@sentry/"], pypi: ["sentry-sdk"], composer: ["sentry/sentry"] }),
  row("sentry-cli", { files: [".sentryclirc", "sentry.properties"], npm: ["@sentry/cli"] }),
  row("posthog", { npm: ["posthog-js", "posthog-node"], pypi: ["posthog"] }),
  row("firebase", { files: ["firebase.json", ".firebaserc"], npm: ["firebase", "firebase-admin"] }),
  row("expo", { npm: ["expo"] }),
  row("resend", { npm: ["resend"], pypi: ["resend"] }),
  row("revenuecat", { npm: ["react-native-purchases", "@revenuecat/"] }),
  row("data-engineering", { files: ["dags/"], pypi: ["apache-airflow"] }),
  row("pydantic-ai", { pypi: ["pydantic-ai", "pydantic-ai-slim"] }),
  row("playwright", { npm: ["@playwright/test", "playwright"], pypi: ["playwright"] }),
  row("mintlify", { files: ["mint.json"] }),
  row("agent-sdk-dev", {
    npm: ["@anthropic-ai/claude-agent-sdk"],
    pypi: ["claude-agent-sdk"],
  }),
  row("cloudflare", { files: ["wrangler.toml", "wrangler.jsonc", "wrangler.json"] }),
  row("railway", { files: ["railway.json", "railway.toml"] }),
  row("render", { files: ["render.yaml"] }),
  row("neon", { npm: ["@neondatabase/"] }),
  row("planetscale", { npm: ["@planetscale/"] }),
  row("prisma", { files: ["prisma/schema.prisma"], npm: ["prisma", "@prisma/client"] }),
  row("mongodb", { npm: ["mongodb", "mongoose"], pypi: ["pymongo"] }),
  row("terraform", { ext: [".tf"] }),
  row("laravel-boost", { composer: ["laravel/framework"] }),
  row("auth0", { npm: ["@auth0/"], pypi: ["auth0-python"] }),
];

/** What a project holds that the signals are read against. */
export interface ProjectFacts {
  root: string;
  /** Names at the root and one level down, with `/` after a folder. */
  entries: Set<string>;
  npm: Set<string>;
  pypi: Set<string>;
  composer: Set<string>;
  ext: Set<string>;
}

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "vendor",
  ".venv",
  "venv",
  "target",
  ".next",
  "coverage",
]);
const MAX_FILES = 20_000;
const MAX_DEPTH = 6;

/**
 * A manifest's text, or null. The repository is untrusted: a symlink, FIFO or device is refused and
 * the size is checked on the open descriptor, so a planted file cannot hang or exhaust the read.
 */
function readText(path: string): string | null {
  try {
    return readRegularFileBytesIfPresent(path, 2_000_000)?.toString("utf8") ?? null;
  } catch {
    return null;
  }
}

function list(dir: string): { name: string; dir: boolean }[] {
  try {
    return readdirSync(dir, { withFileTypes: true }).map((e) => ({
      name: e.name,
      dir: e.isDirectory(),
    }));
  } catch {
    return [];
  }
}

/** npm dependency names from one package.json (all four dependency fields). */
function npmNames(path: string, into: Set<string>): void {
  const text = readText(path);
  if (text === null) return;
  try {
    const pkg = JSON.parse(text) as Record<string, unknown>;
    for (const field of [
      "dependencies",
      "devDependencies",
      "peerDependencies",
      "optionalDependencies",
    ]) {
      const deps = pkg[field];
      if (deps && typeof deps === "object" && !Array.isArray(deps))
        for (const name of Object.keys(deps)) into.add(name);
    }
  } catch {
    // not JSON: no names
  }
}

/** Python distribution names from requirements files and pyproject.toml, lower-cased. */
function pypiNames(root: string, into: Set<string>): void {
  const files = list(root)
    .filter((e) => !e.dir && /^requirements.*\.txt$|^pyproject\.toml$/.test(e.name))
    .map((e) => join(root, e.name));
  for (const file of files) {
    const text = readText(file) ?? "";
    for (const m of text.matchAll(/^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)/gm))
      into.add(m[1].toLowerCase().replace(/_/g, "-"));
  }
}

function composerNames(root: string, into: Set<string>): void {
  const text = readText(join(root, "composer.json"));
  if (text === null) return;
  try {
    const c = JSON.parse(text) as Record<string, unknown>;
    for (const field of ["require", "require-dev"]) {
      const deps = c[field];
      if (deps && typeof deps === "object" && !Array.isArray(deps))
        for (const name of Object.keys(deps)) into.add(name.toLowerCase());
    }
  } catch {
    // not JSON: no names
  }
}

/** Extensions of source files under `root`, skipping dependency and build folders. Bounded. */
function extensions(root: string, into: Set<string>): void {
  let seen = 0;
  const walk = (dir: string, depth: number): void => {
    for (const e of list(dir)) {
      if (seen >= MAX_FILES) return;
      if (e.dir) {
        if (depth < MAX_DEPTH && !SKIP_DIRS.has(e.name)) walk(join(dir, e.name), depth + 1);
        continue;
      }
      seen++;
      const ext = extname(e.name).toLowerCase();
      if (ext) into.add(ext);
    }
  };
  walk(root, 0);
}

/** Read the facts of the project at `root` once, for every signal row. */
export function projectFacts(root: string): ProjectFacts {
  const entries = new Set<string>();
  const npm = new Set<string>();
  for (const e of list(root)) {
    entries.add(e.dir ? `${e.name}/` : e.name);
    if (!e.dir || SKIP_DIRS.has(e.name)) continue;
    for (const inner of list(join(root, e.name)))
      entries.add(`${e.name}/${inner.name}${inner.dir ? "/" : ""}`);
  }
  npmNames(join(root, "package.json"), npm);
  for (const ws of ["packages", "apps"])
    for (const e of list(join(root, ws)))
      if (e.dir) npmNames(join(root, ws, e.name, "package.json"), npm);
  const pypi = new Set<string>();
  pypiNames(root, pypi);
  const composer = new Set<string>();
  composerNames(root, composer);
  const ext = new Set<string>();
  extensions(root, ext);
  return { root, entries, npm, pypi, composer, ext };
}

/** Each kind of signal as a check that returns its reason, or null. Pure. */
const CHECKS: ((s: PluginSignals, facts: ProjectFacts) => string | null)[] = [
  (s, facts) =>
    (s.files ?? []).find(
      (f) => facts.entries.has(f) || (!f.endsWith("/") && existsSync(join(facts.root, f))),
    ) ?? null,
  (s, facts) => {
    const names = [...facts.entries].map((e) => e.replace(/\/$/, ""));
    return names.find((n) => (s.suffixes ?? []).some((x) => n.endsWith(x))) ?? null;
  },
  (s, facts) => {
    const hit = [...facts.npm].find((name) =>
      (s.npm ?? []).some((dep) => (dep.endsWith("/") ? name.startsWith(dep) : name === dep)),
    );
    return hit ? `npm ${hit}` : null;
  },
  (s, facts) => {
    const hit = (s.pypi ?? []).find((dep) => facts.pypi.has(dep));
    return hit ? `pypi ${hit}` : null;
  },
  (s, facts) => {
    const hit = (s.composer ?? []).find((dep) => facts.composer.has(dep));
    return hit ? `composer ${hit}` : null;
  },
  (s, facts) => {
    const hit = (s.ext ?? []).find((ext) => facts.ext.has(ext));
    return hit ? `*${hit} files` : null;
  },
];

/** The first signal of `s` present in `facts`, as a short reason; null when none is. Pure. */
export function signalIn(s: PluginSignals, facts: ProjectFacts): string | null {
  for (const check of CHECKS) {
    const reason = check(s, facts);
    if (reason) return reason;
  }
  return null;
}

/** What the absence check looked for, for the reason a plugin is suggested off. Pure. */
export function signalSummary(s: PluginSignals): string {
  const parts = [
    ...(s.files ?? []),
    ...(s.suffixes ?? []).map((x) => `*${x}`),
    ...(s.npm ?? []).map((x) => `npm ${x}`),
    ...(s.pypi ?? []).map((x) => `pypi ${x}`),
    ...(s.composer ?? []).map((x) => `composer ${x}`),
    ...(s.ext ?? []).map((x) => `*${x} files`),
  ];
  return parts.join(", ");
}
