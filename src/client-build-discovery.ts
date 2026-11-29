import { access, readFile, readdir } from "node:fs/promises";
import { join } from "node:path";

/**
 * Packages whose presence means this project builds something a browser downloads.
 *
 * The gate matters: kit's own `dist/` is a compiled Node CLI, and scanning it produced 73
 * "credential shapes" — every one a test fixture or one of kit's own detection patterns. A check
 * that fails on the repo that ships it is a check nobody keeps. `webpack` is deliberately absent:
 * plenty of server bundles use it, and the frameworks below are unambiguous.
 */
const CLIENT_FRAMEWORKS = [
  "next",
  "vite",
  "react-scripts",
  "@sveltejs/kit",
  "nuxt",
  "astro",
  "expo",
  "gatsby",
  "@vue/cli-service",
  "@angular/core",
  "@remix-run/react",
  "parcel",
];

export async function frameworkIn(dir: string): Promise<string | null> {
  try {
    const pkg = JSON.parse(await readFile(join(dir, "package.json"), "utf-8")) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const declared = new Set([
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
    ]);
    return CLIENT_FRAMEWORKS.find((f) => declared.has(f)) ?? null;
  } catch {
    return null;
  }
}

const JS_FILE = /\.[cm]?js$/i;

async function jsFilesIn(dir: string): Promise<boolean> {
  try {
    return (await readdir(dir)).some((name) => JS_FILE.test(name));
  } catch {
    return false;
  }
}

/**
 * A root build directory that looks like it ships to a browser although no framework is declared:
 * an `index.html`, or JavaScript under `assets/` or `static/`, which is what Vite, Rollup and
 * webpack setups emit. A `dist/` with JavaScript only at its top is read as a server or CLI build.
 */
export async function undeclaredBuildDirs(
  root: string,
  buildDirs: readonly string[],
): Promise<{ browser: string[]; js: string[] }> {
  const browser: string[] = [];
  const js: string[] = [];
  for (const dir of buildDirs) {
    const full = join(root, dir);
    const html = await access(join(full, "index.html")).then(
      () => true,
      () => false,
    );
    const assets =
      (await jsFilesIn(join(full, "assets"))) || (await jsFilesIn(join(full, "static")));
    if (html || assets) browser.push(dir);
    else if (await jsFilesIn(full)) js.push(dir);
  }
  return { browser, js };
}
