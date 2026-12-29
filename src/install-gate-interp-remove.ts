/**
 * A recursive delete with a literal path in inline interpreter code, read as `rm -r <path>`.
 *
 * `rm -rf src` over tracked files with uncommitted changes was refused (`install-gate-rm-dirty`),
 * and the same delete through `python3 -c "import shutil; shutil.rmtree('src')"`,
 * `node -e "require('fs').rmSync('src',{recursive:true})"` and `perl -e 'rmtree("src")'` passed
 * (kit-research `p2patch-variant-repair-vs-kit`). Each such call is handed to the checks as the
 * command text `rm -r -- '<path>'`, beside the command itself, the way `install-gate-interp-spawn`
 * hands on a process call's command.
 *
 * Read: Python `shutil.rmtree`; Node `rm`, `rmSync`, `rmdir` and `rmdirSync` with `recursive` in
 * the call; Perl `rmtree` and `remove_tree`; Ruby `FileUtils.rm_r`, `rm_rf`, `remove_dir`,
 * `remove_entry` and `rm_tree`. Each literal string argument is a path.
 *
 * Only literals. A path in a variable, a template or an interpolating string is not read; that is a
 * declared limit, like a program read from a file (`python3 clean.py`).
 *
 * Read without execution. Pure.
 */
import {
  argumentsAt,
  inlinePrograms,
  INTERPOLATES,
  MAX_CALLS,
  type Lang,
} from "./install-gate-interp-spawn.js";

/** The recursive-delete calls per language; the match ends where the arguments begin. */
const REMOVES: Partial<Record<Lang, RegExp>> = {
  python: /(?<![\w])(?:shutil\.)?rmtree\s*\(/g,
  node: /(?<![\w$])(?:rmSync|rmdirSync|rm|rmdir)\s*\(/g,
  perl: /(?<![\w$>])(?:File::Path::)?(?:rmtree|remove_tree)\b\s*(\(?)/g,
  ruby: /(?<![\w$])(?:FileUtils\s*(?:\.|::)\s*)?(?:rm_rf|rm_r|rm_tree|remove_dir|remove_entry(?:_secure)?)\b\s*(\(?)/g,
};

/** A POSIX shell word that is `path` and nothing else. */
function quoted(path: string): string {
  return `'${path.replace(/'/g, "'\\''")}'`;
}

/** The literal paths in one call's arguments; none from a string that interpolates. */
function literalPaths(args: ReturnType<typeof argumentsAt>, lang: Lang): string[] {
  const out: string[] = [];
  for (const { item } of args) {
    if (item === null) continue;
    const paths = "list" in item ? item.list : [item.str];
    out.push(...paths.filter((path) => path && !INTERPOLATES[lang]?.test(path)));
  }
  return out;
}

/** Each literal path `code`, written in `lang`, deletes recursively. */
export function removedPaths(code: string, lang: Lang): string[] {
  const calls = REMOVES[lang];
  if (!calls || !code || code.length > 100_000) return [];
  const out: string[] = [];
  for (const m of [...code.matchAll(calls)].slice(0, MAX_CALLS)) {
    const paren = m[0].trimEnd().endsWith("(");
    const args = argumentsAt(code, m.index + m[0].length, lang, paren ? ")" : ";\n}");
    // Node deletes a directory only with `recursive`; without it the call fails on one.
    if (lang === "node" && !args.some((a) => /\brecursive\b/.test(a.text))) continue;
    out.push(...literalPaths(args, lang));
  }
  return [...new Set(out)];
}

/** `rm -r -- '<path>'` for each literal path inline interpreter code in `command` deletes recursively. */
export function interpreterRemovals(command: string, raw: string = command): string[] {
  const paths = inlinePrograms(command, raw).flatMap((p) => removedPaths(p.code, p.lang));
  return [...new Set(paths)].map((path) => `rm -r -- ${quoted(path)}`);
}
