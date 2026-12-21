/**
 * The names inline code gives a process call, written back to the ones the readers know.
 *
 * `import subprocess as sp; sp.run(cmd)`, `from subprocess import run; run(cmd)`,
 * `__import__('os').system(cmd)` and `const { execSync: sh } = require('child_process'); sh(cmd)`
 * start the same process as the plain spelling, which is the only one
 * `install-gate-interp-spawn` and `install-gate-interp-computed` match.
 *
 * Only an import statement or a `require` is followed. A call saved in a variable
 * (`f = os.system; f(cmd)`), `getattr`, and code built as text are declared limits.
 *
 * Read without execution. Pure.
 */

/** `name` or `name as alias`, separated by commas: the local name first, then the imported one. */
function importedNames(list: string, separator: RegExp): [string, string][] {
  return list
    .split(",")
    .map((part) => part.trim().split(separator))
    .filter(([name]) => /^\w+$/.test(name ?? ""))
    .map(([name, alias]) => [alias ?? name!, name!]);
}

/** Every use of `name` that is not an attribute, and is followed by `next`, renamed. */
function rename(code: string, name: string, next: string, to: string): string {
  if (!/^\w+$/.test(name)) return code;
  return code.replace(new RegExp(`(?<![\\w.$])${name}(?=${next})`, "g"), to);
}

const PYTHON_CALLS: Record<string, RegExp> = {
  os: /^(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)$/,
  subprocess: /^(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)$/,
};

/** Python: `import … as`, `from … import …` and `__import__('…')`. */
export function pythonNames(code: string): string {
  let out = code.replace(/__import__\(\s*['"](os|subprocess)['"]\s*\)/g, "$1");
  for (const m of code.matchAll(/(?<![\w.])(os|subprocess)\s+as\s+(\w+)/g))
    out = rename(out, m[2]!, "\\s*\\.", m[1]!);
  for (const m of code.matchAll(/\bfrom\s+(os|subprocess)\s+import\s+\(?([\w\s,]+)/g)) {
    for (const [local, name] of importedNames(m[2]!.replace(/\n[\s\S]*/, ""), /\s+as\s+/))
      if (PYTHON_CALLS[m[1]!]!.test(name)) out = rename(out, local, "\\s*\\(", `${m[1]!}.${name}`);
  }
  return out;
}

const NODE_MODULE = `(?:await\\s+import|require)\\(\\s*['"\`](?:node:)?child_process['"\`]\\s*\\)`;
const NODE_FROM = `from\\s*['"](?:node:)?child_process['"]`;
const NODE_CALL = /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/;

/** Node: a renamed `child_process` import becomes its own name. */
export function nodeNames(code: string): string {
  let out = code;
  const lists = new RegExp(`\\{([\\w\\s:,$]+)\\}\\s*(?:=\\s*${NODE_MODULE}|${NODE_FROM})`, "g");
  for (const m of code.matchAll(lists)) {
    for (const [local, name] of importedNames(m[1]!, /\s*:\s*|\s+as\s+/))
      if (local !== name && NODE_CALL.test(name)) out = rename(out, local, "\\s*\\(", name);
  }
  const single = new RegExp(`(\\w+)\\s*=\\s*${NODE_MODULE}\\s*\\.\\s*(\\w+)`, "g");
  for (const m of code.matchAll(single))
    if (m[1] !== m[2] && NODE_CALL.test(m[2]!)) out = rename(out, m[1]!, "\\s*\\(", m[2]!);
  return out;
}

/** The local names bound to the whole `child_process` module. */
export function nodeModuleNames(code: string): Set<string> {
  const bound = new RegExp(`(\\w+)\\s*=\\s*${NODE_MODULE}(?!\\s*\\.)`, "g");
  const imported = new RegExp(`import\\s+(?:\\*\\s*as\\s+)?(\\w+)\\s+${NODE_FROM}`, "g");
  const names = [...code.matchAll(bound), ...code.matchAll(imported)].map((m) => m[1]!);
  return new Set(["child_process", ...names]);
}

/** Does `before`, the text in front of `.exec(`, end in the module itself (`require('child_process')`)? */
export function endsInNodeModule(before: string): boolean {
  return new RegExp(`${NODE_MODULE}\\s*\\)?\\s*$`).test(before.slice(-200));
}
