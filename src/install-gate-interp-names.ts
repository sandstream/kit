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
 * Each text is read once per pattern and rewritten in one pass, whatever it imports: the hook has a
 * time limit, and a harness may let a command through when the hook runs past it.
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

const OS_CALL = /^(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)$/;
const SUBPROCESS_CALL = /^(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)$/;
const pythonModule = (call: string): string | null =>
  OS_CALL.test(call) ? "os" : SUBPROCESS_CALL.test(call) ? "subprocess" : null;

/** Python: `import … as`, `from … import …` and `__import__('…')`. */
export function pythonNames(code: string): string {
  const plain = code.replace(/__import__\(\s*['"](os|subprocess)['"]\s*\)/g, "$1");
  const modules = new Set<string>();
  for (const m of plain.matchAll(/(?<![\w.])(?:os|subprocess)\s+as\s+(\w+)/g)) modules.add(m[1]!);
  const calls = new Map<string, string>();
  const from = /\bfrom\s+(?:os|subprocess)\s+import\s+(?:\(([\w\s,]+)|([\w \t,]+))/g;
  for (const m of plain.matchAll(from))
    for (const [local, name] of importedNames(m[1] ?? m[2]!, /\s+as\s+/)) {
      const module = pythonModule(name);
      if (module) calls.set(local, `${module}.${name}`);
    }
  if (modules.size === 0 && calls.size === 0) return plain;
  // `sp.run(` with `sp` a module, or `run(` with `run` a call: the name before the parenthesis.
  return plain.replace(
    /(?<![\w.$])(\w+)(?:\s*\.\s*(\w+))?(?=\s*\()/g,
    (all, name: string, call?: string) => {
      if (call === undefined) return calls.get(name) ?? all;
      const module = modules.has(name) ? pythonModule(call) : null;
      return module ? `${module}.${call}` : all;
    },
  );
}

const NODE_MODULE = /(?:\bawait\s+import|\brequire)\s*\(\s*['"`](?:node:)?child_process['"`]\s*\)/g;
const NODE_FROM = `from\\s*['"](?:node:)?child_process['"]`;
const NODE_CALL = /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/;

/** Node: the module is written `child_process`, and a renamed import becomes its own name. */
export function nodeNames(code: string): string {
  const plain = code.replace(NODE_MODULE, "child_process");
  if (!plain.includes("child_process")) return plain;
  const calls = new Map<string, string>();
  const add = (local: string, name: string) => {
    if (NODE_CALL.test(name)) calls.set(local, name);
  };
  const lists = new RegExp(`\\{([\\w\\s:,$]+)\\}\\s*(?:=\\s*child_process\\b|${NODE_FROM})`, "g");
  for (const m of plain.matchAll(lists))
    for (const [local, name] of importedNames(m[1]!, /\s*:\s*|\s+as\s+/)) add(local, name);
  for (const m of plain.matchAll(/(?<!\w)(\w+)\s*=\s*child_process\s*\.\s*(\w+)/g))
    add(m[1]!, m[2]!);
  if (calls.size === 0) return plain;
  return plain.replace(/(?<![\w.$])\w+(?=\s*\()/g, (name) => calls.get(name) ?? name);
}

/** The local names bound to the whole `child_process` module, in code `nodeNames` has written. */
export function nodeModuleNames(code: string): Set<string> {
  const imported = new RegExp(`\\bimport\\s+(?:\\*\\s*as\\s+)?(\\w+)\\s+${NODE_FROM}`, "g");
  const names = [
    ...code.matchAll(/(?<!\w)(\w+)\s*=\s*\(?\s*child_process\b(?!\s*\)?\s*\.)/g),
    ...code.matchAll(imported),
  ].map((m) => m[1]!);
  return new Set(["child_process", ...names]);
}
