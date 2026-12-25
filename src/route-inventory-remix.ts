/**
 * Remix and React Router (framework mode) routes for the route inventory (kit-research
 * `semgrep-realvuln-measured-vs-kit`; the owner approved it 2026-12-25).
 *
 *   - **`app/routes.ts`** with `route("matters/:id", "routes/matter.tsx", […])`: the calls declare the
 *     paths, nested ones under their parent, and file names say nothing.
 *   - **File names**, without that file or when it calls `flatRoutes()`: `app/routes/matters.$id.tsx`
 *     and `app/routes/matters.$id/route.tsx` are both `/matters/:id`. `_index` and `_layout` parts
 *     add no segment, a trailing `_` is dropped, `(lang)` is optional and `[.]` is a plain dot.
 *
 * A route is a PAGE when it exports a component, GET when it only loads data, and ACTIONS when it
 * takes a form or a call. Not read: the nested folders of Remix v1, `routes` in `remix.config.js`,
 * paths built at runtime, and a check made in a parent layout's loader.
 */
import { posix } from "node:path";

import { blankJsComments, closeOf, lineOf, type RawRoute } from "./route-inventory-calls.js";

type Read = (rel: string) => string | null;

const EXPORT = (name: string) =>
  new RegExp(
    `export\\s+(?:async\\s+)?(?:function\\*?|const|let)\\s+${name}\\b|export\\s*\\{[^}]*\\b${name}\\b`,
  );
const LOADER = EXPORT("(?:loader|clientLoader)");
const ACTION = EXPORT("(?:action|clientAction)");
const COMPONENT = /export\s+default\b|export\s*\{[^}]*\bdefault\b/;

function methods(text: string): string[] {
  const out = COMPONENT.test(text) ? ["PAGE"] : LOADER.test(text) ? ["GET"] : [];
  if (ACTION.test(text)) out.push("ACTIONS");
  return out.length > 0 ? out : ["?"];
}

const routesFor = (path: string, file: string, text: string, line = 1): RawRoute[] =>
  methods(text).map((method) => ({
    framework: "remix",
    method,
    path,
    file,
    line,
    handlerText: text,
    contextGuards: [],
    contextLimiters: [],
  }));

/** `matters.$id_.edit` as `/matters/:id/edit`. */
export function flatRoutePath(name: string): string {
  const parts = name.match(/(?:\[[^\]]*\]|[^.[])+/g) ?? [];
  const segments = parts
    .filter((part) => !part.startsWith("_"))
    .map((part) => {
      const optional = /^\((.*)\)$/.exec(part);
      const plain = (optional?.[1] ?? part).replace(/(?<=.)_$/, "").replace(/\[([^\]]*)\]/g, "$1");
      const segment = plain === "$" ? "*" : plain.replace(/^\$/, ":");
      return optional ? `${segment}?` : segment;
    });
  return `/${segments.join("/")}`;
}

const CONFIG = /(?:^|\/)app\/routes\.(?:ts|js|mts|mjs)$/;
const FLAT =
  /^(.*?(?:^|\/)app)\/routes\/(?:([^/]+)\.(?:tsx?|jsx?|mdx?)|([^/]+)\/route\.(?:tsx?|jsx?))$/;
const CALL = /\b(route|index|layout|prefix)\s*\(/g;

/** The routes `app/routes.ts` declares: each call's path under the paths of the calls around it. */
function configured(file: string, source: string, read: Read): RawRoute[] {
  const text = blankJsComments(source);
  const calls = [...text.matchAll(CALL)].map((m) => {
    const open = m.index + m[0].length - 1;
    const own = /^\s*(?:["'`]([^"'`]*)["'`]|null|undefined)\s*(?:,\s*["'`]([^"'`]*)["'`])?/.exec(
      text.slice(open + 1),
    );
    const pathed = m[1] === "route" || m[1] === "prefix";
    return {
      kind: m[1]!,
      start: m.index,
      end: closeOf(text, open),
      path: pathed ? (own?.[1] ?? "") : "",
      module: m[1] === "route" ? own?.[2] : own?.[1],
    };
  });
  const app = posix.dirname(file);
  return calls
    .filter((c) => c.module && (c.kind === "route" || c.kind === "index"))
    .flatMap((c) => {
      const around = calls.filter((o) => o.start <= c.start && o.end >= c.end);
      const path = posix.join("/", ...around.map((o) => o.path)).replace(/(?<=.)\/$/, "");
      const module = posix.join(app, c.module!);
      const handler = read(module);
      return handler === null
        ? routesFor(path, file, "", lineOf(text, c.start))
        : routesFor(path, module, handler);
    });
}

const FLAT_CALL = /\bflatRoutes\s*\(/;

/** The routes one file declares in a Remix or React Router project; empty for any other file. */
export function remixRoutes(file: string, text: string, read: Read): RawRoute[] {
  if (CONFIG.test(file)) return configured(file, text, read);
  const flat = FLAT.exec(file);
  if (!flat) return [];
  const config = ["ts", "js", "mts", "mjs"]
    .map((e) => read(`${flat[1]}/routes.${e}`))
    .find(Boolean);
  if (config && !FLAT_CALL.test(config)) return [];
  return routesFor(flatRoutePath(flat[2] ?? flat[3]!), file, text);
}
