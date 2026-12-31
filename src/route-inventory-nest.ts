/**
 * NestJS routes for the route inventory: `@Controller("invoices")` on a class and `@Get(":id")` on
 * its methods (kit-research `semgrep-realvuln-measured-vs-kit`; the owner approved it 2026-12-25).
 *
 * A file is read only when it imports `@nestjs/common`. Guards are the names in `@UseGuards(…)` and
 * `@Roles`, on the class ("controller") or on the method. Not read: `setGlobalPrefix`, versioning, a
 * global guard (`APP_GUARD`, `useGlobalGuards`) and what a decorator of the project's own does, so
 * an empty guard column can still be a guarded route.
 */
import { blankJsComments, closeOf, lineOf, type RawRoute } from "./route-inventory-calls.js";
import { importedSpecifiers } from "./route-inventory-signals.js";

const CONTROLLER = /@Controller\s*\(/g;
const VERB = /@(Get|Post|Put|Patch|Delete|All|Options|Head|Sse)\s*\(/g;
const NEST_GUARD = /@UseGuards\s*\(([^@]*?)\)\s*(?=[@\w])|@(Roles)\b/g;
const NEST_LIMITER = /@(Throttle)\b|\b(ThrottlerGuard)\b/g;

/** The paths of a decorator's argument: `"a"`, `["a", "b"]`, `{ path: "a" }`; none is the empty path. */
function paths(argument: string): string[] {
  const text = /^\s*\{/.test(argument)
    ? (/\bpath\s*:\s*(\[[^\]]*\]|["'`][^"'`]*["'`])/.exec(argument)?.[1] ?? "")
    : argument;
  const found = [...text.matchAll(/["'`]([^"'`]*)["'`]/g)].map((m) => m[1]!);
  return found.length > 0 ? found : [""];
}

const joined = (...parts: string[]): string =>
  `/${parts
    .flatMap((p) => p.split("/"))
    .filter(Boolean)
    .join("/")}`;

const names = (label: string, pattern: RegExp, text: string): string[] =>
  [...text.matchAll(pattern)].flatMap((m) =>
    (m[1] ?? m[2] ?? "")
      .split(",")
      .map((name) => /(?:new\s+)?([\w$]+)/.exec(name)?.[1])
      .filter((name) => name !== undefined)
      .map((name) => `${label}: ${name}`),
  );

interface Decorator {
  start: number;
  end: number;
  name: string;
  paths: string[];
}

const decorators = (text: string, pattern: RegExp): Decorator[] =>
  [...text.matchAll(pattern)].map((m) => {
    const open = m.index + m[0].length - 1;
    const end = closeOf(text, open);
    return { start: m.index, end, name: m[1] ?? "", paths: paths(text.slice(open + 1, end - 1)) };
  });

/** One controller: `text` runs from the end of the class before it to the start of the next one. */
function controllerRoutes(text: string, at: number, file: string, whole: string): RawRoute[] {
  const [controller] = decorators(text, CONTROLLER);
  const body = text.indexOf("{", text.indexOf("class ", controller!.end));
  if (body < 0) return [];
  const verbs = decorators(text, VERB).filter((v) => v.start > body);
  // Decorators may stand on either side of `@Get`: a method's text starts where the last one closed.
  const starts = verbs.map((v) => Math.max(body + 1, text.lastIndexOf("}\n", v.start) + 1));
  const head = text.slice(0, body);
  return verbs.flatMap((verb, i) => {
    const method = text.slice(starts[i], starts[i + 1] ?? text.length);
    return controller!.paths.flatMap((prefix) =>
      verb.paths.map((path) => ({
        framework: "nestjs",
        method: verb.name === "All" ? "ANY" : verb.name.toUpperCase(),
        path: joined(prefix, path),
        file,
        line: lineOf(whole, at + verb.start),
        handlerText: method,
        contextGuards: [
          ...names("method", NEST_GUARD, method),
          ...names("controller", NEST_GUARD, head),
        ],
        contextLimiters: [
          ...names("method", NEST_LIMITER, method),
          ...names("controller", NEST_LIMITER, head),
        ],
      })),
    );
  });
}

export function nestRoutes(file: string, source: string): RawRoute[] {
  if (!source.includes("@Controller") || !importedSpecifiers(source).includes("@nestjs/common"))
    return [];
  const text = blankJsComments(source);
  const controllers = [...text.matchAll(CONTROLLER)].map((m) => m.index);
  // The class's other decorators can stand before `@Controller`, after the class before it.
  const cuts = controllers.map((at, i) => {
    if (i === 0) return 0;
    const ownLine = text.lastIndexOf("\n}", at);
    // A class written on one line closes there, so the last `}` before this controller ends it.
    return ownLine > controllers[i - 1]! ? ownLine + 2 : text.lastIndexOf("}\n", at) + 1 || at;
  });
  return cuts.flatMap((cut, i) =>
    controllerRoutes(text.slice(cut, cuts[i + 1] ?? text.length), cut, file, text),
  );
}
