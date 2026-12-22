/**
 * Package(s) that REPLACE a runner's positional-as-package: `-p`/`--package` (npx),
 * `--spec` (pipx), `--from` (uvx). For these the flag value is the FETCHED package and
 * the positional is the command to run — so `--package=evil somecmd` must gate `evil`,
 * not `somecmd`. Returns the values found (equals- and space-separated forms).
 *
 * A runner reads these flags only before the command it runs: in
 * `pnpm dlx eas-cli submit -p ios` the `-p ios` is eas-cli's own argument, and gating `ios`
 * would let eas-cli through untriaged. `stopAt` is the index in `rest` of the first word the
 * caller counts as that command; scanning ends at the first positional from there that no
 * package flag consumed. Leave it out to scan every token.
 */
export function replacePackageFlags(rest: readonly string[], stopAt = rest.length): string[] {
  const out: string[] = [];
  // uv's `-p` is `--python` (an interpreter), not npm's `--package`: `uvx -p 3.12 tool`.
  const flags = /^(uv|uvx)$/.test(rest[0] ?? "")
    ? /^(--package|--spec|--from)$/
    : /^(-p|--package|--spec|--from)$/;
  for (let i = 0; i < rest.length; i++) {
    if (i >= stopAt && !rest[i].startsWith("-")) break; // the command's own words start here
    const [name, value] = rest[i].split(/=(.*)/s, 2);
    if (flags.test(name) && value) {
      out.push(value);
      continue;
    }
    if (flags.test(rest[i])) {
      if (rest[i + 1] !== undefined && !rest[i + 1].startsWith("-")) out.push(rest[i + 1]);
      i++;
    }
  }
  return out;
}
