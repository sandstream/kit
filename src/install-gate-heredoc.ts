/**
 * Here-document handling for `gate-bash`: separate here-document bodies, which are usually data,
 * from the command the shell runs. Split out of `install-gate.ts` to keep that file under its
 * frozen size; the behaviour is unchanged.
 *
 * The literal that `echo` or `printf` pipes into a shell runs like a here-string's operand, so it is
 * returned with the `expansions` too (`install-gate-pipe-literal`): every check that reads them
 * reads it as a command. So is a command literal that inline interpreter code hands to a process
 * call (`python3 -c "import os; os.system('…')"`, `install-gate-interp-spawn`).
 */
import { interpreterSpawnLiterals } from "./install-gate-interp-spawn.js";
import { interpreterRemovals } from "./install-gate-interp-remove.js";
import { copiesOf, withLaunched } from "./install-gate-launchers.js";
import { pipedShellLiterals } from "./install-gate-pipe-literal.js";
import { trapPrograms } from "./install-gate-trap.js";
import { goesOn, HeredocReaders, hereStringPrograms } from "./install-gate-stdin-shell.js";
import { expansionBodies, substitutionBodies } from "./install-gate-substitutions.js";

// A here-document opener. `(?!<)` keeps this off `<<<` (a here-STRING, handled in
// `nestedCommands` — its operand really is fed to a shell). The delimiter may be quoted or
// backslash-escaped, which is what decides whether the shell expands anything in the body.
const HEREDOC_OPENER = /<<(?!<)(-?)\s*(?:'([^']*)'|"([^"]*)"|(\\?)([A-Za-z_][A-Za-z0-9_]*))/g;

// Does this line feed the here-document to something that EXECUTES it? Anchored to command
// heads (line start, or after a pipe / `;` / `&&` / `||` / `(`) so `bash <<EOF` and
// `cat <<EOF | bash` match while the `cat` inside `$(cat <<EOF` does not.
export const HEREDOC_SHELL_CONSUMER =
  /(?:^|[|;&(]|&&|\|\|)\s*(?:\S*\/)?(?:sh|bash|zsh|dash|ksh|ash|fish|eval)\b/;

// `cat > deploy.sh <<'EOF'` — the body is not executed by THIS command, but writing a shell
// script is the one data-shaped here-document whose body is meant to run later, so it is still
// scanned. Narrow on purpose: keyed to a shell-script extension, so writing prose to
// `PR.md` / `notes.txt` stays data.
const HEREDOC_SCRIPT_TARGET = /(?:^|\s)>{1,2}\s*['"]?([^\s'"|;&]+\.(?:sh|bash|zsh|ksh|dash))['"]?/;

/**
 * Separate here-document BODIES from the command, because a body is usually data and this gate
 * used to read every line of it as a command.
 *
 * Measured: `gh pr create --body "$(cat <<'EOF' … EOF)"` whose body contained the prose
 * "`npx tsc --noEmit` clean" was BLOCKED as an untriaged `npm:tsc` install. `SEGMENT_SPLIT`
 * includes `\n`, so each line of a here-document was scanned as its own command, and a backtick
 * in prose became a nested command. kit's own gate blocked its own PR description.
 *
 * A false block in a security gate is not a harmless inconvenience: it is what teaches people to
 * pass `--no-verify`, and this repo already carries one bypassed-hook record.
 *
 * The rule, which follows what the shell actually does:
 *
 * - **Fed to a shell** (`bash <<EOF`, `cat <<EOF | bash`), also one behind a wrapper, a container
 *   or `ssh` (`install-gate-stdin-shell`) → the body IS a script. Scanned.
 * - **Written to a `*.sh`-shaped file** → not executed now, but authored to run later. Scanned.
 * - **Otherwise data.** Not scanned as commands — with one exception that matters: if the
 *   delimiter is UNQUOTED (`<<EOF`, not `<<'EOF'`), the shell performs command substitution
 *   while building the document, so `$(npm i evil)` in the body really runs even though `cat`
 *   only ever sees its output. Those substitutions are returned as `expansions` and still gated.
 *   A quoted delimiter expands nothing, so an identical body is inert text.
 *
 * Unterminated here-document → the body is KEPT (scanned). The parse is unreliable at that point,
 * and swallowing the rest of the command is the one error direction that could hide a real
 * install.
 *
 * Known and unchanged by this: a body written to a file WITHOUT a shell-script extension and
 * executed later is not visible to this gate — but neither is the far easier spelling, a Write
 * tool call, which `gate-bash` never sees at all (`gate-fs` covers writes only where a signed
 * `[scope].fs` exists). The previous behaviour caught that shape only by accident, untested and
 * undocumented, at the price of blocking prose.
 */
export function splitHeredocs(command: string): { command: string; expansions: string[] } {
  if (!command.includes("<<")) {
    return { command, expansions: literalsIn(command, command) };
  }
  const lines = command.split("\n");
  const kept: string[] = [];
  const expansions: string[] = [];

  const readers = new HeredocReaders();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    kept.push(line);
    const openers = [...line.matchAll(HEREDOC_OPENER)].map((m) => ({
      delim: m[2] ?? m[3] ?? m[5] ?? "",
      // `<<'EOF'`, `<<"EOF"` and `<<\EOF` all suppress expansion inside the body.
      expands: m[2] === undefined && m[3] === undefined && m[4] !== "\\",
    }));
    if (openers.length === 0) {
      readers.add(line);
      continue;
    }
    // A line that ends with a backslash goes on before the bodies start.
    let last = line;
    while (goesOn(lines[i]!) && i + 1 < lines.length) {
      kept.push(lines[++i]!);
      last = last.slice(0, -1) + lines[i]!;
    }
    // Bodies follow the opener line in the order their openers appeared (`cmd <<A <<B`).
    const bodies = openers.map((op) => {
      const body: string[] = [];
      while (++i < lines.length) {
        // Lenient terminator match (trimmed, not column-exact). Being generous here is the safe
        // direction: failing to FIND the terminator would absorb the commands after the
        // here-document into the body.
        if (lines[i]!.trim() === op.delim) return { op, body, end: lines[i] };
        body.push(lines[i]!);
      }
      return { op, body, end: undefined };
    });
    const isScript =
      HEREDOC_SHELL_CONSUMER.test(last) ||
      HEREDOC_SCRIPT_TARGET.test(last) ||
      readers.runs(last, lines[i + 1] ?? "");
    readers.add(last);
    for (const { op, body, end } of bodies) {
      if (isScript || end === undefined) kept.push(...body);
      else if (op.expands) expansions.push(...expansionBodies(body.join("\n")));
      if (end !== undefined) kept.push(end);
    }
  }
  const script = kept.join("\n");
  return { command: script, expansions: [...expansions, ...literalsIn(script, command)] };
}

/**
 * The commands `script` holds as text: fed to a shell, handed to a process call, or in a variable.
 * `command` is the script with its here-documents.
 */
function literalsIn(script: string, command: string): string[] {
  const texts = [script, ...copiesOf(script)];
  const held = [
    ...texts.flatMap((text) => [text, ...substitutionBodies(text)]).flatMap(hereStringPrograms),
    ...texts.flatMap(pipedShellLiterals),
    ...texts.flatMap(trapPrograms),
    ...interpreterSpawnLiterals(script, command),
    ...interpreterRemovals(script, command),
  ];
  return [...texts.slice(1), ...withLaunched(held)];
}
