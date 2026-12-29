/**
 * Strip pure-data URL text from non-network shell segments before `URL_RE` scans a command.
 *
 * Only removes text that cannot execute or reach the network:
 *   - single-quoted heredoc bodies (`<<'EOF' ... EOF`) fed to `cat`, `echo`, `printf`, `tee`, or
 *     `git commit -F -` / `--file=-` when the header line has no pipe (`|`) and no substitution.
 *   - `git commit -m "..."` / `--message="..."` values when free of `$(` and backticks.
 *   - `echo`/`printf` segments redirected to a file (`> file` / `>> file`) with no pipe (`|`)
 *     and no substitution.
 *
 * Text fed to shells (`sh`, `bash`, `eval`), interpreters (`python`, `node`, `perl`, `ruby`), or
 * network tools (`curl`, `wget`, `ssh`, ...) is left completely untouched.
 */
const DATA_HEREDOC_HEADER =
  /^\s*(?:cat|echo|printf|tee|git\s+(?:-[^\n|;&]+\s+)*commit\b[^\n|;&]*(?:-F\s*-|--file[=\s]+-))[^\n|]*<<-?\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1[^\n|]*$/;

const GIT_COMMIT_MSG =
  /\bgit\s+(?:[^;&|\n]+\s+)?commit\b[^;&|\n]*?(?:-m|--message)(?:=|\s+)(?:'([^']*)'|"([^"$`]*)")/g;

const FILE_ECHO_SEGMENT = /^\s*(?:echo|printf)\b[^|;&\n$`]*>>?\s*[^\s|;&\n$`]+(?:\s|$)/;

/** Strip non-network single-quoted heredoc bodies line by line. */
function stripDataHeredocs(command: string): string {
  const lines = command.split("\n");
  const out: string[] = [];
  let closingTag: string | null = null;
  for (const line of lines) {
    if (closingTag !== null) {
      if (line.trim() === closingTag) {
        closingTag = null;
        out.push(line);
      }
      continue;
    }
    const m = DATA_HEREDOC_HEADER.exec(line);
    if (m && !line.includes("|") && !line.includes("$(") && !line.includes("`")) {
      closingTag = m[2]!;
    }
    out.push(line);
  }
  return out.join("\n");
}

/** Strip literal `git commit -m`/`--message` bodies and redirected `echo`/`printf` lines. */
function stripDataSegments(command: string): string {
  const withoutMsgs = command.replace(GIT_COMMIT_MSG, (whole, sq?: string, dq?: string) => {
    const body = sq ?? dq ?? "";
    return body ? whole.replace(body, "") : whole;
  });
  return withoutMsgs
    .split("\n")
    .map((line) => (FILE_ECHO_SEGMENT.test(line) ? "" : line))
    .join("\n");
}

/** Return `command` with safe non-network prose removed before scanning for explicit URLs. */
export function stripNonNetworkDataText(command: string): string {
  return stripDataSegments(stripDataHeredocs(command));
}
