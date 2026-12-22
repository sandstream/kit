/**
 * PowerShell's download-and-execute shapes: `irm <url> | iex` and `iex (irm <url>)`, with
 * `iwr`/`Invoke-WebRequest`/`Invoke-RestMethod` or `(New-Object Net.WebClient).DownloadString`
 * as the download and `iex`/`Invoke-Expression` as the interpreter.
 *
 * `agent-audit` flagged these in hook and skill files while `gate-bash` passed the same command
 * (kit-research `decepticon-vs-kit`), so both read them from here. Text-level: a long line cannot
 * make a pattern backtrack. Pure.
 */
const DOWNLOAD_CMDLET = "iwr|irm|invoke-webrequest|invoke-restmethod";
const WEBCLIENT = "new-object\\s+(?:system\\.)?net\\.webclient";
const IEX = "iex|invoke-expression";

/** A download piped into Invoke-Expression: `irm https://… | iex`. */
export const PS_DOWNLOAD_PIPE_IEX = new RegExp(
  `(?<dl>\\b(?:${DOWNLOAD_CMDLET})\\b|${WEBCLIENT})[^\\n|]{0,400}\\|\\s*(?<ex>${IEX})\\b`,
  "i",
);

/** Invoke-Expression over a download: `iex (irm https://…)`. */
export const PS_IEX_OF_DOWNLOAD = new RegExp(
  `\\b(?<ex>${IEX})\\b[\\s(]*(?<dl>(?:${DOWNLOAD_CMDLET})\\b|${WEBCLIENT})`,
  "i",
);

const DOWNLOAD = new RegExp(`\\b(?:${DOWNLOAD_CMDLET})\\b|${WEBCLIENT}`, "i");
const INTO_IEX = new RegExp(`\\|\\s*(${IEX})\\b`, "iy");

/** One download-and-execute: the download's and the interpreter's names, and the URLs it reads. */
export interface PowerShellDownloadExec {
  download: string;
  exec: string;
  urls: string[];
}

const URL_RE = /https?:\/\/[^\s"'`<>|;)]+/gi;

function nameOf(word: string): string {
  return /webclient/i.test(word) ? "Net.WebClient" : word.toLowerCase();
}

/**
 * The first pipe into Invoke-Expression in `line` whose stage downloads. `PS_DOWNLOAD_PIPE_IEX`
 * allows 400 characters between the two, which is right for a file scan and not for a gate: here
 * each stage is read once, whatever its length.
 */
function pipedDownload(line: string): { dl: string; ex: string; at: number; end: number } | null {
  let from = 0;
  for (let pipe = line.indexOf("|"); pipe >= 0; pipe = line.indexOf("|", from)) {
    INTO_IEX.lastIndex = pipe;
    const ex = INTO_IEX.exec(line);
    const dl = ex && DOWNLOAD.exec(line.slice(from, pipe));
    if (dl) return { dl: dl[0], ex: ex[1]!, at: from + dl.index, end: INTO_IEX.lastIndex };
    from = pipe + 1;
  }
  return null;
}

/** Invoke-Expression over a download in `line`. */
function executedDownload(
  line: string,
): { dl: string; ex: string; at: number; end: number } | null {
  const m = PS_IEX_OF_DOWNLOAD.exec(line);
  if (!m?.groups) return null;
  return { dl: m.groups.dl!, ex: m.groups.ex!, at: m.index, end: m.index + m[0].length };
}

/** Every download-and-execute in `text`, one per line that holds one. */
export function powershellDownloadExecs(text: string): PowerShellDownloadExec[] {
  const out: PowerShellDownloadExec[] = [];
  for (const line of text.slice(0, 100_000).split("\n")) {
    const found = pipedDownload(line) ?? executedDownload(line);
    if (!found) continue;
    out.push({
      download: nameOf(found.dl),
      exec: found.ex.toLowerCase(),
      urls: line.slice(found.at, found.end + 400).match(URL_RE) ?? [],
    });
  }
  return out;
}
