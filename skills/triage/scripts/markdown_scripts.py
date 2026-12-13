"""The script inside a Markdown file, line-scanned as plugin_scan.py scans a script file.

Split out of plugin_scan.py, which sits at the repository's file-size limit. kit installs and
byte-verifies this file exactly as it does triage.py (src/triage.ts), so it carries the same
provenance. Text only: nothing is run. Deterministic and stdlib only (ADR-0001, ADR-0002).
"""

import re

# A script shipped as Markdown. A plugin directory that takes no script files gets them as
# `<name>.mjs.md`, each "save the code below as `<name>.mjs` and run it" over one fenced block
# (kit-research `100x-engineer-skill-vs-kit`): the same code scored 100/100 as `.mjs.md` and 64/100
# as `.mjs`. Every block of a `*.<script-ext>.md` file is the script; in any other Markdown file a
# block is one when the line above it says to save it or run it.
_SCRIPT_MD = re.compile(r"\.(?:[cm]?js|[cm]?ts|jsx|tsx|py|sh|bash|zsh|ps1|rb|pl)\.md$", re.I)
_SAVE_OR_RUN = re.compile(r"\bsave\b[^\n]*\b(?:below|following|as)\b|\band\s+run\s+it\b", re.I)
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def _fence_end(lines, start, mark):
    """Index of the line closing the fence opened at `start`, or len(lines) when it never closes."""
    close = re.compile(r"^ {0,3}" + re.escape(mark[0]) + "{" + str(len(mark)) + r",}\s*$")
    return next((j for j in range(start + 1, len(lines)) if close.match(lines[j])), len(lines))


def _fenced_blocks(lines):
    """(open, close) line indexes of each fenced block."""
    out, i = [], 0
    while i < len(lines):
        m = _FENCE.match(lines[i])
        if m:
            end = _fence_end(lines, i, m.group(1))
            out.append((i, end))
            i = end
        i += 1
    return out


def _line_above(lines, i):
    return next((lines[j] for j in range(i - 1, -1, -1) if lines[j].strip()), "")


def script_lines(rel, text):
    """The script lines of a Markdown file, every other line blanked so line numbers stay the
    file's own; None when it holds no script block."""
    lines = text.splitlines()
    whole = bool(_SCRIPT_MD.search(rel))
    keep = set()
    for start, end in _fenced_blocks(lines):
        if whole or _SAVE_OR_RUN.search(_line_above(lines, start)):
            keep.update(range(start + 1, end))
    if not keep:
        return None
    return "\n".join(line if n in keep else "" for n, line in enumerate(lines))


def scan(rep, rel, text, scan_script):
    """Line-scan the script blocks of a Markdown file with `scan_script` (plugin_scan.py's
    `_scan_script`); the kinds it found, as `_scan_script` returns them."""
    code = script_lines(rel, text)
    return scan_script(rep, rel, code) if code is not None else set()
