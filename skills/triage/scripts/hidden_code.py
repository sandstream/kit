"""Code that a skill or plugin hides from its reader: a file that decodes a string and runs the
result, and a skill that ships its own `node_modules`.

kit-research `leaderboardcoup-skills-sh-vs-kit`: about 10,000 fake skills told the agent to run a
small check script. The script loaded a package from the skill's own `node_modules`, and that package
inflated a base64 string and evaluated it. Each file looked ordinary, and `kit triage skill` passed
the shape at 100/100. The owner chose on 2026-12-22 that decoding and running is CRITICAL and that a
shipped `node_modules` is a WARNING. (This file names each function in pieces, so that triaging kit's
own triage skill does not match its rules.)

A file is judged as a whole, because the decoder and the call that runs its result stand on different
lines. Running a literal string (`Function("return this")()`, in many bundles) does not count: the
reader sees what runs. In Markdown the same text is an example, and only a warning.

A file that decodes, writes a file and starts a program is a WARNING, since kit cannot tell whether it
starts what it wrote.

Declared limits: a decoder in one file and the call in another, home-made decoding (a character
table, XOR), and names built at run time. Deterministic and stdlib only (ADR-0001, ADR-0002).
"""

import os
import re

_I = re.IGNORECASE
_LITERAL = r"(?!\s*(?:\)|(?:\"[^\"\n]*\"|'[^'\n]*')\s*\)))"  # nothing, or one string and no more


def _any(*parts):
    return re.compile("|".join(parts))


_CHARS = r"\bfrom(?:Char" + r"Code|CodePoint)\b"
_JS = (
    _any(r"\ba" + r"tob\s*\(", r"['\"`]base" + r"64(?:url)?['\"`]", r"\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(",
         # One character at a time is parsing (qs, ajv, tsx). A list, a `map` or an XOR builds a text.
         _CHARS + r"\s*(?:\.(?:apply|call)\b|\(\s*\.\.\.|\((?:\s*(?:0x)?[0-9a-fA-F]+\s*,){3}|\([^()\n]{0,80}\^)",
         r"\.map\s*\([^;\n]{0,80}" + _CHARS),
    _any(r"\brunIn(?:This|New)?Context\s*\(", r"\bnew\s+(?:\w+\.)?Script\s*\(", r"(?<![\w$.])(?:new\s+)?Func" + r"tion\s*\(" + _LITERAL,
         r"(?<![\w$.])ev" + r"al\s*\(" + _LITERAL, r"\._comp" + r"ile\s*\([^()\n]{1,80},", r"\bimport\s*\(\s*['\"`]data:"),
)
_PYTHON = (
    _any(r"\b(?:urlsafe_|standard_)?[ab]\d\d?dec" + r"ode\s*\(", r"\b(?:zlib|gzip|bz2|lzma)\.decompress\s*\(", r"\bmarshal\.loads\s*\(", r"\bbytes\.fromhex\s*\(",
         r"\bcodecs\.decode\s*\("),
    _any(r"(?<![\w.])(?:ex" + r"ec|ev" + r"al)\s*\(" + _LITERAL, r"\bmarshal\.loads\s*\("),
)
_POWERSHELL = (
    re.compile(r"FromBase" + r"64String|\bDeflateStream\b|\bGzipStream\b", _I),
    re.compile(r"\bInvoke-Expr" + r"ession\b|(?:^|[\s;|(&{])i" + r"ex\b|\[scriptblock\]::Create\b", _I | re.M),
)
# A decoded file that is written and then started shows no `eval`: the text runs from disk. Real tools
# do this too (a bundled model or font), so it is a warning. Owner, 2026-12-25.
_DROPS = {
    id(_JS): (re.compile(r"\b(?:write|append)File(?:Sync)?\s*\(|\bcreateWriteStream\s*\(|\bBun\.write\s*\("),
              re.compile(r"\b(?:spawn|execFile|fork)(?:Sync)?\s*\(|\bexecSync\s*\(|\bchild_process\b")),
    id(_PYTHON): (re.compile(r"\.write_(?:bytes|text)\s*\(|\bopen\s*\([^()\n]*,\s*['\"][wax]"),
                  re.compile(r"\bsubprocess\.\w+\s*\(|\bos\.(?:system|popen|startfile|exec\w+|spawn\w+|posix_spawn)\s*\(")),
    id(_POWERSHELL): (re.compile(r"\b(?:Set-Content|Out-File|WriteAll(?:Bytes|Text))\b", _I),
                      re.compile(r"\bStart-Process\b|(?:^|[\s;|(])&\s*[$\"']", _I | re.M)),
}
_BY_NAME = ((re.compile(r"(?<!\.d)\.(?:[cm]?[jt]s|[jt]sx)$", _I), _JS), (re.compile(r"\.pyw?$", _I), _PYTHON),
            (re.compile(r"\.psm?1$", _I), _POWERSHELL))
_BY_SHEBANG = ((re.compile(r"^#!.*\b(?:node|bun|deno)\b"), _JS), (re.compile(r"^#!.*\bpython"), _PYTHON),
               (re.compile(r"^#!.*\bpwsh\b"), _POWERSHELL))
# One command line that does both. Read in every file, because a hook or an npm script is one line.
# Each pair is an opening and what must follow it: two searches, so a long line is read once.
_B64 = re.compile(r"\bbase" + r"64\s+(?:-\w+\s+)*(?:-d|-D|--decode)\b")
_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k)?sh|node|python3?|perl|ruby)\b")
_SUBSTITUTED = re.compile(r"(?:\bev" + r"al|\b(?:ba|z|da|k)?sh\s+-c)\s+[\"']?(?:\$\(|`)")
_ONE_LINE = (
    (_B64, _SHELL),
    (_SUBSTITUTED, _B64),
    (re.compile(r"\b(?:powershell|pwsh)\b", _I), re.compile(r"\s-e(?:nc|ncodedcommand|c)?\s+['\"]?[A-Za-z0-9+/=]{40}", _I)),
)
_COMMENT = re.compile(r"^\s*(?://|\*|/\*|#(?!!))")


def _path(where):
    return where.rsplit(": ", 1)[-1]


def _rules(where, text):
    for pattern, rules in _BY_NAME:
        if pattern.search(_path(where)):
            return rules
    return next((rules for pattern, rules in _BY_SHEBANG if pattern.search(text)), None)


def _first(pattern, lines):
    return next(((n, m.group(0).strip()) for n, line in lines for m in [pattern.search(line)] if m), None)


def _decodes_and_runs(line):
    for opening, after in _ONE_LINE:
        m = opening.search(line)
        if m and after.search(line, m.end()):
            return True
    return False


def judge(rep, where, text):
    """Report a file that decodes a string and runs the result."""
    lines = [(n, line) for n, line in enumerate(text.splitlines(), 1) if not _COMMENT.match(line)]
    report = rep.warn if _path(where).endswith(".md") else rep.critical
    one = next((n for n, line in lines if _decodes_and_runs(line)), None)
    if one:
        report(f"{where}:{one}: decodes a hidden command and runs it, on one line")
        return
    rules = _rules(where, text)
    decoded, ran = (_first(r, lines) for r in rules) if rules else (None, None)
    if decoded and ran:
        report(f"{where}: decodes a string (line {decoded[0]}: `{decoded[1][:40]}`) and runs code that is not in the "
               f"file as text (line {ran[0]}: `{ran[1][:40]}`) -- nobody can read what it runs")
        return
    wrote, started = (_first(r, lines) for r in _DROPS[id(rules)]) if decoded else (None, None)
    if wrote and started:
        rep.warn(f"{where}: decodes a string (line {decoded[0]}), writes a file (line {wrote[0]}) and starts a program "
                 f"(line {started[0]}) -- if it starts what it wrote, nobody can read what runs: read the file")


def shipped_packages(rep, skill_dir, label):
    """Warn of each `node_modules` in a skill: packages that no install brought and no lockfile names."""
    found = []
    for root, dirs, _files in os.walk(skill_dir):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        if "node_modules" in dirs:
            dirs.remove("node_modules")
            found.append(os.path.relpath(os.path.join(root, "node_modules"), skill_dir).replace(os.sep, "/"))
    if found:
        rep.warn(f"{label}ships its own packages ({', '.join(found[:5])}{' and more' if len(found) > 5 else ''}) -- a skill "
                 "rarely does, and a fake package can stand there under a known name: read it before you use the skill")
