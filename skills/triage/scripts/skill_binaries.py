"""Native executables in a skill or plugin folder, named by their first bytes, for skill_scan.py and
plugin_scan.py.

A skill is text an agent reads. kit-research `trojanpony-fake-improved-skills-vs-kit` measured
copied skills that shipped a renamed, signed Windows updater (`GUP.exe`) and a side-loaded
`libcurl.dll` beside SKILL.md: `kit triage skill` warned "not scanned (binary ...)", the warning a
font or a PNG gets, and printed TRIAGE PASSED at 88/100. kit reads text; it cannot say what a
compiled program does. So an executable in the folder makes the verdict INCOMPLETE and is named
with its format. A font, an image or an archive stays the plain "not scanned" warning.

Code a harness can run that kit did not read is a CRITICAL "cannot verify", which withholds TRIAGE
PASSED: a script by its extension, or a file a hook or MCP server command names, that is over 1 MB,
a symlink or not UTF-8 text. The coffeehouse plugin's MCP server loads a 2.7 MB `server/dist/
server.mjs`; it got the "not scanned" warning and the plugin printed TRIAGE PASSED at 0/100.

Formats, from the first bytes only (nothing is run, nothing is decoded beyond the header):
  - PE: `MZ`, and `PE\\0\\0` at the offset the DOS header names (e_lfanew), when the file holds it.
    An `MZ` file without that signature is named when its header has a NUL byte, which text never
    has: a DOS stub, or a PE cut short.
  - ELF: `\\x7fELF`.
  - Mach-O: `feedface`/`feedfacf` in either byte order, and the universal (fat) header `cafebabe`/
    `cafebabf`. A Java class file also starts `cafebabe`; the next four bytes tell them apart. A fat
    header counts its architectures there (a handful), a class file its version (major >= 45).
The twin of this list is src/utils/native-executable.ts (`kit agent-audit`); both are tested on the
same headers. Deterministic and stdlib only (ADR-0001, ADR-0002).
"""

import os
import posixpath
import struct

HEAD = 4096  # bytes read from each file; every header below fits
FILE_LIMIT = 1_000_000  # bytes; the read limit of skill_scan.py and plugin_scan.py
# Extensions of code an agent harness runs: a hook command, an MCP server or a skill's script.
CODE_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".sh", ".bash", ".ps1",
                   ".rb", ".pl")
_MACHO = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
_JAVA_MIN_MAJOR = 45


def _pe(head, size):
    if len(head) >= 0x40:
        offset = struct.unpack_from("<I", head, 0x3C)[0]
        if offset + 24 <= len(head) and head[offset:offset + 4] == b"PE\0\0":
            characteristics = struct.unpack_from("<H", head, offset + 22)[0]
            return "PE, Windows DLL" if characteristics & 0x2000 else "PE, Windows executable"
        if offset + 4 <= size and offset + 4 > len(head):
            return "PE header beyond the first 4 KB, Windows executable"
    return "MZ, DOS or Windows executable header" if b"\0" in head[:0x40] else None


def executable_format(head, size=None):
    """The native executable format the bytes `head` start, or None."""
    size = len(head) if size is None else size
    if head[:2] == b"MZ":
        return _pe(head, size)
    if head[:4] == b"\x7fELF":
        return "ELF, Linux or Unix executable"
    if head[:4] in _MACHO:
        return "Mach-O, macOS executable"
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") and len(head) >= 8:
        count = struct.unpack_from(">I", head, 4)[0]
        return "Mach-O universal, macOS executable" if 0 < count < _JAVA_MIN_MAJOR else None
    return None


def file_format(full):
    """executable_format of a regular file, or None (a symlink or an unreadable file is not read)."""
    try:
        if os.path.islink(full) or not os.path.isfile(full):
            return None
        with open(full, "rb") as f:
            head = f.read(HEAD)
        return executable_format(head, os.path.getsize(full))
    except OSError:
        return None


def _base(rep):
    # A marketplace triages each plugin through plugin_scan's _InPlugin view, which prefixes lines
    # and keeps no verdict of its own: the INCOMPLETE verdict belongs to the report behind it.
    return getattr(rep, "_rep", rep)


def _why_unread(full):
    """Why a file that is not a native executable was not read as text."""
    if os.path.islink(full):
        return "a symlink"
    try:
        size = os.path.getsize(full)
    except OSError:
        return "unreadable"
    return f"{size:,} bytes, over the 1 MB limit" if size > FILE_LIMIT else "not UTF-8 text"


def _runnable(rel, named):
    """Why `rel` is code a harness can run, or None for an asset (an image, a font, data)."""
    if rel in named:
        return "named by a hook or MCP server command"
    ext = posixpath.splitext(rel)[1].lower()
    return f"{ext} code" if ext in CODE_EXTENSIONS else None


def _report_unverified(rep, root, code, label):
    """One CRITICAL naming the unread code, each file with why it was not read."""
    parts = [f"{rel} ({_why_unread(os.path.join(root, *rel.split('/')))}; {why})" for rel, why in code[:10]]
    more = f" and {len(code) - 10} more" if len(code) > 10 else ""
    rep.critical(f"{label}cannot verify {len(code)} file(s) of code the harness can run, not read: "
                 f"{', '.join(parts)}{more} -- review them, or triage their source, before installing")


def _report_executables(rep, executables, label):
    for rel, fmt in executables:
        rep.warn(f"{label}{rel} is a native executable ({fmt}) -- kit reads text and cannot judge what "
                 "it does; do not install or run a skill that ships one unless you trust its source")
    if executables:
        names = ", ".join(rel for rel, _ in executables[:5])
        more = f" and {len(executables) - 5} more" if len(executables) > 5 else ""
        base = _base(rep)
        why = f"{label}{len(executables)} native executable(s) not judged: {names}{more}"
        base.incomplete(f"{base.unread}; {why}" if base.unread else why)


def report_unread(rep, root, unread, label="", named=()):
    """Name each native executable among `unread` (paths relative to `root`, `/`-separated) and
    make the verdict INCOMPLETE; report unread code (by extension, or named in `named` by a hook or
    MCP server command) as a CRITICAL; the rest keeps the plain "not scanned" warning."""
    found = [(rel, file_format(os.path.join(root, *rel.split("/")))) for rel in unread]
    _report_executables(rep, [(rel, fmt) for rel, fmt in found if fmt], label)
    others = [(rel, _runnable(rel, named)) for rel, fmt in found if not fmt]
    code = [(rel, why) for rel, why in others if why]
    rest = [rel for rel, why in others if not why]
    if code:
        _report_unverified(rep, root, code, label)
    if rest:
        more = f" and {len(rest) - 10} more" if len(rest) > 10 else ""
        rep.warn(f"{label}not scanned (binary, symlink or over 1 MB): {', '.join(rest[:10])}{more}")
