"""Native executables in a skill or plugin folder, named by their first bytes, for skill_scan.py and
plugin_scan.py.

A skill is text an agent reads. kit-research `trojanpony-fake-improved-skills-vs-kit` measured
copied skills that shipped a renamed, signed Windows updater (`GUP.exe`) and a side-loaded
`libcurl.dll` beside SKILL.md: `kit triage skill` warned "not scanned (binary ...)", the warning a
font or a PNG gets, and printed TRIAGE PASSED at 88/100. kit reads text; it cannot say what a
compiled program does. So an executable in the folder makes the verdict INCOMPLETE and is named
with its format. A font, an image or an archive stays the plain "not scanned" warning.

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
import struct

HEAD = 4096  # bytes read from each file; every header below fits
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


def report_unread(rep, root, unread, label=""):
    """Name each native executable among `unread` (paths relative to `root`, `/`-separated) and
    make the verdict INCOMPLETE; the rest keeps the plain "not scanned" warning."""
    found = [(rel, file_format(os.path.join(root, *rel.split("/")))) for rel in unread]
    executables = [(rel, fmt) for rel, fmt in found if fmt]
    rest = [rel for rel, fmt in found if not fmt]
    for rel, fmt in executables:
        rep.warn(f"{label}{rel} is a native executable ({fmt}) -- kit reads text and cannot judge what "
                 "it does; do not install or run a skill that ships one unless you trust its source")
    if executables:
        names = ", ".join(rel for rel, _ in executables[:5])
        more = f" and {len(executables) - 5} more" if len(executables) > 5 else ""
        base = _base(rep)
        why = f"{label}{len(executables)} native executable(s) not judged: {names}{more}"
        base.incomplete(f"{base.unread}; {why}" if base.unread else why)
    if rest:
        more = f" and {len(rest) - 10} more" if len(rest) > 10 else ""
        rep.warn(f"{label}not scanned (binary, symlink or over 1 MB): {', '.join(rest[:10])}{more}")
