"""One warning per file and rule: the same text on several lines of one file is one warning.

`triage skill` counted a warning per line, so five lines of one installer's usage text cost a skill
as much as five different problems (kit-research `unslop-anything-vs-kit`; owner decision B287).
Grouping keeps every line number and says how many hits there were. Critical issues are not
grouped, and the verdict never depended on the number of warnings.
"""
import re

# `path:12: text`. The path takes the shortest match, so a `:12:` inside the text is left alone.
_AT = re.compile(r"^(.+?):(\d+): (.*)$", re.S)


def grouped(warnings):
    """The warnings in first-seen order, those that differ only in their line number as one."""
    seen, order = {}, []
    for warning in warnings:
        m = _AT.match(warning)
        key = (m.group(1), m.group(3)) if m else (None, warning)
        if key not in seen:
            seen[key] = []
            order.append(key)
        if m:
            seen[key].append(int(m.group(2)))
    return [_line(path, text, seen[path, text]) for path, text in order]


def _line(path, text, lines):
    if path is None:
        return text
    if len(lines) == 1:
        return f"{path}:{lines[0]}: {text}"
    at = ", ".join(str(n) for n in sorted(set(lines)))
    return f"{path}:{at}: {text} ({len(lines)} hits)"
