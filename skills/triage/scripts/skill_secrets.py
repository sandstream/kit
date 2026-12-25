"""The secret scan of `kit triage skill`: credential shapes, and when a match is only an example.

Split out of skill_scan.py, which kit keeps under 600 lines. kit installs and byte-verifies this file
as it does skill_scan.py (TRIAGE_SCRIPTS in src/triage.ts).
"""

import re

# Credential shapes, anchored so ordinary words are not credentials: the old bare `sk-`
# substring matched "ask-first", "task-" and "risk-" and failed real skills CRITICAL.
# Kept in step with the same families in src/utils/redactSecrets.ts.
SECRET_PATTERNS = (
    ("api key (sk-)", re.compile(r"\bsk-(?:(?:proj|ant|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{40,})")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    # The whole block, as redactSecrets.ts matches it: a bare header is a scanner's test fixture
    # or a doc naming the format, not a key (kit-research `100x-engineer-skill-vs-kit`).
    ("private key", re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]{1,8000}?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
)


# A test or fixture path, where placeholder keys live by design: TEST_PATH_RE in
# src/utils/test-paths.ts (`kit scan-staged` reports a hit there as advisory), plus the `test/`,
# `tests/` and `testdata/` folders.
_TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|__mocks__|fixtures?|testdata)/|\.(?:test|spec|fixture)\.")

# How docs blank a key (kit-research `trail-of-bits-skills-vs-kit`): `AIza` and 35 `X`, or
# `AIzaSyA1B2C3D4E5…`. Eight X in a row, or an ascending run of eight, almost never occurs in a random
# key, and every match in the file must have one.
# A key can also say what it is: AWS's documentation key ends in `EXAMPLE`, and docs write
# `sk-ant-placeholder-…` or `xoxb-your-token` (anthropics/skills and getsentry/skills, 2026-12-25).
_BLANKED = re.compile(r"[Xx*]{8,}|A1B2C3D4|ABCDEFGH|12345678|EXAMPLE$|-(?:placeholder|example|your)-", re.IGNORECASE)


def secrets_in(rep, label, text):
    """A credential shape fails the triage CRITICAL; in a test or fixture file it is an example: a
    warning, as a "name, then value" match in someone else's plugin is (src/agent-audit-user.ts).
    kit-research `100x-engineer-skill-vs-kit`: an `AKIA` placeholder in a pack's tests failed it."""
    example = _TEST_PATH.search(label.rsplit(": ", 1)[-1].replace("\\", "/"))
    for kind, pattern in SECRET_PATTERNS:
        found = [m.group(0) for m in pattern.finditer(text)]
        if not found:
            continue
        if all(_BLANKED.search(key) for key in found):
            rep.warn(f"example secret in {label}: {kind} -- a placeholder (a run of X, an ascending run or the word itself), as docs "
                     "blank a key; read the line, and if it is a real credential rotate it")
        elif example:
            rep.warn(f"example secret in {label}: {kind} -- a test or fixture file, where placeholder keys "
                     "live; read the line, and if it is a real credential rotate it")
        else:
            rep.critical(f"possible secret in {label}: {kind}")
