"""The license finding of `kit triage repo`, for triage.py.

GitHub's `license.spdx_id` is null when it detects no license file, and `NOASSERTION` (key
`other`) when it finds a license it cannot match to an SPDX id: a custom non-commercial license,
for one. triage.py warned only on null, so a custom license read as a detected one and scored the
same as MIT (kit-research `language-as-harness-and-simbox-vs-kit`). A license GitHub names but
cannot identify is now a warning that names it. No API call beyond the repository response, stdlib
only (ADR-0002).
"""

UNIDENTIFIED = ("NOASSERTION", "OTHER")


def judge(rep, data):
    """Warn on a repository with no detected license, or one GitHub could not identify."""
    lic = data.get("license") or {}
    spdx = lic.get("spdx_id")
    if not lic:
        rep.warn("no detected license -- review terms before use")
    elif not spdx or spdx.upper() in UNIDENTIFIED:
        name = lic.get("name") or spdx or lic.get("key") or "unnamed"
        rep.warn(f"custom or unrecognised license ({name}): read its terms before use")
