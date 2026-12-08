"""npm install-hook and release-channel checks, and the OSV advisory check for npm and pip, for kit's
triage.py, which loads this file by path (triage.py is size-frozen).

The npm checks run after triage_npm on the version it resolved (`rep.npm_meta`, `rep.npm_tags`) and
both cost score: a package that runs code on `npm install`, and a version taken from a prerelease
channel rather than `latest`, are each a reason to look harder before installing.

The advisory check asks OSV about the exact version triage resolved (`rep.npm_ver`, `rep.pip_ver`),
as the gem, cargo and go triages do. A MAL- record is a CRITICAL, any other record is one WARNING
that names each advisory and its first fixed version. OSV that cannot be asked is "unknown", never
"none".
"""
import http.client
import json
import os
import re

# Registry-installed packages run these on `npm install` unless scripts are ignored.
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_PRERELEASE = re.compile(r"^v?\d+\.\d+\.\d+-")
# The OSV API, or the operator's internal mirror of it (docs/AIR_GAP.md), trailing slash trimmed.
OSV_API = os.environ.get("KIT_OSV_API", "https://api.osv.dev").rstrip("/")
_LISTED = 5  # advisories named on the warning line before "+N more"


def check_npm_install_hooks(rep):
    scripts = (getattr(rep, "npm_meta", None) or {}).get("scripts") or {}
    hooks = [h for h in NPM_INSTALL_HOOKS if h in scripts]
    if hooks:
        rep.warn(f"runs install script(s) on install: {', '.join(hooks)} (unless --ignore-scripts)")


def check_npm_channel(rep, spec):
    """Warn when the spec picked a dist-tag other than `latest`, or a prerelease version."""
    if not spec or spec == "latest" or not hasattr(rep, "npm_meta"):
        return
    tags = getattr(rep, "npm_tags", None) or {}
    version = str(rep.npm_meta.get("version") or tags.get(spec) or spec)
    if spec in tags or _PRERELEASE.match(version):
        rep.warn(
            f"'{spec}' ({version}) is a prerelease channel: it publishes far more often than "
            f"`latest` and is not what `latest` vouches for"
        )


def _plain(value):
    """An advisory-supplied string made safe to print on one line."""
    return "".join(ch if " " <= ch <= "~" else "?" for ch in str(value))[:80]


def _release(version):
    """The numeric release of a version (`19.0.1` -> (19, 0, 1)), or None when it has none."""
    m = re.match(r"^v?(\d{1,18}(?:\.\d{1,18})*)", str(version))
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def _later(a, b):
    """True when release tuple a is after b, comparing zero-padded (2.0 == 2.0.0)."""
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))


def _fixed_events(vuln, name):
    """Every `fixed` version string in the advisory's ranges for this package."""
    for affected in vuln.get("affected") or []:
        pkg = (affected or {}).get("package") or {}
        if str(pkg.get("name", "")).lower() == name.lower():
            for rng in affected.get("ranges") or []:
                for event in (rng or {}).get("events") or []:
                    if isinstance(event, dict) and event.get("fixed"):
                        yield str(event["fixed"])


def _first_fixed(vuln, name, version):
    """The lowest fixed version above `version` for this package, or None when none is listed."""
    current = _release(version)
    best = None
    for fixed in _fixed_events(vuln, name):
        rel = _release(fixed)
        if rel and (current is None or _later(rel, current)) and (best is None or _later(best[0], rel)):
            best = (rel, fixed)
    return _plain(best[1]) if best else None


def _describe(vuln, name, version):
    cve = next((a for a in vuln.get("aliases") or [] if str(a).startswith("CVE-")), None)
    fixed = _first_fixed(vuln, name, version)
    alias = f" ({_plain(cve)})" if cve else ""
    return f"{_plain(vuln['id'])}{alias} " + (f"fixed in {fixed}" if fixed else "no fixed version listed")


def check_advisories(rep, tri, ecosystem):
    """Known advisories (OSV) for the version triage resolved; `tri` is triage.py's own module."""
    version = getattr(rep, "npm_ver" if ecosystem == "npm" else "pip_ver", None)
    if not version:
        return  # nothing resolved: triage already reported a CRITICAL for this target
    split = tri._split_npm_spec if ecosystem == "npm" else tri._split_pip_spec
    name = split(rep.target)[0]
    body = json.dumps({"package": {"name": name, "ecosystem": ecosystem}, "version": version})
    try:
        answer, _ = tri._get_json(
            f"{OSV_API}/v1/query", {"Content-Type": "application/json"}, body.encode("utf-8")
        )
    except (OSError, ValueError, http.client.HTTPException):  # unknown, never "none"
        answer = None
    vulns = answer.get("vulns", []) if isinstance(answer, dict) else None
    if not isinstance(vulns, list):
        rep.notchecked("advisories", f"unknown: OSV could not be queried for {_plain(version)}",
                       transient=True)
        return
    vulns = [v for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str)]
    malicious = [_plain(v["id"]) for v in vulns if v["id"].startswith("MAL-")]
    known = [_describe(v, name, version) for v in vulns if not v["id"].startswith("MAL-")]
    if malicious:
        rep.critical(f"malicious package: {', '.join(malicious)} (OSV)")
    if known:
        more = f", +{len(known) - _LISTED} more" if len(known) > _LISTED else ""
        rep.warn(f"known vulnerabilities in {_plain(version)} (OSV): "
                 f"{'; '.join(known[:_LISTED])}{more}")
    if not vulns:
        rep.fact(f"advisories: none known to OSV for {_plain(version)}")
