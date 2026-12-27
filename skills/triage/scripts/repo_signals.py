"""Published GitHub security advisories and stable-release checks for `kit triage repo`.

Extracted into a sibling module because `triage.py` is held at a frozen length.
Stdlib only, deterministic, no model (ADR-0001, ADR-0002).
"""

import base64
import re
import urllib.error


def _advisory_severity(item):
    sev = (item.get("severity") or "").lower()
    if sev in ("critical", "high", "medium", "moderate", "low"):
        return sev
    return "unknown"


def _report_published_advisories(rep, published):
    if not published:
        rep.info("0 published repository security advisories")
        return
    crit = [a.get("ghsa_id") or "GHSA" for a in published if _advisory_severity(a) == "critical"]
    high = [a.get("ghsa_id") or "GHSA" for a in published if _advisory_severity(a) == "high"]
    if crit:
        rep.critical(
            f"{len(published)} published repository security advisory(ies) including critical: {', '.join(crit[:3])}"
        )
    elif high:
        rep.warn(
            f"{len(published)} published repository security advisory(ies) including high: {', '.join(high[:3])}"
        )
    else:
        rep.warn(f"{len(published)} published repository security advisory(ies)")


def _fetch_list(rep, probe, url, headers, get_json, label):
    try:
        items, _ = get_json(url, headers=headers)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        rep.notchecked(
            probe,
            f"GitHub {label} returned HTTP {e.code}",
            transient=e.code in (403, 429) or e.code >= 500,
        )
        return None
    except (urllib.error.URLError, TimeoutError, OSError):
        rep.notchecked(probe, f"could not reach GitHub {label}", transient=True)
        return None
    return items if isinstance(items, list) else None


def _check_advisories(rep, api_base, owner_repo, headers, get_json):
    url = f"{api_base}/repos/{owner_repo}/security-advisories?per_page=10"
    items = _fetch_list(rep, "repo-advisories", url, headers, get_json, "security-advisories")
    if items is None:
        return
    published = [a for a in items if isinstance(a, dict) and a.get("state") in (None, "published")]
    _report_published_advisories(rep, published)


def _check_releases(rep, api_base, owner_repo, headers, get_json, days_since):
    url = f"{api_base}/repos/{owner_repo}/releases?per_page=5"
    items = _fetch_list(rep, "repo-releases", url, headers, get_json, "releases")
    if items is None:
        return
    stable = [
        r
        for r in items
        if isinstance(r, dict) and not r.get("draft") and not r.get("prerelease")
    ]
    if not stable:
        rep.info("release state: no stable GitHub release published (only tags, drafts, or prereleases)")
        return
    latest = stable[0]
    tag = latest.get("tag_name") or "unknown"
    age = days_since(latest.get("published_at") or latest.get("created_at"))
    age_note = f" ({age}d ago)" if age is not None else ""
    rep.info(f"latest stable release: {tag}{age_note}")


def _check_module_path(rep, api_base, owner_repo, headers, get_json):
    """Say when go.mod names another GitHub repository: what Go fetches is then not this code.

    A fact, not a warning: every fork that keeps its parent's module path looks the same.
    """
    try:
        data, _ = get_json(f"{api_base}/repos/{owner_repo}/contents/go.mod", headers=headers)
        text = base64.b64decode(data["content"]).decode("utf-8", "replace")
    except (OSError, ValueError, KeyError, TypeError):
        return  # most repositories have no go.mod, and this is only a fact
    m = re.search(r"^\s*module\s+\"?github\.com/([\w.-]+/[\w.-]+)", text, re.MULTILINE)
    if m and m.group(1).lower() != owner_repo.lower():
        rep.info(
            f"go.mod names another project: github.com/{m.group(1)}, so `go get` of this module "
            f"fetches that code, not {owner_repo}"
        )


def judge_repo_security(rep, api_base, owner_repo, headers, get_json, days_since):
    """Query published repository advisories and release state for `kit triage repo`."""
    _check_advisories(rep, api_base, owner_repo, headers, get_json)
    _check_releases(rep, api_base, owner_repo, headers, get_json, days_since)
    _check_module_path(rep, api_base, owner_repo, headers, get_json)
