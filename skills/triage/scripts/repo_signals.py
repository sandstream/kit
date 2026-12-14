"""Published GitHub security advisories and stable-release checks for `kit triage repo`.

Extracted into a sibling module because `triage.py` is held at a frozen length.
Stdlib only, deterministic, no model (ADR-0001, ADR-0002).
"""

import urllib.error


def _advisory_severity(item):
    sev = (item.get("severity") or "").lower()
    if sev in ("critical", "high", "medium", "moderate", "low"):
        return sev
    return "unknown"


def _check_advisories(rep, api_base, owner_repo, headers, get_json):
    url = f"{api_base}/repos/{owner_repo}/security-advisories?per_page=10"
    try:
        items, _ = get_json(url, headers=headers)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            rep.info("0 published repository security advisories")
            return
        rep.notchecked(
            "repo-advisories",
            f"GitHub security-advisories returned HTTP {e.code}",
            transient=e.code in (403, 429) or e.code >= 500,
        )
        return
    except (urllib.error.URLError, TimeoutError, OSError):
        rep.notchecked("repo-advisories", "could not reach GitHub security-advisories", transient=True)
        return

    if not isinstance(items, list):
        rep.notchecked("repo-advisories", "unexpected security-advisories response shape")
        return

    published = [a for a in items if isinstance(a, dict) and a.get("state") in (None, "published")]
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


def _check_releases(rep, api_base, owner_repo, headers, get_json, days_since):
    url = f"{api_base}/repos/{owner_repo}/releases?per_page=5"
    try:
        items, _ = get_json(url, headers=headers)
    except urllib.error.HTTPError as e:
        rep.notchecked(
            "repo-releases",
            f"GitHub releases returned HTTP {e.code}",
            transient=e.code in (403, 429) or e.code >= 500,
        )
        return
    except (urllib.error.URLError, TimeoutError, OSError):
        rep.notchecked("repo-releases", "could not reach GitHub releases", transient=True)
        return

    if not isinstance(items, list):
        rep.notchecked("repo-releases", "unexpected releases response shape")
        return

    stable = [
        r
        for r in items
        if isinstance(r, dict) and not r.get("draft") and not r.get("prerelease")
    ]
    if not stable:
        rep.warn("no stable GitHub release published (only tags, drafts, or prereleases)")
        return

    latest = stable[0]
    tag = latest.get("tag_name") or "unknown"
    age = days_since(latest.get("published_at") or latest.get("created_at"))
    age_note = f" ({age}d ago)" if age is not None else ""
    rep.info(f"latest stable release: {tag}{age_note}")


def judge_repo_security(rep, api_base, owner_repo, headers, get_json, days_since):
    """Query published repository advisories and release state for `kit triage repo`."""
    _check_advisories(rep, api_base, owner_repo, headers, get_json)
    _check_releases(rep, api_base, owner_repo, headers, get_json, days_since)
