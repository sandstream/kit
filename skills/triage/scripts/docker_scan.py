"""Docker Hub triage for kit's triage.py, which loads this file by path (triage.py is size-frozen).

`kit triage docker <image>` checks that the image (and its tag) exists, its freshness and its
publisher. Pull count is reputation, not provenance: the backdoored ARTEX image (FBI FLASH
2026-11-13) reached 8,817 pulls within a month of its repository's registration, so a young
repository is a warning whatever its pull count. The image's OCI source label is read by
docker_label.py.
"""
import urllib.error
import urllib.parse


def triage_docker(rep, t):
    """`t` is the triage.py module: its registry URL, HTTP helper, date helper and thresholds."""
    host, api_repo, tag = _hub_reference(rep.target)
    if host:  # kit reads Docker Hub only; naming another registry's image "not found" was false
        rep.critical(f"image '{rep.target}' is not on Docker Hub; registry {host} is not checked "
                     "by kit -- cannot verify")
        return
    try:
        data, _ = t._get_json(f"{t.DOCKER_REGISTRY}/v2/repositories/{api_repo}")
        if tag:  # the tag must exist too, or the name alone would vouch for any tag
            t._get_json(f"{t.DOCKER_REGISTRY}/v2/repositories/{api_repo}/tags/{urllib.parse.quote(tag)}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            rep.critical(f"image '{rep.target}' not found on Docker Hub")
        else:
            rep.critical(f"Docker Hub returned HTTP {e.code} (cannot verify)")
        return
    except (urllib.error.URLError, TimeoutError, OSError):
        rep.critical("could not reach Docker Hub (offline?) -- cannot verify")
        return
    official = _is_official(data, api_repo)
    rep.fact(f"{api_repo}: {data.get('pull_count', 0)} pulls, official={official}")
    # Hub metadata lists no packages, so a tag with a known RCE passed 100/100 with nothing said
    # (nginx:1.31.8, CVE-2026-123633 and CVE-2026-123007; kit-research nginx-http2-rce-and-oss-scanner-vs-kit).
    rep.notchecked("known vulnerabilities in the image",
                   "Docker Hub metadata does not list the image's packages; scan the image with "
                   "`kit scan` (trivy, osv-scanner) before running it")
    last_days = t._days_since(data.get("last_updated"))
    if last_days is not None and last_days > t.ABANDONED_DAYS:
        rep.warn(f"image not updated in {last_days} days -- stale base / unpatched CVEs likely")
    if not official:
        _unofficial(rep, data, t)
    t._sibling("docker_label.py").check_source_label(rep, api_repo, rep.target.partition("@")[2] or tag, t.UA)


_HUB_HOSTS = ("docker.io", "index.docker.io")


def _hub_reference(target):
    """Split an image reference into (registry host or "", Hub repository, tag).

    As Docker reads a reference, the first path segment is a registry host when there is more than
    one segment and it holds `.` or `:` or is `localhost`. `docker.io/` and `index.docker.io/` are
    Docker Hub, so `docker.io/nginx:latest` is `library/nginx`; any other host is returned for the
    caller to report, never looked up on Hub. Hub's repository API takes the bare name:
    `name:tag` or `name@sha256:…` there is HTTP 400, so the tag and digest are split off.
    """
    ref = target.split("@", 1)[0]
    repo, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "")
    first, sep, rest = repo.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        if first.lower() not in _HUB_HOSTS:
            return first, "", tag
        repo = rest
    return "", repo if "/" in repo else f"library/{repo}", tag


def _is_official(data, api_repo):
    """Docker Official Images live under the `library` namespace. Hub's repository API no longer
    sets `is_official` (null for library/nginx, measured 2026-11-17), so the namespace decides;
    an explicit `is_official: true` is still honoured."""
    if data.get("is_official") is True:
        return True
    return (data.get("namespace") or api_repo.split("/", 1)[0]) == "library"


def _unofficial(rep, data, t):
    rep.fact("pull count is reputation, not provenance: it does not show this image was built "
             "from its published source")
    if (data.get("pull_count") or 0) < 1000:
        rep.warn("unofficial image with low pull count -- verify the publisher")
    registered_days = t._days_since(data.get("date_registered"))
    if registered_days is not None and registered_days < t.NEW_DAYS:
        rep.warn(f"image repository is very new ({registered_days} days) -- "
                 "a high pull count does not make it established")
