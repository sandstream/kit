"""The OCI source label of a Docker Hub image, for docker_scan.py (loaded by path, like it).

The backdoored ARTEX image (FBI FLASH 2026-11-13) was clean in source and dirty only in its
bytes, so the most a metadata check can say is where the image CLAIMS it was built from:
`org.opencontainers.image.source` and `.revision`. This reads them from the registry's manifest
and config blob only. No layer is fetched and nothing from the image runs. The label is the
publisher's own claim and is not signed, so a match is not proof; a missing label, or one whose
owner is not the image's namespace, is a warning.
"""
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

# The OCI distribution API, separate from Hub's `/v2/repositories` metadata API.
_DOCKER_HUB = "https://registry-1.docker.io"
REGISTRY = os.environ.get("KIT_DOCKER_V2_REGISTRY", _DOCKER_HUB).rstrip("/")
SOURCE, REVISION = "org.opencontainers.image.source", "org.opencontainers.image.revision"
MAX_BYTES = 1 << 20  # manifests and configs are kilobytes; refuse to buffer more than this
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
_PROBE = "OCI source label"
_REDIRECTS = (301, 302, 303, 307, 308)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The caller checks redirects separately for registry blobs and token requests."""

    def redirect_request(self, *args, **kwargs):
        return None


def check_source_label(rep, api_repo, reference, ua):
    """Print the image's source label and warn when it is missing or names another owner."""
    if "KIT_DOCKER_REGISTRY" in os.environ and "KIT_DOCKER_V2_REGISTRY" not in os.environ:
        rep.notchecked(_PROBE, "Hub metadata comes from a mirror and KIT_DOCKER_V2_REGISTRY is "
                               "not set, so the public registry is not asked")
        return
    try:
        labels = _labels(api_repo, reference or "latest", ua)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError) as e:
        rep.notchecked(_PROBE, f"registry manifest or config not readable ({_reason(e)})", True)
        return
    _judge(rep, api_repo, labels)


def _judge(rep, api_repo, labels):
    namespace = api_repo.split("/", 1)[0]
    source = _clean(labels.get(SOURCE))
    if not source:
        if namespace != "library":
            rep.warn(f"no {SOURCE} label -- the image does not say which source it was built "
                     "from, so nothing ties it to a repository")
        else:
            rep.fact(f"no {SOURCE} label (official image; built by Docker's library program)")
        return
    revision = _clean(labels.get(REVISION))
    rep.fact(f"source label: {source}" + (f" @ {revision}" if revision else "")
             + " -- the publisher's own claim, unsigned; check it with `kit triage repo`")
    owner = _owner(source)
    if namespace == "library":
        return
    if owner is None:
        rep.warn(f"{SOURCE} label does not name a repository: {source}")
    elif owner.lower() != namespace.lower():
        rep.warn(f"{SOURCE} names owner '{owner}', not the image's namespace '{namespace}' -- "
                 "a rebuild of someone else's source; compare the image with that source")


def _owner(source):
    """The owner segment of a repository URL (https://host/owner/repo, git@host:owner/repo)."""
    m = re.match(r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^@/]+@)?[^/:]+[/:]([^/]+)/[^/]+", source, re.I)
    return m.group(1) if m else None


def _clean(value):
    """The label is attacker-written: one printable line, credentials stripped, length capped."""
    if not isinstance(value, str):
        return ""
    text = re.sub(r"[\x00-\x1f\x7f  ]+", " ", value).strip()
    return re.sub(r"://[^\s/@]{1,256}@", "://", text)[:200]


def _reason(e):
    return f"HTTP {e.code}" if isinstance(e, urllib.error.HTTPError) else type(e).__name__


def _labels(api_repo, reference, ua):
    """Annotations of the index and manifest, then the config's Labels (the config wins)."""
    session = _Session(api_repo, ua)
    doc = session.json(f"/manifests/{urllib.parse.quote(reference, safe=':@')}", ACCEPT)
    found = dict(doc.get("annotations") or {})
    if "manifests" in doc:  # an index: pick one platform's manifest
        digest = _pick_platform(doc["manifests"])
        doc = session.json(f"/manifests/{digest}", ACCEPT)
        found.update(doc.get("annotations") or {})
    config = session.json(f"/blobs/{doc['config']['digest']}", "application/json")
    found.update((config.get("config") or {}).get("Labels") or {})
    return found


def _pick_platform(entries):
    images = [m for m in entries if (m.get("platform") or {}).get("os") not in (None, "unknown")]
    for m in images:
        if m["platform"].get("os") == "linux" and m["platform"].get("architecture") == "amd64":
            return m["digest"]
    if not images:
        raise ValueError("index lists no image manifest")
    return images[0]["digest"]


def _http_url(value):
    if re.search(r"[\x00-\x20\x7f\\]", value):
        raise ValueError("invalid HTTP URL")
    url = urllib.parse.urlsplit(value)
    if (url.scheme not in ("https", "http") or not url.hostname
            or url.username is not None or url.password is not None or "#" in value):
        raise ValueError("invalid HTTP URL")
    return url


def _origin(url):
    port = url.port
    if port is None:
        port = 443 if url.scheme == "https" else 80
    return url.scheme, url.hostname, port


class _Session:
    """Anonymous pull access: a 401 names the token service, which hands out a pull token."""

    def __init__(self, api_repo, ua):
        self.base = f"{REGISTRY}/v2/{api_repo}"
        self.scope = f"repository:{api_repo}:pull"
        self.ua = ua
        self.token = None
        origin = _origin(_http_url(REGISTRY))
        self.token_origins = {origin}
        if origin == _origin(_http_url(_DOCKER_HUB)):
            self.token_origins.add(("https", "auth.docker.io", 443))
        self.opener = urllib.request.build_opener(_NoRedirect)

    def json(self, path, accept):
        try:
            return json.loads(self._get(self.base + path, accept, auth=True))
        except urllib.error.HTTPError as e:
            if e.code != 401 or self.token is not None:
                raise
            self.token = self._token(e.headers.get("WWW-Authenticate", ""))
            return json.loads(self._get(self.base + path, accept, auth=True))

    def _get(self, url, accept, auth):
        headers = dict(self.ua, Accept=accept)
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        # Host is the operator's registry (or the redirect it names); only the path varies.
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        req = urllib.request.Request(url, headers=headers)
        try:
            with self.opener.open(req, timeout=15) as r:
                return _read(r)
        except urllib.error.HTTPError as e:
            location = e.headers.get("Location") if e.code in _REDIRECTS else None
            if not location or not auth:  # one redirect, the blob's CDN; never a second hop
                raise
            target = urllib.parse.urljoin(url, location)
            if not target.startswith(("https://", "http://")):
                raise ValueError("registry redirected outside http(s)")
            return self._get(target, accept, auth=False)

    def _token(self, challenge):
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if not challenge.lower().startswith("bearer "):
            raise ValueError("registry did not offer an anonymous bearer token")
        realm = _http_url(params.get("realm", ""))
        origin = _origin(realm)
        if origin not in self.token_origins:
            raise ValueError("registry named a token service outside its trusted origin")
        query = [(key, value) for key, value in urllib.parse.parse_qsl(
            realm.query, keep_blank_values=True) if key not in ("service", "scope")]
        query += [("service", params.get("service", "")), ("scope", self.scope)]
        url = realm._replace(query=urllib.parse.urlencode(query)).geturl()
        body = self._token_body(url, origin)
        token = (body.get("token") or body.get("access_token")) if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise ValueError("registry did not return an anonymous bearer token")
        return token

    def _token_body(self, url, origin):
        for _ in range(urllib.request.HTTPRedirectHandler.max_redirections + 1):
            try:
                req = urllib.request.Request(url, headers=self.ua)
                with self.opener.open(req, timeout=15) as response:
                    return json.loads(_read(response))
            except urllib.error.HTTPError as error:
                location = error.headers.get("Location") if error.code in _REDIRECTS else None
                if not location:
                    raise
                error.close()
                target = _http_url(urllib.parse.urljoin(url, location))
                if _origin(target) != origin:
                    raise ValueError("token service redirected outside its trusted origin")
                url = target.geturl()
        raise ValueError("token service exceeded the redirect limit")


def _read(response):
    data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("registry document over 1 MiB")
    return data
