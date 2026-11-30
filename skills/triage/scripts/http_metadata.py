"""Read registry metadata while keeping redirects on the operator's origin."""
import json
import urllib.error
import urllib.parse
import urllib.request


def _metadata_origin(url):
    try:
        parts = urllib.parse.urlsplit(url)
        if (parts.scheme not in ("http", "https") or not parts.hostname
                or parts.username is not None):
            return None
        port = parts.port
    except ValueError:
        return None
    default_port = 443 if parts.scheme == "https" else 80
    return parts.scheme, parts.hostname, port if port is not None else default_port


class _MetadataRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        origin = _metadata_origin(req.full_url)
        if origin is None or _metadata_origin(newurl) != origin:
            fp.close()
            raise urllib.error.URLError("metadata redirect changed origin")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_json(url, headers, timeout):
    if _metadata_origin(url) is None:
        raise urllib.error.URLError("invalid metadata origin")
    req = urllib.request.Request(url, headers=headers)
    # Keep the standard proxy settings while checking redirects.
    opener = urllib.request.build_opener(_MetadataRedirect)
    with opener.open(req, timeout=timeout) as response:
        return json.load(response), response.status
