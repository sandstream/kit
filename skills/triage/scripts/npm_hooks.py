"""npm install-hook and release-channel checks, and the OSV advisory check for npm and pip, for kit's
triage.py, which loads this file by path (triage.py is size-frozen).

The npm checks run after triage_npm on the version it resolved (`rep.npm_meta`, `rep.npm_tags`) and
both cost score: a package that runs code on `npm install`, and a version taken from a prerelease
channel rather than `latest`, are each a reason to look harder before installing.

The advisory check asks OSV about the exact version triage resolved (`rep.npm_ver`, `rep.pip_ver`),
as the gem, cargo and go triages do. Under air-gap, or with a registry mirror named, only a
KIT_OSV_API mirror is asked. A MAL- record is a CRITICAL, any other record is one WARNING
that names each advisory and its first fixed version. OSV that cannot be asked is "unknown", never
"none".
"""
import base64
import http.client
import json
import os
import re
import urllib.parse

# Registry-installed packages run these on `npm install` unless scripts are ignored.
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_PRERELEASE = re.compile(r"^v?\d+\.\d+\.\d+-")
# Registry mirrors kit passes to triage.py from `[air_gap]` (airGapTriageEnv) or the operator's env.
_MIRRORS = ("KIT_NPM_REGISTRY", "KIT_PYPI_INDEX", "KIT_GITHUB_API", "KIT_DOCKER_REGISTRY")
_LISTED = 5  # advisories named on the warning line before "+N more"
_PLATFORM_TOKEN = re.compile(
    r"(?:^|[-_/@])(?:darwin|linux|win32|windows|freebsd|openbsd|android|sunos|"
    r"arm64|aarch64|x64|x86_64|ia32|arm|ppc64|s390x|riscv64|musl|gnu|msvc|wasm)(?:$|[-_])",
    re.IGNORECASE,
)


def _dict_at(d, key):
    """`d[key]` when `d` is a dict and the value is a dict, else None."""
    v = d.get(key) if isinstance(d, dict) else None
    return v if isinstance(v, dict) else None


def _npm_provenance(meta):
    """(declared, kind): whether `dist.attestations` declares provenance, and how."""
    att = _dict_at(_dict_at(meta, "dist"), "attestations")
    pred = (_dict_at(att, "provenance") or {}).get("predicateType")
    declared = bool(pred or (att or {}).get("url"))
    return declared, (_plain(pred) if pred else "attestation url")


def _repo_name(url):
    """`owner/repo` in lower case from a GitHub or GitLab address or shorthand, else None."""
    m = re.search(
        r"(?:^|[/@.])(github|gitlab)(?:\.com)?[/:]([\w.-]+/[\w.-]+?)(?:\.git)?(?:[#@/?].*)?$",
        url if isinstance(url, str) else "",
        re.IGNORECASE,
    )
    if m:
        return f"{m.group(1)}:{m.group(2)}".lower()
    short = re.fullmatch(r"[\w.-]+/[\w.-]+", url) if isinstance(url, str) else None
    return f"github:{url}".lower() if short else None


def _built_from(statement):
    """(repository, ref, commit, workflow) of a SLSA v1 or v0.2 provenance statement."""
    pred = _dict_at(statement, "predicate") or {}
    build = _dict_at(pred, "buildDefinition")
    if build:
        flow = _dict_at(_dict_at(build, "externalParameters"), "workflow") or {}
        deps = build.get("resolvedDependencies")
        first = deps[0] if isinstance(deps, list) and deps else {}
        commit = (_dict_at(first, "digest") or {}).get("gitCommit")
        return flow.get("repository"), flow.get("ref"), commit, flow.get("path")
    src = _dict_at(_dict_at(pred, "invocation"), "configSource") or {}
    uri, _, ref = str(src.get("uri") or "").rpartition("@")
    return uri or None, ref, (_dict_at(src, "digest") or {}).get("sha1"), src.get("entryPoint")


def check_npm_provenance_source(rep, triage):
    """Compare the project the package says it comes from with the one its provenance was built in.

    The statement is read, not verified: npm checks the signature at publish and `npm audit
    signatures` checks it again. A package that names one repository and was built in another is a
    WARNING, since a renamed repository looks the same.
    """
    meta = getattr(rep, "npm_meta", None) or {}
    if not isinstance(meta, dict) or not _npm_provenance(meta)[0]:
        return
    name = urllib.parse.quote(str(meta.get("name") or rep.target.rpartition("@")[0] or rep.target), safe="@/")
    try:
        data, _ = triage._get_json(f"{triage.NPM_REGISTRY}/-/npm/v1/attestations/{name}@{rep.npm_ver}")
        rows = [a for a in data["attestations"] if "slsa.dev/provenance" in a["predicateType"]]
        payload = base64.b64decode(rows[0]["bundle"]["dsseEnvelope"]["payload"])
        built, ref, commit, flow = _built_from(json.loads(payload))
    except (OSError, ValueError, KeyError, IndexError, TypeError, http.client.HTTPException):
        rep.fact("provenance: the statement could not be read, so its project was not compared")
        return
    rep.fact(f"provenance: built from {_plain(built)} {_plain(ref)} at {_plain(commit)} by {_plain(flow)}")
    repo = meta.get("repository")
    said = _repo_name(repo.get("url") if isinstance(repo, dict) else repo)
    made = _repo_name(built)
    if said and made and said != made:
        rep.warn(
            f"provenance does not match: the package names {_plain(said)}, but it was built from "
            f"{_plain(made)} (a renamed repository looks the same)"
        )


def _platform_binaries(meta):
    """The optionalDependencies whose names carry a platform or architecture token, sorted."""
    opt = _dict_at(meta, "optionalDependencies") or {}
    return sorted(k for k in opt if isinstance(k, str) and _PLATFORM_TOKEN.search(k))


def _report_platform_binaries(rep, bins, has_prov):
    shown = ", ".join(_plain(b) for b in bins[:_LISTED])
    more = f", +{len(bins) - _LISTED} more" if len(bins) > _LISTED else ""
    rep.fact(f"prebuilt platform binaries in optionalDependencies ({len(bins)}): {shown}{more}")
    if not has_prov:
        rep.warn(
            f"package ships {len(bins)} platform-specific optionalDependencies binary package(s) "
            f"without npm provenance attestation"
        )


def check_npm_provenance_and_binaries(rep):
    """Report npm registry provenance metadata and platform-specific optionalDependencies."""
    meta = getattr(rep, "npm_meta", None) or {}
    if not isinstance(meta, dict) or not meta:
        return
    has_prov, kind = _npm_provenance(meta)
    if has_prov:
        rep.fact(
            f"provenance: npm registry declares attestation ({kind}; signature bundle not verified here)"
        )
    else:
        rep.fact("provenance: none declared in npm registry metadata")
    bins = _platform_binaries(meta)
    if bins:
        _report_platform_binaries(rep, bins, has_prov)


def check_npm_source(rep):
    """Warn when the version names no source repository: nobody can compare the package with its code."""
    meta = getattr(rep, "npm_meta", None) or {}
    repo = meta.get("repository") if isinstance(meta, dict) else None
    url = repo.get("url") if isinstance(repo, dict) else repo
    if meta and not (isinstance(url, str) and url.strip()):
        rep.warn("no source repository named -- the package cannot be compared with its code")


def check_npm_install_hooks(rep):
    check_npm_source(rep)
    scripts = (getattr(rep, "npm_meta", None) or {}).get("scripts") or {}
    hooks = [h for h in NPM_INSTALL_HOOKS if h in scripts]
    if hooks:
        rep.warn(f"runs install script(s) on install: {', '.join(hooks)} (unless --ignore-scripts)")
    check_npm_provenance_and_binaries(rep)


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


def _osv_base():
    """(OSV base URL, None), or (None, why) when advisories must not be asked from the public host.

    KIT_OSV_API names a mirror and is used whenever it is set. Without it, the public api.osv.dev
    is asked only outside air-gap: KIT_AIRGAP is on, or a registry mirror is named (the signal kit
    passes from `[air_gap]`), and the package name must not leave for a public host.
    """
    mirror = os.environ.get("KIT_OSV_API", "").strip().rstrip("/")
    if mirror:
        return mirror, None
    if os.environ.get("KIT_AIRGAP", "").strip().lower() in ("1", "true", "yes"):
        return None, "air-gap is on and no KIT_OSV_API mirror is named"
    named = [n for n in _MIRRORS if os.environ.get(n, "").strip()]
    if named:
        return None, f"{named[0]} names a registry mirror and no KIT_OSV_API mirror is named"
    return "https://api.osv.dev", None


def _query_osv(tri, base, name, ecosystem, version):
    """The advisory records OSV holds for name@version, or None when OSV gave no usable answer."""
    body = json.dumps({"package": {"name": name, "ecosystem": ecosystem}, "version": version})
    try:
        answer, _ = tri._get_json(
            f"{base}/v1/query", {"Content-Type": "application/json"}, body.encode("utf-8")
        )
    except (OSError, ValueError, http.client.HTTPException):  # unknown, never "none"
        return None
    vulns = answer.get("vulns", []) if isinstance(answer, dict) else None
    if not isinstance(vulns, list):
        return None
    records = [v for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str)]
    if answer.get("next_page_token"):  # OSV split the answer: part of a list is not the list
        return [v for v in records if v["id"].startswith("MAL-")] or None
    return records


def _report_advisories(rep, vulns, name, version):
    """MAL- records are one CRITICAL, the rest one WARNING; an empty answer is a fact."""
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


def check_advisories(rep, tri, ecosystem):
    """Known advisories (OSV) for the version triage resolved; `tri` is triage.py's own module."""
    version = getattr(rep, "npm_ver" if ecosystem == "npm" else "pip_ver", None)
    if not version:
        return  # nothing resolved: triage already reported a CRITICAL for this target
    if ecosystem == "npm":
        check_npm_provenance_source(rep, tri)
    split = tri._split_npm_spec if ecosystem == "npm" else tri._split_pip_spec
    name = split(rep.target)[0]
    base, why = _osv_base()
    if not base:
        rep.notchecked("advisories", f"unknown: OSV not asked, {why}")
        return
    vulns = _query_osv(tri, base, name, ecosystem, version)
    if vulns is None:
        rep.notchecked("advisories", f"unknown: OSV could not be queried for {_plain(version)}",
                       transient=True)
        return
    _report_advisories(rep, vulns, name, version)
