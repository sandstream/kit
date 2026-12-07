"""Image ledger for skill triage: the container images a skill can pull, and how each is pinned.

Read from three places in the skill directory, as text only (nothing is pulled or run):
  - `image:` lines in compose files (docker-compose*.yml, compose*.yml, and .yaml);
  - `docker run|pull|create` arguments in its scripts, best effort;
  - image references in its lock and manifest files (`registry/name:tag`, `name@sha256:...`).

Each reference is digest-pinned, tag only, `latest` or no tag, or a variable (`${...}`). A tag
can be moved by whoever publishes the image; `latest` or no tag takes whatever is newest on each
pull. When the repository that holds the skill signs images in the same namespace with
`cosign sign`, and the skill neither verifies nor pins them by digest, one line says so.

kit-research `cybedefend-vs-kit`: a skill pulled tag-only images whose digests its publisher
signs, and `kit triage skill` read none of it. Deterministic and offline (ADR-0001). Loaded by
path from skill_scan.py; kit installs and byte-verifies it as it does triage.py (src/triage.ts).
"""

import os
import re

FILE_LIMIT = 1_000_000  # bytes; the same limit skill_scan.py reads files with
LINE_CAP = 4096  # characters; a longer compose line is not read, and is named in a warning
REF_CAP = 512  # characters; no real image reference is longer
REPO_DEPTH = 6  # directory levels above the skill searched for the repository root (`.git`)

_COMPOSE = re.compile(r"^(?:docker-)?compose[\w.-]*\.ya?ml$", re.I)
_SCRIPT_EXT = (".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py")
# A file named as a lock or manifest of images. Package managers' lock files are left out: their
# `name@version` entries are packages, not images.
_LOCKISH = re.compile(r"(?:^|[._-])(?:lock|manifest|images?)(?:[._-]|$)", re.I)
_PACKAGE_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                  "bun.lock", "bun.lockb", "cargo.lock", "poetry.lock", "pipfile.lock", "uv.lock",
                  "gemfile.lock", "composer.lock", "go.sum", "pdm.lock", "mix.lock", "pubspec.lock",
                  "podfile.lock", "flake.lock", "deno.lock", "package.resolved", "packages.lock.json"}

_DIGEST = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
# `[registry[:port]/]path/name[:tag][@sha256:<hex>]`, lower-case path as the OCI spec requires.
_REF = re.compile(r"(?:[a-z0-9][a-z0-9.-]*(?::\d+)?/)?[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*"
                  r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-fA-F]{64})?")
# In a lock file, only a token that names a path with a tag, or carries a digest, counts.
_LOCK_REF = re.compile(r"(?:[a-z0-9][a-z0-9.-]*(?::\d+)?/)+[a-z0-9][a-z0-9._-]*"
                       r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(?:@sha256:[0-9a-fA-F]{64})?"
                       r"|@sha256:[0-9a-fA-F]{64})"
                       r"|[a-z0-9][a-z0-9._-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-fA-F]{64}")
_LOCK_SPLIT = re.compile(r"[\s|,;\"'`=()\[\]{}<>]+")
# A `${NAME}`, `${NAME:-default}` or `$NAME` in a reference; replaced by a word before matching.
_VAR = re.compile(r"\$\{[^{}\x00-\x1f\x7f-\x9f]{1,256}\}|\$[A-Za-z_][A-Za-z0-9_]{0,63}")
_NAMESPACE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::\d+)?(?:/[a-z0-9][a-z0-9._-]*)+")
_DOCKER = re.compile(r"\bdocker\s+(?:container\s+|image\s+)?(run|pull|create)\b(.*)")
# `docker run` options that take a value in the next word. A flag not listed takes none.
_VALUE_OPTS = set("""-e --env --env-file -v --volume -p --publish --name --network --net -w --workdir
--entrypoint -u --user --tmpfs --mount --platform -l --label --label-file --add-host --cpus -m --memory
-h --hostname --restart --pull --gpus --device --cap-add --cap-drop --security-opt --ulimit
--log-driver --log-opt --shm-size --ipc --pid --dns --group-add --cidfile --runtime --stop-signal
--memory-swap --cpu-shares -c --cpuset-cpus --volumes-from --link --expose --health-cmd --userns
--uts --cgroupns --storage-opt --sysctl --mac-address --ip --ip6 --network-alias -a --attach
--detach-keys --isolation --stop-timeout --annotation""".split())
_COSIGN_SIGN = re.compile(r"\bcosign\s+sign\b(?!-)(.*)")
_COSIGN_VERIFY = re.compile(r"\bcosign\s+verify")

KINDS = ("digest-pinned", "tag only", "latest or no tag", "variable")
SHOWN = 5  # references named in one warning


def _is_ref(word):
    """True for an image reference, or one with `${...}` or `$NAME` parts. Anything else a skill
    writes after `image:` or `docker run` is dropped, never printed: it reaches kit and the agent."""
    if not word or len(word) > REF_CAP:
        return False
    return bool(_REF.fullmatch(word) or ("$" in word and _REF.fullmatch(_VAR.sub("x", word))))


def _shown(value):
    """A value from the skill's files as one printable line, capped: docker_label's cleaner after
    every non-printable character (C1 controls, bidi marks) is made a space."""
    text = "".join(c if c.isprintable() else " " for c in str(value))
    return _sibling("docker_label.py")._clean(text)


def _sibling(name):
    """A script from this one's own directory, loaded by path (see triage.py's _sibling)."""
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    spec = importlib.util.spec_from_file_location("kit_" + name[:-3], path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def classify(ref):
    """One of KINDS for an image reference."""
    if "$" in ref or "{{" in ref:
        return "variable"
    if _DIGEST.search(ref):
        return "digest-pinned"
    last = ref.rsplit("/", 1)[-1]
    if ":" not in last or last.rsplit(":", 1)[1] == "latest":
        return "latest or no tag"
    return "tag only"


def _normal(ref):
    """`registry/path` of a reference, without tag or digest; a Docker Hub name gets `docker.io/`."""
    path = ref.split("@", 1)[0]
    head, _, last = path.rpartition("/")
    path = f"{head}/{last.split(':', 1)[0]}" if head else last.split(":", 1)[0]
    first = path.split("/", 1)[0]
    if "/" not in path or not ("." in first or ":" in first or first == "localhost"):
        path = "docker.io/" + (path if "/" in path else "library/" + path)
    return path


def _read(full):
    try:
        if os.path.islink(full) or os.path.getsize(full) > FILE_LIMIT:
            return None
        with open(full, "r", encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def _unquote(word):
    return word.strip().strip(",;").strip("\"'`").strip()


def _compose_value(line):
    """The value of an `image:` line, read with string methods only: a pattern with adjacent
    whitespace quantifiers was quadratic on a long line of spaces."""
    if len(line) > LINE_CAP:
        return None
    s = line.lstrip()
    if s.startswith("-"):
        s = s[1:].lstrip()
    if not s.startswith("image"):
        return None
    rest = s[5:].lstrip()
    if not rest.startswith(":"):
        return None
    value = rest[1:].replace("\t", " ").split(" #", 1)[0]
    return _unquote(value)


_TOO_LONG = "too long"  # what _compose_refs yields for a line over LINE_CAP


def _compose_refs(text):
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > LINE_CAP:
            yield n, _TOO_LONG
            continue
        ref = _compose_value(line)
        if _is_ref(ref):
            yield n, ref


def _docker_image(rest):
    """The image a `docker run|pull|create` line names: its first operand, or None."""
    words = re.split(r"[\s,]+", rest.replace("'", " ' ").replace('"', ' " '))
    skip = False
    for raw in words:
        word = _unquote(raw).strip("[]")
        if not word:
            continue
        if skip:
            skip = False
            continue
        if word.startswith("-"):
            skip = "=" not in word and word in _VALUE_OPTS
            continue
        return word if _is_ref(word) else None
    return None


def _script_refs(text):
    for n, line in enumerate(text.splitlines(), 1):
        for m in _DOCKER.finditer(line):
            ref = _docker_image(m.group(2))
            if ref:
                yield n, ref


def _lock_refs(text):
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "//")):
            continue
        for word in _LOCK_SPLIT.split(line):
            if len(word) <= REF_CAP and "://" not in word and _LOCK_REF.fullmatch(word):
                yield n, word


def _is_lockish(name):
    low = name.lower()
    return low not in _PACKAGE_LOCKS and bool(_LOCKISH.search(low)) and not low.endswith(_SCRIPT_EXT + (".md",))


def _walk(top):
    for root, dirs, files in os.walk(top):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules"))
        for name in sorted(files):
            yield os.path.join(root, name), name


def collect(skill_dir):
    """([(rel, line, ref)], verified, ["rel:line"]): every image reference in the skill directory,
    whether any of its scripts runs `cosign verify`, and the compose lines too long to read."""
    refs, verified, long_lines = [], False, []
    for full, name in _walk(skill_dir):
        rel = os.path.relpath(full, skill_dir).replace(os.sep, "/")
        if _COMPOSE.match(name):
            reader = _compose_refs
        elif name.endswith(_SCRIPT_EXT):
            reader = _script_refs
        elif _is_lockish(name):
            reader = _lock_refs
        else:
            continue
        text = _read(full)
        if text is None:
            continue
        if reader is _script_refs and _COSIGN_VERIFY.search(text):
            verified = True
        for n, ref in reader(text):
            if ref is _TOO_LONG:
                long_lines.append(f"{rel}:{n}")
            else:
                refs.append((rel, n, ref))
    return refs, verified, long_lines


def _repo_root(skill_dir):
    """The nearest directory at or above the skill that holds `.git`, or None."""
    current = os.path.realpath(skill_dir)
    for _ in range(REPO_DEPTH + 1):
        if os.path.exists(os.path.join(current, ".git")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent
    return None


def signed_namespaces(skill_dir):
    """{namespace: workflow file} for each `cosign sign` in the workflows of the skill directory
    and of the repository that holds it. The namespace is the reference up to its last `/` before
    any `${...}` expression, so `ghcr.io/acme/acme-${{ matrix.name }}@${d}` signs `ghcr.io/acme`."""
    out = {}
    roots = [skill_dir] + [r for r in [_repo_root(skill_dir)] if r]
    for root in roots:
        wf = os.path.join(root, ".github", "workflows")
        if not os.path.isdir(wf):
            continue
        for full, name in _walk(wf):
            text = _read(full) if name.endswith((".yml", ".yaml")) else None
            for m in _COSIGN_SIGN.finditer(text or ""):
                ns = _sign_namespace(m.group(1))
                if ns:
                    out.setdefault(ns, os.path.relpath(full, root).replace(os.sep, "/"))
    return out


def _sign_namespace(rest):
    for raw in rest.split():
        word = _unquote(raw)
        if not word or word.startswith("-"):
            continue
        prefix = word.split("$", 1)[0].split("@", 1)[0]
        if "/" not in prefix:
            return None
        ns = _normal(prefix.rsplit("/", 1)[0] + "/x").rsplit("/", 1)[0]
        return ns if _NAMESPACE.fullmatch(ns) else None
    return None


def judge(rep, skill_dir, label=""):
    """Add the ledger to the report: one fact with the counts, one warning for `latest` or no tag,
    one for tag only (each scored as one warning, as one unpinned package runner is), and one fact
    when the repository signs what the skill pulls unverified."""
    refs, verified, long_lines = collect(skill_dir)
    if long_lines:
        # No legitimate compose file has such a line; padding could hide an image behind it.
        more = f" and {len(long_lines) - SHOWN} more" if len(long_lines) > SHOWN else ""
        rep.warn(f"{label}{len(long_lines)} compose line(s) over {LINE_CAP} characters not read: "
                 f"{', '.join(_shown(at) for at in long_lines[:SHOWN])}{more}")
    if not refs:
        return
    unique = {}
    for rel, n, ref in refs:
        unique.setdefault(ref, f"{rel}:{n}")
    groups = {k: [] for k in KINDS}
    for ref, at in unique.items():
        groups[classify(ref)].append(f"{_shown(at)}: {_shown(ref)}")
    counts = ", ".join(f"{len(groups[k])} {k}" for k in KINDS)
    rep.fact(f"{label}image ledger: {len(unique)} image reference(s): {counts}")
    for kind, what in (("latest or no tag", "on `latest` or no tag: each pull takes whatever is newest"),
                       ("tag only", "pinned by tag only: the publisher can move a tag to other content")):
        hits = groups[kind]
        if hits:
            more = f" and {len(hits) - SHOWN} more" if len(hits) > SHOWN else ""
            rep.warn(f"{label}{len(hits)} image(s) {what} ({'; '.join(hits[:SHOWN])}{more}). "
                     "Pin each by digest (`name:tag@sha256:...`)")
    _signed_not_verified(rep, skill_dir, unique, verified, label)


def _signed_not_verified(rep, skill_dir, unique, verified, label):
    if verified:
        return
    signed = signed_namespaces(skill_dir)
    for ns, workflow in sorted(signed.items()):
        loose = [r for r in unique if classify(r) != "digest-pinned" and "$" not in r.split("/", 1)[0]
                 and _normal(r).startswith(ns + "/")]
        if loose:
            rep.fact(f"{label}signed at publish, not verified at pull: {_shown(workflow)} signs images in {_shown(ns)} "
                     f"with `cosign sign`, and the skill pulls {len(loose)} of them by tag with no "
                     "`cosign verify` in its scripts")
