"""Observe reasoned Semgrep sources before the scan and verify them after it."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


MAX_SOURCE_BYTES = 1_000_000
MAX_OBSERVED_BYTES = 16 * MAX_SOURCE_BYTES
VERIFIER = Path(__file__).resolve().with_name("verify-semgrep-gate-reasons.mjs")
SAFE_OPEN = all(hasattr(os, key) for key in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"))
DIRECTORY = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
REGULAR = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)


def identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_source(path):
    """Read a bounded regular file under the current root without following links."""
    if not isinstance(path, str) or any(part in ("", ".", "..") for part in path.split("/")):
        return None
    components = path.split("/")
    try:
        with ExitStack() as opened:
            parent = os.open(".", DIRECTORY)
            opened.callback(os.close, parent)
            for part in components[:-1]:
                parent = os.open(part, DIRECTORY, dir_fd=parent)
                opened.callback(os.close, parent)
            fd = os.open(components[-1], REGULAR, dir_fd=parent)
            with os.fdopen(fd, "rb") as source:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_SOURCE_BYTES:
                    return None
                data = source.read(MAX_SOURCE_BYTES + 1)
                after = os.stat(components[-1], dir_fd=parent, follow_symlinks=False)
                if len(data) != before.st_size or identity(after) != identity(before):
                    return None
                return identity(before), data
    except (OSError, ValueError):
        return None


def observe_sources(env):
    """Only sources with a tracked mark can supply a reviewable reason."""
    if not SAFE_OPEN:
        return {}
    try:
        grep = subprocess.run(
            ["git", "grep", "--threads=2", "-z", "-l", "-F", "-e", "nosemgrep:", "--", "."],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if grep.returncode != 0 or not grep.stdout.endswith(b"\0"):
        return {}
    sources = {}
    remaining = MAX_OBSERVED_BYTES
    for raw in grep.stdout[:-1].split(b"\0"):
        path = os.fsdecode(raw)
        observed = read_source(path)
        if observed is None:
            continue
        remaining -= len(observed[1])
        if remaining < 0:
            break
        sources[path] = observed
    return sources


def snapshot_candidates(results, observed, directory):
    paths = {
        row.get("path") for row in results
        if isinstance(row, dict) and isinstance(row.get("path"), str)
    }
    saved = {}
    for path in sorted(paths & observed.keys()):
        original = observed[path]
        if read_source(path) != original:
            continue
        target = directory / str(len(saved))
        target.write_bytes(original[1])
        saved[path] = str(target)
    return saved


def confirmed_marks(native, results, observed, env, private, sarif):
    """A failed reason check leaves every corresponding scanner result active."""
    try:
        directory = Path(private)
        saved = snapshot_candidates(results, observed, directory)
        if not saved:
            return {}
        manifest = directory / "sources.json"
        manifest.write_text(json.dumps(saved), encoding="utf-8")
        verifier_env = env.copy()
        verifier_env.pop("NODE_OPTIONS", None)
        verifier_env.pop("NODE_PATH", None)
        verifier_env["SEMGREP_SEND_METRICS"] = "off"
        verifier_env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
        checked = subprocess.run(
            ["node", str(VERIFIER), sarif, str(manifest)],
            input=native, env=verifier_env, capture_output=True, text=True, timeout=120,
        )
        if checked.returncode != 0:
            raise ValueError("the compiled reason verifier failed")
        marks = json.loads(checked.stdout)
        return {mark.pop("index"): mark for mark in marks}
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print(f"Semgrep could not verify false-positive reasons: {error}", file=sys.stderr)
        return {}
