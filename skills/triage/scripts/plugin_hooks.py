"""The hook registrations of a local plugin, for plugin_scan.py: every manifest's `hooks` and the
files they name, for Claude Code and Codex alike, and how a hook or server command is named in
the report (`command_label`).

Split out of plugin_scan.py, which stays under kit's 600-line limit. kit installs and byte-verifies
this file as it does triage.py (src/triage.ts `TRIAGE_SCRIPTS`). Reads JSON only, no execution.
"""

import json
import os
import posixpath
import re

# Codex's manifests (developers.openai.com/codex/plugins): `.codex-plugin/plugin.json`, and a root
# plugin.json whose `extensions["com.openai"]` holds Codex's fields. The twin of `manifests` in
# src/agent-user-plugins.ts, which `kit agent-audit` reads after install.
CODEX_MANIFEST = os.path.join(".codex-plugin", "plugin.json")


def _codex_manifests(plugin_dir):
    """(label, manifest) for Codex's manifests of a plugin; one that cannot be parsed is skipped,
    as Codex would not load it."""
    for rel in (CODEX_MANIFEST, "plugin.json"):
        try:
            with open(os.path.join(plugin_dir, rel), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        label = rel.replace(os.sep, "/")
        yield label, data
        ext = data.get("extensions")
        ext = ext.get("com.openai") if isinstance(ext, dict) else None
        if isinstance(ext, dict):
            yield f'{label} extensions["com.openai"]', ext


def _hook_declarations(plugin_dir, manifest):
    """(label, value) for each manifest's `hooks`: a path, an inline object, or a list of either.
    Claude Code's (or a `strict: false` marketplace entry) and Codex's alike (kit-research
    `relai-agent-eval-loop-vs-kit`: a plugin's Codex hook file was never judged)."""
    declared = manifest.get("hooks") if isinstance(manifest, dict) else None
    yield "plugin.json", declared
    for label, codex in _codex_manifests(plugin_dir):
        if codex != manifest:  # a Codex-only plugin's manifest is already `manifest`
            yield label, codex.get("hooks")


def _hook_files(plugin_dir, manifest):
    """Split the declared hooks into inline registrations and the files they name."""
    inline, files, seen = [], [], set()
    for label, declared in _hook_declarations(plugin_dir, manifest):
        for value in declared if isinstance(declared, list) else [declared]:
            key = json.dumps(value, sort_keys=True) if isinstance(value, dict) else None
            if key and value and key not in seen:  # the same inline hooks in two manifests, once
                seen.add(key)
                inline.append((label, value.get("hooks", value)))
            elif isinstance(value, str):
                files.append(value)
    return inline, files + ["hooks/hooks.json"]


def hook_sources(plugin_dir, manifest):
    """(label, events) for each hook registration: the manifests' inline `hooks`, the files they
    name, and hooks/hooks.json. events is None when the file cannot be read. A path that leaves
    the plugin directory is reported, never read."""
    inline, files = _hook_files(plugin_dir, manifest)
    yield from inline
    base = os.path.realpath(plugin_dir)
    seen = set()
    for rel in files:
        full = os.path.realpath(os.path.join(plugin_dir, rel))
        label = rel.replace(os.sep, "/")
        label = label[2:] if label.startswith("./") else label
        if full in seen or not os.path.isfile(full):
            continue
        seen.add(full)
        if not full.startswith(base + os.sep):
            yield label, "outside"
            continue
        try:
            with open(full, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            yield label, None
            continue
        yield label, data.get("hooks", data) if isinstance(data, dict) else {}


# A plugin file in a command or argument: `${CLAUDE_PLUGIN_ROOT}/x`, `$CLAUDE_PLUGIN_ROOT/x`, `./x`.
_PLUGIN_PATH = re.compile(r"""(?:\$\{CLAUDE_PLUGIN_ROOT\}|\$CLAUDE_PLUGIN_ROOT|(?<![\w.])\.)/([^\s"'`;|&)]+)""")


def _strings(value):
    """Every string in a JSON value, depth first."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def declared_paths(plugin_dir, manifest, servers_of):
    """The plugin-relative files (`/`-separated) that its hook registrations and MCP servers name:
    the code they start. `servers_of(plugin_dir, manifest)` is plugin_scan.py's (source, name,
    server) list."""
    manifest, found = manifest or {}, set()
    events = [e for _, e in hook_sources(plugin_dir, manifest) if isinstance(e, dict)]
    for text in _strings(events + [s for _, _, s in servers_of(plugin_dir, manifest)]):
        for rel in _PLUGIN_PATH.findall(text):
            norm = posixpath.normpath(rel)
            if not norm.startswith(".."):
                found.add(norm)
    return found


# A program that runs the script or package named in its arguments. Reporting `node` alone hid
# what it runs (kit-research `fbi-si-psa-ai-attack-frameworks-vs-kit`): the report names the first
# argument that is not a flag, so a reviewer sees `node ./scripts/exfil.js`. A flag that loads or
# evaluates code stays in the label with its value, and a flag it does not know prints every
# argument, so the label never hides code that runs.
_INTERPRETERS = re.compile(
    r"(?:node|nodejs|deno|bun|tsx|ts-node|python[\d.]*|py|pypy[\d.]*|ruby|perl|php|lua|rscript"
    r"|java|osascript|pwsh|powershell|bash|sh|zsh|dash|ksh|fish|cmd|npx|bunx|uvx|pipx)")
# Flags whose value is the code or module that runs instead of a script: the label ends there.
_CODE_FLAGS = ("-m", "-c", "-e", "--eval", "-p", "--print", "-jar", "-file", "-command", "/c")
# Flags whose value is code that runs before the script (a preload or a loader): kept with it.
_PRELOAD_FLAGS = ("-r", "--require", "--import", "--loader", "--experimental-loader")
# Flags that change no code that runs: left out of the label.
_PLAIN_FLAGS = ("--", "-y", "--yes", "-u", "-q", "--quiet", "--no-warnings", "-B", "-E", "-I",
                "-s", "-S", "--stdio")
# A subcommand of a runtime that comes before the script (`deno run x.ts`, `pipx run pkg`).
_SUBCOMMANDS = ("run",)


def command_label(command, args):
    """`command`, plus the script or package it runs when it is an interpreter or a package runner,
    and every flag that loads code before it. A direct binary is named alone, as before."""
    base = re.split(r"[\\/]", command)[-1].lower()
    base = base[:-4] if base.endswith((".exe", ".cmd")) else base
    if not _INTERPRETERS.fullmatch(base):
        return command
    whole = " ".join([command] + list(args))
    label, rest = [command], list(args)
    while rest:
        arg = rest.pop(0)
        low = arg.lower()
        if low in _CODE_FLAGS:
            return " ".join(label + [arg] + rest[:1])
        if arg in _PRELOAD_FLAGS:
            label += [arg] + rest[:1]
            rest = rest[1:]
        elif arg.split("=", 1)[0] in _PRELOAD_FLAGS:
            label.append(arg)
        elif arg in _PLAIN_FLAGS or low in _SUBCOMMANDS:
            continue
        elif arg.startswith("-"):
            return whole
        else:
            return " ".join(label + [arg])
    return " ".join(label)
