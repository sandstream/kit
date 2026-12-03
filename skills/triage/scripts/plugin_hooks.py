"""The hook registrations of a local plugin, for plugin_scan.py: every manifest's `hooks` and the
files they name, for Claude Code and Codex alike.

Split out of plugin_scan.py, which stays under kit's 600-line limit. kit installs and byte-verifies
this file as it does triage.py (src/triage.ts `TRIAGE_SCRIPTS`). Reads JSON only, no execution.
"""

import json
import os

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
