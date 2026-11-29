"""Signs that a repository or a skill is a copy of another, for triage.py (`kit triage repo`),
skill_name.py and skill_scan.py (`kit triage skill`).

kit-research `trojanpony-fake-improved-skills-vs-kit`: 413 of the 487 repositories that carried the
TrojanPony malware were GitHub forks of popular skills, renamed `<skill>-improved` and the like,
with bought stars. `kit triage repo` fetched `fork` and `parent` and never read them, so a fork
four months old with 567 stars scored 100/100, the same as its upstream; `ponytail-improved` beside
an installed `ponytail` got no finding.

  - A fork is a warning that names its parent (and the network's `source` when it differs).
  - A second warning marks the forks most worth a look (kit's report has no "high" tier between a
    warning and a critical, so a high signal is one more warning, 12 more points off):
      * the fork's name is the parent's (or source's) name plus a copy suffix (below);
      * a different owner forked it less than FORK_NEW_DAYS days ago. TrojanPony's copies were
        about four months old when they were found, so the window is 180 days, not 30;
      * the fork has more stars than its parent.
  - A repository or skill whose name is a known skill's name plus a copy suffix is a warning.
    Known names, read locally: the skill folders Claude Code and Codex load (`.claude/skills`,
    `.agents/skills`, `.codex/skills` in the working directory; `~/.claude/skills`,
    `~/.agents/skills` and `$CODEX_HOME/skills`), the skill's own frontmatter `name` (a folder
    `ponytail-improved` holding `name: ponytail`), and the other skills of a pack being triaged.
    kit ships no list of popular skill names: one would go stale faster than kit releases.
No extra API call (the repository response already holds `fork`, `parent` and `source`), no model,
stdlib only (ADR-0001, ADR-0002).
"""

import os
import re

FORK_NEW_DAYS = 180
SUFFIX = re.compile(r"^(?P<base>.+?)[-_.](?P<suffix>improved|enhanced|fixed|plus|pro|v\d+)$", re.IGNORECASE)


def copied_base(name, known):
    """(base, suffix) when `name` is a name in `known` plus a copy suffix (`-improved`, `-pro`,
    `-plus`, `-fixed`, `-enhanced`, `-v2`; `_` and `.` count as `-`), case-insensitively; else None."""
    m = SUFFIX.match(name or "")
    if not m:
        return None
    lower = {k.lower(): k for k in known if k}
    base = m.group("base").lower()
    return (lower[base], m.group("suffix")) if base in lower else None


def _dirs(base):
    try:
        return [n for n in os.listdir(base) if os.path.isfile(os.path.join(base, n, "SKILL.md"))]
    except OSError:
        return []


def installed_skills(cwd=None, home=None):
    """{skill folder name: where it is installed} for the skill folders Claude Code and Codex load."""
    cwd, home = cwd or os.getcwd(), home or os.path.expanduser("~")
    codex = os.environ.get("CODEX_HOME") or os.path.join(home, ".codex")
    places = [] if os.path.realpath(cwd) == os.path.realpath(home) else [
        (os.path.join(cwd, *rel.split("/")), rel) for rel in (".claude/skills", ".agents/skills", ".codex/skills")]
    places += [(os.path.join(home, ".claude", "skills"), "~/.claude/skills"),
               (os.path.join(home, ".agents", "skills"), "~/.agents/skills"),
               (os.path.join(codex, "skills"), "$CODEX_HOME/skills")]
    out = {}
    for path, shown in places:
        for name in _dirs(path):
            out.setdefault(name, f"installed in {shown}")
    return out


def name_warnings(names, known):
    """A warning for each name in `names` that is a `known` name (a dict: name -> where it comes
    from) plus a copy suffix. The name itself is never its own original."""
    out = []
    for name in dict.fromkeys(n for n in names if n):
        hit = copied_base(name, [k for k in known if k.lower() != name.lower()])
        if hit:
            base, suffix = hit
            out.append(f"`{name}` is the name of `{base}` ({known[base]}) plus `-{suffix}` -- copies of popular "
                       "skills are published under such names; install the original unless you mean this copy")
    return out


def _young_other_owner(data, pname, days_since):
    owner = str((data.get("owner") or {}).get("login") or "")
    created = days_since(data.get("created_at"))
    other = bool(owner and pname) and owner.lower() != pname.split("/")[0].lower()
    return created if other and created is not None and created < FORK_NEW_DAYS else None


def _fork_warnings(data, name, days_since):
    parent, source = data.get("parent") or {}, data.get("source") or {}
    out = []
    hit = copied_base(name, [str(p.get("full_name") or "").split("/")[-1] for p in (parent, source)])
    if hit:
        out.append(f"the fork's name `{name}` is its parent's `{hit[0]}` plus `-{hit[1]}`, the shape of copied "
                   "'improved' skills")
    created = _young_other_owner(data, str(parent.get("full_name") or ""), days_since)
    if created is not None:
        out.append(f"forked by another owner {created} days ago")
    stars, pstars = data.get("stargazers_count") or 0, parent.get("stargazers_count")
    if isinstance(pstars, int) and stars > pstars:
        out.append(f"the fork has more stars ({stars}) than its parent ({pstars})")
    return out


def judge_repo(rep, data, days_since, known=None):
    """Warnings from the repository response `triage_repo` already fetched."""
    name = str(data.get("name") or str(data.get("full_name") or "").split("/")[-1])
    if data.get("fork"):
        pname = str((data.get("parent") or {}).get("full_name") or "") or "a parent the API did not name"
        sname = str((data.get("source") or {}).get("full_name") or "")
        also = f", network source {sname}" if sname and sname != pname else ""
        rep.warn(f"fork of {pname}{also} -- install from the parent unless you mean this copy; a fork's "
                 "stars, README and releases are its own")
        high = _fork_warnings(data, name, days_since)
        if high:
            rep.warn("fork worth a closer look: " + "; ".join(high))
    for message in name_warnings([name], installed_skills() if known is None else known):
        rep.warn(f"repo {message}")


def judge_pack(rep, folders):
    """Warn on a skill folder of a pack that is another folder's name plus a copy suffix."""
    known = {f: "another skill in this pack" for f in folders}
    for message in name_warnings(folders, known):
        rep.warn(f"skill {message}")
