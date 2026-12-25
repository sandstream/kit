"""A skill that documents starting a coding agent with its approvals off.

kit-research `bmad-7-3-vs-kit`: `gate-bash` refuses such a command when the agent types it, and not
when a script or a harness file from the skill runs it. The owner chose a warning, since an evaluation
in a throwaway container has a reason to. The flags are kept in step with src/nested-agent-bypass.ts,
long forms only: `-y` and `-f` mean other things in the same line of prose.

Declared limits: a command split over lines, a flag held in a variable, an agent not listed.
"""

import re

_AGENTS = {
    "claude": r"--dangerously-skip-permissions|--permission-mode[=\s\"',]+bypassPermissions",
    "codex": r"--dangerously-bypass-approvals-and-sandbox|--yolo|--approve-for-me|--not-so-yolo|"
             r"(?:-a|--ask-for-approval)[=\s\"',]+never",
    "gemini": r"--yolo|--approval-mode[=\s\"',]+yolo",
    "qwen": r"--yolo|--approval-mode[=\s\"',]+yolo",
    "cursor-agent": r"--force|--yolo",
    "copilot": r"--allow-all-tools|--allow-all|--yolo",
    "kiro-cli": r"--trust-all-tools",
    "droid": r"--skip-permissions-unsafe",
    "opencode": r"--auto|--yolo|--dangerously-skip-permissions",
    "grok": r"--always-approve|--yolo|--dangerously-skip-permissions",
}
_LAUNCH = [(agent, re.compile(r"(?<![\w./-])" + re.escape(agent) + r"[\"']?[\s,][^\n|;&]{0,300}?(?<![\w-])("
                              + flags + r")(?![\w-])", re.I)) for agent, flags in _AGENTS.items()]
_FORBIDS = re.compile(r"\b(?:never|do not|don.?t|must not|should not|avoid|refuse|without|instead of)\b", re.I)


def judge(rep, where, text):
    """One warning per file, with the first line and how many there are."""
    hits = []
    for n, line in enumerate(text.splitlines(), 1):
        for agent, pattern in _LAUNCH:
            m = pattern.search(line)
            if m and not _FORBIDS.search(line[:m.start(1)]):
                hits.append((n, agent, m.group(1)))
                break
    if not hits:
        return
    n, agent, flag = hits[0]
    more = f" (and {len(hits) - 1} more line(s))" if len(hits) > 1 else ""
    rep.warn(f"{where}:{n}: documents starting {agent} with its approvals off ({flag}){more}; "
             "read what it runs and where")
