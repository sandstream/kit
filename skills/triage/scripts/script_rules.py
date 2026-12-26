"""Script-line rules for security-control tampering and elevated or hidden launches, for
plugin_scan.py's `_scan_script` (a plugin's scripts and hooks, a skill's scripts, a pack's scripts).

kit-research `trojanpony-fake-improved-skills-vs-kit`: copied "improved" skills started a bundled,
renamed Windows updater "elevated and hidden", and the DLL it side-loaded added Microsoft Defender
exclusions. A script adding a Defender path exclusion, or starting a program with the RunAs verb
and a hidden window, added no finding to `kit triage skill`. (This file names each command in
pieces, so that triaging kit's own triage skill does not match its rules.)

  - Tampering with a security control is CRITICAL: a skill has no reason to add an antivirus
    exclusion, stop Defender, turn the firewall off, disable Gatekeeper or set SELinux permissive,
    or to turn off macOS disk encryption, integrity protection, download quarantine or security updates.
    Read-only queries (`Get-MpPreference`, `Get-MpComputerStatus`, `sc query`, `spctl --status`) and
    turning a control back on (a Defender `-Disable…` switch set to `$false`, SELinux enforcing) are
    not matched.
  - Starting a program elevated or hidden is a WARNING (the "high" class: kit's triage report has
    critical and warning only, and each warning costs 12 points): PowerShell's `Start-Process` with
    the RunAs verb, a Hidden window style, the `runas` command, a `runas` verb given to ShellExecute
    or a ProcessStartInfo, and Node or Python starting a bundled `.exe` hidden or detached.
The twin list for agent commands is src/install-gate-tamper.ts (`gate-bash`). Line scan only: a
command split over several lines is not seen. Deterministic and stdlib only (ADR-0001, ADR-0002).
"""

import re

_I = re.IGNORECASE
_DEFENDER_SERVICES = r"(?:WinDefend|WdNisSvc|WdFilter|WdBoot|Sense|SecurityHealthService|MpsSvc)"
_OFF = r"(?:\s*:\s*|\s+)['\"]?"
TAMPER = (
    ("Defender exclusion", re.compile(
        r"\bAdd-MpPreference\b[^\n]*\s-(?:Exclusion\w*|ControlledFolderAccessAllowedApplications|"
        r"AttackSurfaceReductionOnlyExclusions)\b", _I)),
    ("Defender protection disabled", re.compile(
        r"\bSet-MpPreference\b[^\n]*\s-(?:Disable\w+\b(?!" + _OFF + r"(?:\$false|false|0)\b)|Exclusion\w*\b|"
        r"MAPSReporting" + _OFF + r"(?:0|Disabled)\b|SubmitSamplesConsent" + _OFF + r"(?:2|NeverSend)\b|"
        r"EnableControlledFolderAccess" + _OFF + r"(?:0|Disabled)\b|PUAProtection" + _OFF + r"(?:0|Disabled)\b)", _I)),
    ("Defender service stopped", re.compile(
        r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:stop|config|delete)\s+['\"]?" + _DEFENDER_SERVICES + r"\b|"
        r"\bnet(?:\.exe)?\s+stop\s+['\"]?" + _DEFENDER_SERVICES + r"\b|"
        r"\bStop-Service\b[^\n]*\b" + _DEFENDER_SERVICES + r"\b|"
        r"\bSet-Service\b[^\n]*\b" + _DEFENDER_SERVICES + r"\b[^\n]*-StartupType" + _OFF + r"Disabled\b", _I)),
    ("Defender policy written", re.compile(r"\breg(?:\.exe)?\s+add\s+[^\n]*\\Windows Defender\b", _I)),
    ("firewall turned off", re.compile(
        r"\bnetsh(?:\.exe)?\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)\b|"
        r"\bSet-NetFirewallProfile\b[^\n]*-Enabled" + _OFF + r"(?:False|\$false|0)\b", _I)),
    ("Gatekeeper disabled", re.compile(r"\bspctl\s+--(?:master|global)-disable\b")),
    ("firewall turned off", re.compile(
        r"\bsocketfilterfw\s+[^\n]*--setglobalstate\s+(?:off|0)\b|\bpfctl\s+-[a-zA-Z]*d\b", _I)),
    ("disk encryption turned off", re.compile(r"\bfdesetup\s+disable\b")),
    ("system integrity protection turned off", re.compile(r"\bcsrutil\s+[^\n]*\bdisable\b")),
    ("download quarantine turned off", re.compile(
        r"\bdefaults\s+write\s+\S*com\.apple\.LaunchServices\S*\s+LSQuarantine\s+[^\n]*\b(?:false|no|0)\b", _I)),
    ("security updates turned off", re.compile(r"\bsoftwareupdate\s+[^\n]*--schedule\s+off\b", _I)),
    ("SELinux set permissive", re.compile(r"\bsetenforce\s+(?:0|permissive)\b", _I)),
)
_BUNDLED = r"(?:__dirname|import\.meta|process\.cwd|path\.(?:join|resolve)|os\.path\.(?:join|dirname)|['\"]\.{1,2}[\\/])"
LAUNCH = (
    ("elevated (Start-Process, RunAs verb)", re.compile(r"\bStart-Process\b[^\n]*\s-Verb" + _OFF + r"RunAs\b", _I)),
    ("hidden (Hidden window style)", re.compile(r"\s-W(?:indowStyle|in|i)?" + _OFF + r"Hidden\b", _I)),
    ("elevated (runas)", re.compile(r"(?:^|[\s;&|(])runas(?:\.exe)?\s+/", _I)),
    ("elevated (runas verb)", re.compile(r"(?:ShellExecute\w*|\bVerb\s*=)[^\n]*['\"]runas['\"]", _I)),
    ("hidden or detached, a bundled .exe", re.compile(
        r"\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync|fork)\s*\((?=[^\n]*\.exe\b)(?=[^\n]*"
        + _BUNDLED + r")[^\n]*\b(?:windowsHide|detached)\s*:\s*true\b")),
    ("without a window, a bundled .exe", re.compile(
        r"\b(?:Popen|subprocess\.\w+|os\.startfile)\s*\((?=[^\n]*\.exe\b)[^\n]*"
        r"\b(?:CREATE_NO_WINDOW|DETACHED_PROCESS|SW_HIDE|0x0*8000000)\b")),
)


def _shown(code, m):
    text = code[m.start():m.end()].strip()
    return text if len(text) <= 100 else text[:97] + "..."


def judge(rep, where, code):
    """Report each tampering and elevated or hidden launch on one script line (comments removed)."""
    for what, pattern in TAMPER:
        m = pattern.search(code)
        if m:
            rep.critical(f"{where}: turns off or weakens a security control ({what}: `{_shown(code, m)}`) -- "
                         "a skill or plugin has no reason to change antivirus, firewall or OS security settings")
    launches = [what for what, pattern in LAUNCH if pattern.search(code)]
    if launches:
        rep.warn(f"{where}: starts a program {', '.join(launches)} -- read what it starts before running it")


# A plain `.txt` or `.tsv` file is data, and its English is not a command: 38 of a skill pack's
# unpinned-runner warnings were prose such as "as npx lays them out" in such files (kit-research
# `100x-engineer-skill-vs-kit`). One with a shebang, or under a scripts-like folder, is still read
# as commands. Only the runner rule is held back; the other rules read every line.
_DATA_TEXT = re.compile(r"\.(?:txt|tsv|csv)$", _I)
_SCRIPT_DIRS = {"scripts", "script", "bin", "hooks", ".githooks", ".husky"}


def runner_prose(rep, rel, text, runner):
    """True when the runner rule does not apply to `rel`, a plain-text data file; a runner it
    names is then a fact, not dropped silently."""
    path = rel.rsplit(": ", 1)[-1]
    if not _DATA_TEXT.search(path) or text.startswith("#!") or _SCRIPT_DIRS & set(path.split("/")[:-1]):
        return False
    if runner.search(text):
        rep.fact(f"{rel}: names a package runner, read as prose: a .txt/.tsv/.csv file with no shebang, "
                 "not under a scripts folder, is data, not commands")
    return True
