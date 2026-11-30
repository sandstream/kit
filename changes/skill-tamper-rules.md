### Added

- **`kit triage skill` fails a script that tampers with a security control, and warns on one
  that starts a program elevated or hidden.** kit-research `trojanpony-fake-improved-skills-vs-kit`
  measured copied skills whose install step starts a bundled `.exe` "elevated and hidden", and a
  script with `Add-MpPreference -ExclusionPath $env:TEMP`: neither added a finding. The script
  rules that read a skill's, a pack's and a plugin's scripts and hook commands
  (`skills/triage/scripts/script_rules.py`) now fail Defender exclusions and disabling
  (`Add-MpPreference -Exclusion*`, `Set-MpPreference -Disable*`), stopping a Defender service,
  a `Windows Defender` policy written with `reg add`, the firewall turned off (`netsh advfirewall
  … state off`, `Set-NetFirewallProfile -Enabled False`), `spctl --master-disable` and
  `setenforce 0`. Read-only queries and controls turned back on pass. A launch through
  `Start-Process -Verb RunAs`, `-WindowStyle Hidden`, `runas`, a `runas` ShellExecute verb, or a
  Node or Python call that starts a bundled `.exe` hidden or detached is a warning. Line rules,
  deterministic, stdlib only.
