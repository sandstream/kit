### Security

- **`gate-bash` refuses commands that turn off or weaken a security control.** kit-research
  `trojanpony-fake-improved-skills-vs-kit` measured `Add-MpPreference -ExclusionPath` and
  `Set-MpPreference -DisableRealtimeMonitoring $true` passing the gate with exit 0, bare and inside
  `powershell -Command`. The gate now refuses Microsoft Defender exclusions and disabling, a
  stopped or disabled Defender service, a `Windows Defender` policy written with `reg add`, the
  firewall turned off (`netsh advfirewall … state off`, `Set-NetFirewallProfile -Enabled False`),
  `spctl --master-disable` and `setenforce 0`, through `sudo`, `sh -c`, `cmd /c`, PowerShell
  `-Command` and `-EncodedCommand`, `eval`, `iex` and `$(…)`. Read-only queries
  (`Get-MpPreference`, `Get-MpComputerStatus`, `sc query`) and text that only mentions a command
  pass. There is no agent-side allow; the refusal asks the person to run it.
