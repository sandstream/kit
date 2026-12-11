### Security

- **`gate-bash` refuses start-up and schedule entries an agent installs.** A Windows Run or RunOnce
  value (`reg add`, `New-ItemProperty`, `Set-ItemProperty`, HKCU or HKLM), a scheduled task
  (`schtasks /create`, `Register-ScheduledTask`), a user crontab (`crontab <file>`, `crontab -` from a
  pipe, `crontab -e`) and a macOS launch agent (a write into `Library/LaunchAgents` or
  `LaunchDaemons`, `launchctl load|bootstrap` of a plist from elsewhere) passed with exit 0 while a
  write to `/etc/crontab` was refused. They are refused as `installs persistence`, with a next step
  the agent can take: propose the job to the person. `crontab -l`, `schtasks /query`, `reg query`
  and `launchctl list` pass (kit-research O3).
