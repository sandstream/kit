### Added

- **`gate-bash` refuses Linux host tampering, as it refuses the Windows and macOS rows.** A
  honeypot bot's playbook passed with exit 0 in 16 of 18 shapes. Now refused, with the same
  ask-the-person reply: a system service stopped, disabled or masked (`systemctl stop|disable|mask`,
  `service <unit> stop`, any system unit), `ufw disable`, `chattr +i`, a write to `/etc/cron*`,
  `/etc/init.d`, `/etc/rc*.d`, `/etc/rc.local` or `/etc/systemd/system`, and a system binary
  replaced under `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin`. Scratch copies, `systemctl --user`,
  `/usr/local/bin` and read-only queries pass. Found by kit-research
  `weak-password-honeypot-xorddos-vs-kit` (decision-sweep-2026-12-04 item 1.7).
