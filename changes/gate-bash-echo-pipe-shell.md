### Fixed

- **`gate-bash` reads a literal piped into a shell as a command.** `echo '<cmd>' | bash`, `printf '<cmd>\n' | sh` and `echo '<cmd>' | xargs -0 sh -c` passed where `bash <<< '<cmd>'` was refused; the piped `echo`/`printf` text now goes through every check a here-string's operand does (kit-research `owasp-personal-agents-adversa-deny-wrap-vs-kit`).
