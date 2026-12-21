### Fixed

- `gate-bash` reads the command literal that inline interpreter code hands to a process call and gates it as a command: `python3 -c "import os; os.system('…')"`, `subprocess.run([...])`, `node -e "…execSync('…')"`, `perl -e "system('…')"`, `ruby -e`, `php -r`, and a program fed to `python3 -` or `node` by a here-document or here-string. A force push to `main`, `gh auth token` or `rm -rf /` written that way passed before. A command that is not a literal (a variable, an f-string, a concatenation) is not read and still passes, as a declared limit.
