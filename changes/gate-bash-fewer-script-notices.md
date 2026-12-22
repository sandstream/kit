### Changed

- `gate-bash` reads more of a script file, so it warns about fewer of them (593 instead of 913 of 1536 real scripts). It reads each value of a variable in a long script, `$(command -v git || true)`, and a script named by `D=$(dirname "$0"); . "$D/x.sh"`. A force push behind such a variable got only a notice before and is now refused. No notice is given for a file renamed beside itself, for a copy whose target has only known values, or for `source` of an absent file outside the project when nothing before it can have made it.

### Fixed

- `gate-bash` no longer refuses `[[ -n "$a" && "$a" == x ]]` or `(( $n < 3 ))` as a command that a variable holds, or a function that only prints its arguments because another function runs its own.
- `gate-bash` no longer refuses a search of a process's environment that prints nothing (`tr '\0' '\n' < /proc/7/environ | grep -q TOKEN`, `head -c1 /proc/7/environ >/dev/null`).
- `gate-bash` now refuses these force pushes, which passed: a loop variable copied before it runs (`for c in …; do x="$c"; $x; done`), a function call in backticks or behind an empty `$(…)`, `f(){ $1 push --force; }; f git`, and `f(){ nohup "$@" & }`.
- `gate-bash` now refuses `echo "$(< /proc/1/environ)"`, which prints the environment.
