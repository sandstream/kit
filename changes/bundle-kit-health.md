### Added

- `kit mod`: kit's Claude Code mod, kit-health, now ships in kit's npm package (`plugins/`) at kit's
  own version, so the mod and the kit commands it runs cannot drift apart. `kit mod install` installs
  it from the installed kit and replaces `kit-health@kit-health` from the mod's old repository.
  `kit upgrade --self` runs `kit mod update`, which refreshes an installed mod and never installs one
  unasked. Restart Claude Code after either.
