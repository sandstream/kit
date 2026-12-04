### Fixed

- **Plugin rows in `kit check` and `kit agent-audit` say what kit knows.** Measured in kit's own
  repository on 2026-12-04:
  - A generic "name, then value" match (`keyed-secret`, `kv-secret`, `url-query-token`) in a
    plugin file was a critical failure. It is now a medium warning that says such a value is often
    a documentation or test example. A known token shape (`sk_live_`, `ghp_`, `AKIA`, ...) stays
    critical, and a user's own skill keeps the failure. 318 critical rows became warnings.
  - Instruction findings in a plugin's markdown said "loaded into every agent session on this
    machine". They now say an agent reads the file when it uses the plugin. Files that are loaded
    every session, such as `CLAUDE.md`, keep the old text.
  - A ZWNJ or ZWJ between two letters of a script that needs joiners (the Indic scripts, Sinhala,
    Arabic, Syriac, Myanmar, Khmer, Mongolian, Tibetan) is no longer `zero-width-char`. The xcode
    plugin's Telugu, Kannada, Oriya, Malayalam and Bengali style guides gave 40 such findings. A
    joiner between Latin letters, at a word edge or next to another script is still a finding.

  With the project-level plugin fix, `kit check` in kit's own repository went from 324 failures and
  256 warnings to 1 and 65.
