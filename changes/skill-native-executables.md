### Added

- **`kit triage skill` and `kit agent-audit` name native executables in a skill or plugin.**
  kit-research `trojanpony-fake-improved-skills-vs-kit` measured copied "improved" skills that
  ship a renamed Windows updater and a side-loaded DLL beside `SKILL.md`: triage printed
  `TRIAGE PASSED` at 88/100 with the warning a font gets, and `agent-audit` said nothing. Each file
  whose first bytes are a PE (`MZ` and `PE\0\0` at e_lfanew), ELF or Mach-O header (a Java class
  file, which also starts `cafebabe`, is told apart) is now named with its format. In
  `kit triage skill` (a skill, a pack, a plugin or a marketplace) it is a warning and the verdict
  becomes `TRIAGE INCOMPLETE`, never a pass. Fonts, images and archives keep the plain
  `not scanned` warning, so a font bundle such as `anthropics/skills`' still passes.
  `kit agent-audit` adds a `native executables in <skill or plugin>` warning for installed skills
  in Claude Code's, Codex's and `~/.agents` skill folders (project and user) and for enabled
  user-level Claude Code and Codex plugins. Only the first 4 KB of each file is read; nothing runs.
