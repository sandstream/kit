### Security

- **`kit gate-bash` reads nested command text to its end, or refuses it.** The text inside `$(…)`,
  backticks, `<(…)`, `sh -c '…'`, `eval '…'`, `<<< '…'`, `cmd /c`, PowerShell and `irm … | iex` was
  read only up to a length (400 to 4,000 characters), a count (64) or a depth (3), and past it the
  gate passed the command without saying so. The readers now take the whole text in one pass, also a
  body that holds parentheses. A command that nests carriers more than eight deep, or so often that
  the nested text grows far past the command, is refused as unreadable. Several inputs that kept the
  gate busy past a hook's timeout are now decided in seconds. Long commit messages, API bodies and
  data-only here-documents still pass.
