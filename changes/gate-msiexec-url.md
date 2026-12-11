### Security

- **`gate-bash` refuses `msiexec` installing a package straight from a URL.** `msiexec /i https://…`
  downloads the package and runs it in one command, like `curl … | sh`, and passed with exit 0. It
  is now the fetch-then-run chain's refusal (`release binary: … is fetched and run by msiexec, which
  downloads it itself`; run `kit triage release <url>` first), in any switch order (`/i`, `/package`,
  `/fa`, `-i`, with or without `/qn` or `/quiet`) and through `Start-Process msiexec -ArgumentList`
  and cmd's `start msiexec`. A local package and `msiexec /x {GUID}` pass as before
  (kit-research O1).
