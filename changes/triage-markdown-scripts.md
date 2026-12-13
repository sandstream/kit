### Fixed

- **`kit triage skill` reads a script shipped as Markdown with the script rules.** Every fenced block of a `*.<script-ext>.md` file (`x.mjs.md`, `x.py.md`, `x.sh.md`), and a fenced block right under a line that says to save it ("save the code below as …") or "… and run it", is line-scanned as the script it is: pipe-to-shell, unpinned package runners, uploads and the tamper rules. The same code scored 100/100 as `check.mjs.md` and 64/100 with three warnings as `check.mjs` (kit-research `100x-engineer-skill-vs-kit`). Other fenced blocks in Markdown are still read as prose.
