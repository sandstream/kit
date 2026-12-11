### Added

- **`kit scope --ai-share` reports the share of a branch's added lines from commits that declare an
  AI co-author.** It counts lines added by non-merge commits whose `Co-Authored-By:` trailer names
  a known AI tool (Claude, Copilot, Cursor, Aider, Codex, Gemini, Devin), listed with the source of
  each name in one data file, `src/ai-coauthors.json`. The number is labelled "lower bound: only
  commits that declare a co-author": a pasted model answer or a disabled trailer leaves no trace,
  and a trailer is a claim, not proof. A person's first name (Claude, Jules, Devin) does not match;
  a tool's address or model wording does. `--json` adds an `aiShare` object. Git only, no model.
