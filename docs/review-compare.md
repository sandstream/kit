# Compare external reviews

Run `kit review compare --json < reports.jsonl` in the repository. Omit `--json` for indented JSON.
The command reads up to 1 MiB of UTF-8 JSON Lines. Each line contains one complete review.
Use the [review workflow](../skills/compare-reviews/SKILL.md) to collect the reports.
Replace both example commits with the full lowercase SHA from `git rev-parse HEAD`.

```jsonl
{"schema":"kit-review-input/v1","head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","focus":"design","harness":"tool-a","model":"model-1","inspected":"Login form","limits":["No mobile test"],"findings":[{"file":"src/form.ts","line":9,"pattern":"label","severity":"medium","scenario":"No name for the field","evidence":"The input lacks a label."}]}
{"schema":"kit-review-input/v1","head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","focus":"design","harness":"tool-b","model":"model-2","inspected":"Login form","limits":[],"findings":[]}
```

All fields above are required. Optional report fields `durationMs` and `costUsd` record elapsed milliseconds and cost in US dollars.
Use one focus per run and one report per harness and model pair. Use short identifiers without spaces.
Use repository-relative paths with forward slashes and positive line numbers.
Use letters, digits, underscores and hyphens for rule names. Start with a letter or digit.
Select `low`, `medium`, `high` or `critical` for severity. Omit secrets and personal data.

Kit groups exact file, line and pattern matches. Each report can cite each group once.
`shared` counts groups with multiple sources. `single` counts groups with one source.
Reviewers can disagree on severity and evidence. Source IDs refer to the current output only.
`limited` indicates at least one reported limit. Kit cannot detect absent reports or verify model identity, independence, scope or accuracy.
Kit compares the declared commit with HEAD. It does not check local edits or validate the contents of cited files.
A zero exit code means the comparison ran. Findings remain unverified. The command cannot approve changes or issue a receipt.
Invalid records, mixed scopes by focus name and stale commits abort the comparison.
