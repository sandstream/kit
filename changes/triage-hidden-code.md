### Security

- `kit triage skill` and plugin triage fail a file that decodes a string (base64, inflate, character codes) and runs the result, in JavaScript, TypeScript, Python, PowerShell and shell command lines. Nobody can read what such a file runs. The fake skills of the LeaderboardCoup campaign had this shape and passed at 100/100. In a Markdown file it is a warning.
- `kit triage skill` warns of a skill that ships its own `node_modules`.
