### Security

- `kit proof overview` now reads trusted computers from your own `~/.kit/proof-trusted-keys.json`. It read them from the shared folder before, where anyone who could publish could also add their own key. A list left in the folder is not used, and the overview says so.
