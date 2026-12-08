### Fixed

- **The client exposure check now finds `KEY` followed by a suffix, such as `NEXT_PUBLIC_OPENAI_KEY_PROD`.**
  The name pattern ended in `_KEY\b`, and `_` is a word character, so a name with `_KEY_PROD` or
  `_KEY_LIVE` passed as harmless. `KEY` now matches as a whole underscore-delimited segment anywhere
  in the name. `KEYBOARD` and `HOTKEY` still do not match, and publishable, anon and site keys with
  a suffix stay public by convention. Found in the kit-research note on LLM key theft through
  client bundles.
