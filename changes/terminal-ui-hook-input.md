### Security

- **kit's gates now read the hook events of Grok Build's terminal UI.** That surface, which the
  Cursor docs now cover, loads the hooks kit writes to `.cursor/hooks.json` and
  `.claude/settings.json`, but sends the command in `toolInput` instead of `tool_input`. Every gate
  found nothing to check there and allowed the call. The Cursor entry also gets a 120-second timeout,
  because the terminal UI stops a hook after 5 seconds by default. Run `kit agent-config` once to add
  the timeout to an existing project. The terminal UI runs project hooks only after you trust the
  folder with `/hooks-trust`.
