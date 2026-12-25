### Fixed

- The model review in the agent review gate names the model that answered. When a safety classifier
  moves the request to an earlier model, the Claude Code CLI still reports success, and the review
  comment named only the model that was asked for. It now lists the models the CLI says it called,
  and says so when the CLI names none.
