### Changed

- **ADR-0013 is accepted: an answer through a terminal is not a person's answer.** The same now holds
  for an answer sent to a local port or web page, since any process in the agent's session can send
  one. Nothing changes in kit's behaviour yet; the pull requests that enforce it come after.
