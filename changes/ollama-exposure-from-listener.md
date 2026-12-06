### Fixed

- **The `kit check` Ollama row decides exposure from the listening socket.** Ollama bound to a
  LAN address said *skip: could not determine exposure*, and Ollama on `0.0.0.0:11434` with no
  `ollama` on PATH (in a container, or a desktop app) said *skip: not installed*: the listener was
  never looked at. The row now reads port 11434 from the listener table first. A wildcard or
  routable bind warns (medium), as the Remote API and AI dev servers rows do, and names the
  address; a loopback-only listener passes. Whether the CLI is installed only words the row when
  nothing listens. Found by the kit-research note on local-model harnesses.
