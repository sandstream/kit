### Fixed

- Use one local TCP listener snapshot for Ollama, Remote API and AI development server checks. Report a non-loopback listener even when the same port also listens on loopback.
