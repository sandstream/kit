### Added

- **The AI dev servers row covers the local-model harness defaults.** `kit check` now warns when
  Jan (1337), the llama.cpp server (9931, its documented `--port` default) or AnythingLLM (3001)
  listens beyond loopback, and port 8888 is labelled *Jupyter / Unsloth Studio*, since it is also
  Unsloth Studio's default. Each port cites the vendor's page in `src/check-ai-devservers.ts`.
  Open WebUI's 3000 and 8080 stay out: they are too generic to name a tool by port alone, and
  adding them is the owner's decision. Found by the kit-research note on local-model harnesses.
