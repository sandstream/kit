### Fixed

- **`kit triage instructions` reads Open Factory Spec prompt files, and `complete` means every
  recognised file was read.** Under a folder that holds `factory.yaml`, the scan now reads
  `worker.md`, `automation.md`, `scorer.md` and `stages/*.md`; a fixture factory went from 1 of 6
  prompt files read to 6 of 6. A harness rule folder kit recognises but does not read
  (`presentNotRead`, for example `.gemini/commands`) now makes the scan incomplete
  (`complete: false`, exit 1) instead of a dim note beside `complete: true`. Found in kit-research
  `open-factory-spec-vs-kit`.
