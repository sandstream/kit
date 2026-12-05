### Fixed

- **`kit triage model <folder>` fails a model folder that holds a pickle file.** A folder, the form
  `hf download` and a hub clone leave, was classified by the folder's own name: one holding
  `pytorch_model.bin` reported `unknown` and exited 0, while the same file on its own failed. kit
  now walks the folder (at most 10,000 files and 8 levels, `.git` skipped, symlinked folders named
  and not entered) and classifies every file with the extension sets a single file uses. Any
  `.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl` or other pickle-family file is a high-confidence finding
  and fails the folder; a walk that stops at a limit fails closed. Found by the kit-research note
  on local-model harnesses.
