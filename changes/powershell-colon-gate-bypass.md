### Fixed

- `gate-bash` now parses PowerShell inline colon-syntax flags (`-Command:<payload>`, `-c:<payload>`, `-EncodedCommand:<base64>`, `-ec:<base64>`, and `/` variants on `pwsh` and `powershell`) and `.InvokeScript('...')` payloads inside `src/install-gate-shells.ts`, closing a Windows shell gate bypass.
