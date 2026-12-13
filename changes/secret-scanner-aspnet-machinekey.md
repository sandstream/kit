### Added

- **`redactSecrets` / `findSecrets` detect ASP.NET machine keys and ADO.NET passwords.** They now
  find and redact `<machineKey>` hex keys (`validationKey` / `decryptionKey`) and semicolon-delimited
  ADO.NET connection-string passwords (`Password=` / `Pwd=`).
