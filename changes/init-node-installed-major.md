### Fixed

- **`kit init` pins the installed Node major when the repository declares none.** It wrote
  `node = "22"` for any project without `.tool-versions`, Volta, `.node-version`, `.nvmrc` or
  `engines.node`, so on Node 26 its own lock step failed at once: "installed 26.14.0 does not
  satisfy 22". It now pins the Node it runs on, and 22 only when no Node is installed. Found by the
  new Node 26 CI job.
