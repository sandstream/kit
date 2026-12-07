### Security

- **The exception files that silence a scan are now protected paths, so a new waiver needs a person
  to merge.** `audit-exceptions.json`, `guarddog-exceptions.json`, `.trivyignore.yaml` and
  `.checkov.yaml` join the `github` class, `.gitleaksignore` and `.gitleaks.toml` join `secrets`,
  and `.kit-allowlist.json` and `.kit-approvals.jsonl` join `permissions`. Before, a pull request
  could add an entry to one of these files and pass the very check the entry silenced. Projects
  without their own `.github/kit-protected-paths.json` get the same rules from the shipped
  defaults. Found in kit-research `envy-ast-misra-deviation-records-vs-kit`, which measured 6 of 9
  exception files as unprotected.
