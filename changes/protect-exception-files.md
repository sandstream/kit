### Security

- **The exception files that silence a scan, and the code that reads them, are now protected
  paths, so a new waiver needs a person to merge.** `audit-exceptions.json`,
  `guarddog-exceptions.json`, `.trivyignore.yaml`, `.trivyignore`, `trivy.yaml`, `trivy.yml` and
  `.checkov.yaml` join the `github` class with `src/audit-exceptions.ts`,
  `src/guarddog-exceptions.ts` and `scripts/npm-audit-gate.mjs`. `.gitleaksignore`,
  `.gitleaks.toml` and `src/check-security.ts` join `secrets`. `.kit-allowlist.json`,
  `.kit-approvals.jsonl`, the org trust anchor `.kit-policy.signers`, the signed policy
  `.kit-policy.toml` and `.kit-policy.sig`, and `src/security-policy.ts` join `permissions`.
  Before, a pull request could add an entry to one of these files, or widen what an entry covers,
  and pass the very check the entry silenced. Projects without their own
  `.github/kit-protected-paths.json` get the same rules from the shipped defaults. The gating
  Trivy step in `security.yml` now names `.trivyignore.yaml`, as the Docker build already did, so
  it no longer falls back to a default ignore file. Found in kit-research
  `envy-ast-misra-deviation-records-vs-kit`, which measured 6 of 9 exception files as unprotected.
