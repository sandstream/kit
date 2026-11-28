# Bind a deployment observation

Supply a local SARIF report, a deployment receipt, and the independently obtained SHA-256 of the
exact receipt bytes.

```text
kit ingest sarif report.sarif --deployment-receipt receipt.json --deployment-receipt-sha256 RECEIPT_SHA256 --json
```

Replace `RECEIPT_SHA256` with the 64-character lowercase hexadecimal digest of the reviewed receipt.
Obtain the digest through a trusted source independent of the repository and the report.
The operator or approved collection policy sets the expected context. The collector records the
observed context and report digest.

Use a JSON receipt with these fields.

- `schema` is `kit-deployment-observation/v1`.
- `expected` contains the expected context.
- `observation` contains the observed context, `observedAt`, and `reportSha256`.
- `expiresAt` limits when Kit can accept the receipt.

Both contexts contain `provider`, `account`, `project`, `artifact`, `scanner`, `scope`, and `host`.
Use `git:` followed by a full 40- or 64-character hexadecimal commit ID for a Git artifact.
Use `oci:sha256:` followed by a 64-character hexadecimal digest for an OCI artifact.
The `scanner` object has `name` and `version`. The `scope` object has `id`, `sha256`, and a
positive integer `count` for the items in scope. The `host` object has `platform` and `arch`.
Use `linux`, `darwin`, or `win32` for the platform and `x64` or `arm64` for the architecture.
Use canonical UTC timestamps such as `2026-11-28T12:00:00.000Z` for `observedAt` and `expiresAt`.
Set `reportSha256` to the SHA-256 of the exact SARIF report bytes.

Kit checks the receipt digest, the exact contexts, the report digest, and the observation time.
Use self-contained SARIF 2.1.0. Every run must record the expected scanner name and version,
successful execution, and its results array. A report with incomplete coverage cannot bind a
deployment observation.

A matching receipt gives `deploymentEvidence.status` the value `bound` in JSON. This records an
observation for the specified artifact, account, scope, and time. The current account state remains
unverified. A refused binding gives status `unverified`, preserves readable findings, and exits 1.
A report-only import reports status `unverified` with reason `no-independent-binding` in JSON.
The command reads local files without account credentials, cloud requests, or writes.
