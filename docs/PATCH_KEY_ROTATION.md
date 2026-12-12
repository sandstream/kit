# Review key exposure after a patch

A dependency scan can identify a package and a version. It cannot prove that the package ran or read a credential.
If an attacker has access, contain the incident and revoke exposed credentials immediately.
Use a clean system for replacements. Obtain approval from the credential owner before you change credentials or deployments.

## Declare each copy

Use a distinct label for each service, replica, CI job or local consumer.
Put only names in the consumer list. Use the same labels on each host that pulls from the vault.

```toml
[env.prod.secrets.keys.APP_CLIENT_SECRET]
source = "vault"
vault_path = "secret/prod/api"
vault_field = "client_secret"
consumers = ["server:api-1", "server:api-2", "cloud:worker", "ci:deploy"]
```

The prefixes are `local:`, `server:`, `cloud:` and `ci:`.
Kit also includes required and build-time keys from Vercel deployment declarations.
A label identifies a consumer. It grants no access. Never put a credential or connection string in a label.
Include unmanaged copies in the inventory before you sign. Kit cannot discover all hosts, jobs or copies made outside kit.

## Open the review

1. Run `kit check --category security` before the patch.
2. Run `kit secrets rollout` to list reviews for the current project on this device.
3. If necessary, run `kit secrets rollout start` to open a review manually.

Kit opens a manual task in its pending action ledger for structured package findings.
A second scan of the same findings reuses the open task. A clean scan leaves it open.
Read-only scans and `[memory] track_findings = false` skip automatic creation.
Use a persistent device for the review. An ephemeral runner can lose its local ledger.
A separate checkout or a different device can have a different ledger.
A manual task closure in the general ledger supplies no evidence of rotation.

## Replace and distribute keys

Use a separate working directory for each environment when you run `kit secrets incident`.
Kit indexes snapshots by backend within a working directory.
If you reuse a snapshot across environments, two unchanged values can appear to show a rotation.
Take the baseline and verify it in the same directory and environment.

1. Check deployment records, process logs and access logs for the affected versions. Record any uncertainty.
2. List all credentials the process could reach, including tokens that grant access to more credentials.
3. Use `kit secrets incident BACKEND --env ENV` for the store baseline and the provider instructions.
4. Replace compromised credentials at the issuer. Update each store and deployment after containment.
5. For a supported platform, use `kit secrets propagate KEY --stdin --to TARGET` with its exact project and environment options.
6. Restart or redeploy every service that reads the vault. Rebuild consumers that read a value at build time.
7. Test a real operation on each updated service. Check that the issuer rejects the previous credential.
8. Check sessions, refresh tokens and other credentials that the old key could issue.
9. Use `kit secrets incident BACKEND --verify --env ENV` to compare stored values. A changed value alone proves no service accepted it.

The propagation targets are Vercel, GitHub, Fly, Cloudflare, Railway, AWS SSM and Supabase.
Select the target explicitly. Fly and Railway can expose values in process arguments. Use a provider's secure input path where required.
A failure can leave some targets updated. Retry only failed targets with the same replacement.
Do not rotate again just to retry delivery.

For production, activate the production environment with `kit env switch prod` first.
The service needs production read authorization. The environment flag alone grants no access.
For a shared vault, configure the service supervisor to start the application with a command like this one.

```sh
kit run --env prod --inject --consumer server:api-1 -- node server.js
```

Kit selects the active environment's declared keys for this label at each start.
It drops other declared keys from the inherited environment. Unrelated environment variables can still reach the child.
Use a restricted service identity. A filter cannot isolate an untrusted process.
Kit stops before launch for unknown consumers and missing selected keys.
Existing processes need a restart. Kit does not connect to servers or schedule deployments.

## Record the result

Replace `ID` with the task ID. Keep the report outside version control.
The JSON template contains metadata only. Never add secret values.

```sh
kit secrets rollout plan ID --json > review.json
kit secrets rollout verify ID --path review.json
```

Fill in the report from the actual checks. Keep the plan identifier and every row in the same order.

- Set `execution` to `confirmed`, `ruled-out` or `unknown`.
- Set `exposure` to `possible`, `unknown` or `ruled-out`. Confirm `scopeReviewed` only after you check all copies.
- If exposure remains possible or unknown, confirm `sourceChanged`, `oldRejected` and `issuedTokensChecked` for each key.
- Confirm `newAccepted` separately for every consumer. Declare missing consumers and export the plan again.
- To rule out exposure, establish execution status first. For malware, also rule out execution.

Run the verification again. Kit lists outstanding checks.
For a complete report, review the evidence and run the displayed `kit policy approve` command as a trusted operator.
The operator needs a trusted signing identity. The approval covers the case, inventory and report.
Then run `kit secrets rollout close ID --path review.json` before the approval expires.

Kit verifies the signed operator report offline. The operator tests the live systems.
The review cannot rotate keys or contact providers. Existing write commands retain their own approval and policy checks.
