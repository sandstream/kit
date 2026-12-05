### Added

- **`gate-bash` refuses cloud deletions and `terraform apply|destroy -auto-approve` as commands that
  cannot be undone.** `aws s3 rb`, `aws s3 rm --recursive`, `aws ec2 terminate-instances`,
  `aws iam delete-user`, `aws cloudtrail stop-logging`, `aws kms schedule-key-deletion`,
  `aws cloudformation delete-stack`, `sam delete`, and terraform with `-auto-approve` all passed with
  exit 0; now the refusal asks the person to run them, as for `git push --force`. Reads, dry runs and
  `terraform apply` without `-auto-approve` still pass. `gcloud` and `az` are not covered yet. Found by
  kit-research `attack-detection-rules-catalog-vs-kit` (D1) and `ncsc-se-ai-assisted-attacks-vs-kit`.
