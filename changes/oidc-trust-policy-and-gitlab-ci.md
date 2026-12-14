### Added

- **OIDC trust-policy and GitLab CI OIDC/static-key checks.** Audit Terraform and CloudFormation `AssumeRoleWithWebIdentity` policies for missing or wildcard `:sub` claims and flag static cloud keys and pipeline-wide `default: id_tokens:` in `.gitlab-ci.yml`.
