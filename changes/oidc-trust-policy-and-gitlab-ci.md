---
type: minor
---
Add OIDC trust-policy checks for Terraform and CloudFormation (`runOidcTrustAudit`, flagging missing or wildcard `:sub` claims on `AssumeRoleWithWebIdentity`) and GitLab CI parity in `ci-audit` (`auditGitLabOidc`, flagging static AWS/GCP/Azure keys and pipeline-wide `default: id_tokens:`).
