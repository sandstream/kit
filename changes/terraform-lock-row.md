### Added

- **`kit check` warns when a Terraform root module has no committed `.terraform.lock.hcl`.** A
  folder whose `.tf` files configure a provider (or a `backend` or `cloud` block) without a committed
  provider lock resolves providers afresh on every `terraform init`. The new `Terraform provider lock`
  row names each such folder and says whether the lock is missing or only not committed. Child
  modules under `modules/` and `.terraform/` caches are not counted. Found in kit-research
  `hashicorp-ci-bots-hcp-terraform-incident-vs-kit`.
