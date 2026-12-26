### Added

- **An agent no longer makes a long-lived cloud key or hands out administrator rights.** `gate-bash`
  refuses `aws iam create-access-key` and `create-user`, `gcloud iam service-accounts keys create`,
  `az ad sp create-for-rbac`, and a grant of `AdministratorAccess`, `roles/owner` or `Owner`, also when
  the role is in a variable. Reads and narrower roles pass (ADR-0012 class 5).
- **`[policy].admin_hosts` names your administrative web services.** An agent's write to one, such as
  `curl -X DELETE https://api.stripe.com/…`, asks a person, and is refused where nobody can answer.
  Nothing changes for a project that does not set it.
