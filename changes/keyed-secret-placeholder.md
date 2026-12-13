### Fixed

- **A keyed secret whose value is a word in angle brackets or between ellipses is a placeholder,
  not a credential.** `SECRET_KEY = '...literal...'` in a detection playbook's SKILL.md failed
  `kit check` CRITICAL ("rotate the credential"), and so did `api_key: '<your key>'`, while a
  `url-credentials` password of `<password>` was already read as a placeholder. A value with digits
  or symbols inside the marks is still a finding. Found in kit-research
  `visa-vulnerability-agentic-harness-vs-kit`.
