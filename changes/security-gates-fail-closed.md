### Security

- **Closed four fail-open gaps in PreToolUse gates, exec-broker scope checks, and keystore policy enforcement.** `kit gate-egress` now denies named git remotes when no verified `.kit-profile.sig` scope is present, `kit gate-env`/`gate-fs`/`gate-limits` now deny malformed non-JSON hook payloads (matching `gate-bash` and `gate-egress`) and `gate-fs` records `session_id` on off-scope denials, `checkScopeNeeds` now enforces `checkFsWriteRealpath` against symlink escapes, and `policyRequiresHardware` now fails closed (`true`) when a present `.kit-policy.toml` fails to parse.
