# Hardware-presence approval (Touch ID / Secure Enclave) plan

Status: proposed (blocked on owner review of [ADR-0015](../adr/0015-hardware-presence-approval.md)).

## Goal

Allow a person on macOS to approve a specific, high-impact gated agent action using Touch ID via
the Secure Enclave, without adding a browser/WebAuthn server (ADR-0008), without trusting
terminal-borne answers (ADR-0013), and without adding npm runtime dependencies (ADR-0002).

## Non-goals

- Replacing provider passkeys or CLI logins (owned by providers per ADR-0008).
- Accepting software `0600` keys or terminal prompts as user presence.
- Running Touch ID prompts inside headless CI or on Linux/Windows.
- Approving routine local reads, builds, or tests.

## Phases

Each phase ships in its own pull request. Start the next only after the previous one merges.

### Phase 0: ADR review and scope lock

- [ ] Owner reviews and decides whether to accept `docs/adr/0015-hardware-presence-approval.md`.
- [ ] Confirm the exact opt-in action classes eligible for presence approval (for example:
      `[policy].admin_hosts` writes, selected ADR-0012 leaving-the-box actions).
- [ ] Confirm default TTL (proposed: 60 seconds) and key location outside repo worktrees.

### Phase 1: Pure challenge and verification contract

- [ ] Add `src/hardware-presence.ts` and `src/hardware-presence.test.ts` (zero platform-specific
      code, zero new runtime deps).
- [ ] Canonicalize `{ action, target, cwd, repoId, nonce, expiresAt }` and compute its SHA-256
      digest.
- [ ] Verify signature against a pinned public key, enforce TTL expiry, and track single-use
      nonces so replays fail closed.
- [ ] Reject missing key, malformed signature, mismatched digest, expired timestamp, and replayed
      nonce with explicit refusal reasons.

### Phase 2: Minimal macOS Secure Enclave helper

- [ ] Design and build a minimal signed macOS helper (Swift + `Security.framework` /
      `LocalAuthentication`, outside npm runtime dependencies) with two subcommands:
      `enroll` (creates a `biometryCurrentSet` Secure Enclave key and prints its public key) and
      `approve` (displays the exact normalized action in an OS prompt and signs the challenge).
- [ ] Keep helper installation and the pinned public key outside repo worktrees, and ensure
      `gate-bash` / `gate-env` refuse agent writes to both.
- [ ] Return structured exit codes/JSON for `approved`, `cancelled`, `timeout`, `unavailable`,
      and `error`.

### Phase 3: Opt-in gate integration

- [ ] Wire presence approval behind an explicit opt-in config flag (default off).
- [ ] Keep existing behavior unchanged when disabled or unavailable: fall back to harness `ask`
      (ADR-0010) or `deny`.
- [ ] Record presence-approval attempts and outcomes in the audit log (action hash, nonce id,
      public-key fingerprint, verdict; never raw secrets).
- [ ] Add negative-control tests proving cancel, timeout, unavailable helper, tampered helper,
      replayed nonce, and mismatched command all deny.

### Phase 4: Real macOS verification and docs

- [ ] Run end-to-end tests on macOS arm64 with a real Touch ID key and record results.
- [ ] Document setup, recovery (when Touch ID / biometry set changes or key is lost), and what
      Linux/Windows CI does not verify on macOS.
- [ ] Update `ADR-0015` status and `enforced_by` once accepted and merged.

## Done when

- A gated action cannot execute on a forged, replayed, expired, or mismatched approval.
- A local agent cannot silently trigger approval without an OS biometric prompt showing the
  exact action.
- Non-macOS hosts and disabled configs fail closed without breaking normal workflows.
- `ADR-0008` and `ADR-0013` remain intact.
