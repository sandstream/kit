---
id: ADR-0015
title: Hardware-bound user presence may approve a gated agent action without weakening ADR-0013
status: proposed
owner: gates
---

# ADR-0015: hardware-bound user presence may approve a gated agent action

## Status

Proposed. This ADR gates nothing until the owner accepts it.

## Context

- **ADR-0008** keeps service passkeys and WebAuthn out of kit's local approval flow because kit has
  no browser-facing approval server. That decision remains unchanged for service logins.
- **ADR-0010** lets a gate return `ask` through the agent harness; an unanswerable ask is a deny.
- **ADR-0013** rules that an answer arriving through a terminal, a pseudo-terminal, the agent's
  stream, or a local port is not a person's answer, because a local agent process may be able to
  write or simulate it.

Some actions leave the machine or change privileged state (ADR-0012). On macOS, a person already
has a hardware-backed biometric presence factor (Touch ID via the Secure Enclave) that a local
agent cannot forge, even without a browser or WebAuthn server.

## Decision (proposed)

Kit may accept a **hardware-presence signature** as a valid human approval for a single gated agent
action, in addition to harness-borne `ask` (ADR-0010), only when all of the following hold:

1. **Hardware-backed, biometry-protected key.** The signing key is generated inside a hardware
   security module that enforces user presence (on macOS: Secure Enclave with biometric access
   control, `biometryCurrentSet`). A software key file (`0600`) is never accepted as presence proof.
2. **Exact action-bound challenge.** Kit computes a canonical challenge over:
   - exact action class and normalized command or target,
   - working directory / repository identity,
   - random single-use nonce,
   - short expiration timestamp (TTL, proposed default 60 seconds).
   A signature is invalid if any field differs, if it expired, or if the nonce was already used.
3. **Out-of-band OS presentation.** The text shown to the person at the biometric prompt comes from
   kit's trusted helper and is rendered by the operating system dialog, never solely by the
   terminal or the agent's message stream.
4. **Pinned helper and public key.** The verifier checks the signature against the owner's pinned
   hardware public key, stored separately from agent-writable repo files. A missing, modified, or
   unsigned helper is a deny.
5. **Fail-closed fallback.** On hosts without the hardware backend (Linux, Windows, CI, headless
   macOS) or when the user cancels or the prompt times out, the gate falls back to harness `ask`
   (if supported) or **deny**. It never falls back to a terminal prompt or a software key.
6. **Audited provenance.** Each accepted or refused presence check writes an audit event naming
   the action hash, nonce id, public-key fingerprint, and outcome.

## What this does not change

- **ADR-0008** stays accepted and unchanged: kit does not create, store, or request service
  passkeys, and does not add a browser/WebAuthn approval server.
- **ADR-0013** stays accepted and unchanged: terminal-borne, stream-borne, and local-port answers
  remain invalid as human approval.
- **ADR-0001** and **ADR-0002** stay unchanged: no LLM call and no new npm runtime dependencies
  (the macOS helper is an optional native binary or external signed command, not an npm dep).

## Main risks

- **Prompt fatigue / misleading text:** If a prompt hides the real command or triggers too often,
  the owner will tap Touch ID reflexively. Mitigation: show the normalized command/target verbatim
  and restrict presence approvals to high-impact, opt-in actions (never routine reads or builds).
- **Helper tampering:** An agent with write access to the helper binary or pinned key could replace
  what is shown or trusted. Mitigation: keep the helper and pinned public key outside repo
  worktrees, protected by OS ownership/permissions and code signing, and refuse writes through
  `gate-bash`/`gate-env`.
- **Platform asymmetry:** macOS arm64 has Secure Enclave; Linux CI cannot run Touch ID.
  Mitigation: contract tests run everywhere; real Secure Enclave tests are documented as macOS-only.

## Acceptance criteria (before moving to accepted)

- Owner approves this ADR and confirms the initial action classes that may request presence proof.
- Canonical challenge/verification contract and negative controls pass on Linux, Windows, and macOS.
- Real macOS arm64 verification demonstrates cancel, timeout, expired challenge, replayed nonce,
  mismatched command, and software-key rejection all fail closed.
