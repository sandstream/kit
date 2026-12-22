---
id: ADR-0011
title: Files and secrets may live in the repo as ciphertext per recipient, and no one may be locked out
status: proposed
owner: keys
---

# ADR-0011: encrypted per recipient in the repo, with no lockout

## Decision

kit may keep selected files and secrets in the git repository as ciphertext. Only a named
list of recipients can decrypt them. The feature is opt in and off by default.

- **Scope is files, not branches.** GitHub grants read access to a whole repository, never to a
  branch or a path. kit does not claim to add private branches. It gives the same effect for
  chosen files, which are visible to everyone and readable by the recipients.
- **Two kinds, two switches.** The owner chose both on 2026-11-21, and they carry different risk:
  - **Private files**: a plan, a contract, customer material. A leak exposes one document.
  - **Secrets**: API keys and passwords, shared in the team without an external vault service.
    A leak can expose production.

  Each kind has its own opt in. Turning on private files does not turn on secrets.

- **One random file key per file, wrapped per recipient.** The format is the age format, not a
  variant of it: an ephemeral X25519 key per recipient stanza, HKDF-SHA-256, a header MAC, and
  ChaCha20-Poly1305 payload chunks with a counter nonce. It uses `node:crypto` only, which has
  all of these. No new dependency, no own primitive (ADR-0002).
- **The standard `age` tool must be able to decrypt.** A file that only kit can open would lock
  the team to kit. A test decrypts kit's output with `age` and kit decrypts `age`'s output. If
  that cannot be made to hold, this ADR must name each deviation and why, before it is accepted.
- **The recipient list is a signed manifest.** Anyone with write access could otherwise add their
  own key. An admin key signs the manifest. Each machine pins the admin key outside the repo
  and checks the signature before it wraps a key for anyone.
- **The format is versioned and fails closed.** An unknown version is an error, never a
  downgrade. An unknown stanza is ignored, as the age specification requires, and a file with no
  stanza this machine can open is an error that names the stanza types it saw. See *Changing a
  recipient type without lockout*.
- **The README promise depends on the secrets switch.** With it off, which is the default,
  "secrets never live in the repo" stays true as written, also when private files are on. With it
  on, the promise for that repo is "no secret lives in the repo in plaintext", and `kit check`
  says which of the two holds.

## No lockout

Losing the keys must never lose the data. The design needs all of these before it ships:

- **At least two admin recipients.** `kit` refuses to write a manifest with fewer than two
  recipients that can decrypt, unless the user passes an explicit `--single-recipient` and the
  command prints the risk.
- **A recovery recipient.** `kit secrets recovery init` creates one extra X25519 key. It is
  printed once, to be stored offline (paper or a separate vault). It is a normal recipient in
  every file, so it needs no special decryption path. It is never stored by kit.
- **Re-encrypt before removal.** `remove-recipient` first checks that every file still opens for
  at least two remaining recipients. It refuses otherwise.
- **A check that proves access.** `kit check` decrypts a canary file with the local key and
  reports `fail` if this machine can no longer read the files it should. A lost key then shows
  as a red check, not as a surprise during a deploy.
- **Plaintext source stays recoverable.** `kit secrets` keeps the vault as the source of truth
  for values. The repo copy is a distribution format. A repo with no usable key can be rebuilt
  from the vault.
- **Signing key loss.** If the admin key is lost, the recovery recipient can sign a new manifest
  after the owner approves it. The approval is an audit row (ADR-0010 applies to any ask).

## Changing a recipient type without lockout

Added before acceptance (kit-research `anthropic-openai-crypto-statement-vs-kit`, Plan 6). It says
how a file moves from X25519 to another recipient type, for example the hybrid X25519 + ML-KEM-768
type, without locking anyone out.

### Measured facts

- **The target type exists in the format.** The age specification (C2SP `age.md`, read
  2026-12-06) defines five native stanza types: `X25519`, `mlkem768x25519`, `scrypt`, `p256tag`
  and `mlkem768p256tag`. `mlkem768x25519` is *"a hybrid post-quantum asymmetric encryption type
  based on X-Wing"*. The file key is sealed with HPKE (RFC 9180), and the recipient is Bech32 with
  the prefix `age1pq`. So the move needs no format of kit's own, and `age` can still decrypt.
- **An unknown stanza is skipped, not refused.** The specification says *"Identity
  implementations MUST ignore unrecognized stanzas"* (Header, Recipient stanza), and the X25519
  identity *"MUST ignore any stanza that does not have `X25519` as the first argument"*. A reader
  that predates `mlkem768x25519` therefore still opens a file that also has an X25519 stanza for
  it. The earlier wording of this ADR, *"An unknown version or stanza is an error"*, would have
  made an old kit refuse that file. That claim came from this text, not from code: kit `main` at
  `3a3a6cf9` cannot decrypt or write this format (no recipient manifest and no ChaCha20-Poly1305
  call in `src/`). It only reads age headers for the crypto inventory (`src/crypto-material.ts`,
  `ageStanza`), which already skips `*-grease` stanzas, reports an unknown type as *not
  recognised* rather than failing, and rates a file by its weakest stanza, so a file that still
  carries an X25519 stanza is reported as harvest-exposed. The *Decision* bullet now follows the
  specification.
- **An unknown version is not specified.** The specification *"only specifies the `v1` format"*
  and says nothing about other versions. kit refuses any version line other than
  `age-encryption.org/v1`. A recipient type change is not a version change: hybrid files are
  still `v1`.
- **The specification says not to mix.** For `mlkem768x25519`: *"the same file SHOULD NOT be
  encrypted to both this recipent type and to other non-quantum-resistant recipient types."* The
  transition window below does exactly that, so it is a named deviation (see *Decision*: each
  deviation is named before acceptance). It is allowed only inside the window.
- **scrypt stays alone.** *"An scrypt stanza, if present, MUST be the only stanza in the
  header."* The recovery recipient is therefore never a passphrase stanza.
- **The runtime decides when, not the format.** `node:crypto` has ML-KEM from Node 24.7
  (`generateKeyPairSync("ml-kem-768")`, `crypto.encapsulate` and `crypto.decapsulate`). Measured
  on 2026-12-06: Node 22.23.5 rejects `ml-kem-768` (`ERR_INVALID_ARG_VALUE`) and has no
  `crypto.encapsulate`; Node 24.22.3 generates a key and round-trips a 32-byte shared secret
  through a 1088-byte ciphertext. Node 26 has it too, and kit's primary Node moved to 26 in #1370.
  The `engines` floor stays `>=22` until Node 22's end of life on 2027-04-30
  (`docs/plans/2026-11-01-node-runtime-policy.md`). Until then a supported kit may run on a Node
  that cannot read a hybrid stanza.

### Version field

- **The file keeps age's `v1` header.** kit adds no field to the age header, so `age` still
  decrypts every file.
- **The signed manifest carries the versions.** It gains:
  - `manifest_version`: the manifest's own format. A kit that does not know the value may read
    files with the key it has, but refuses to write or re-encrypt any file. An old kit writing
    with only the types it knows would silently downgrade the file.
  - `reads` on each recipient: the stanza types that recipient's kit can open, for example
    `["X25519", "mlkem768x25519"]`. The recipient's own kit fills it in when it joins or
    upgrades, and the admin key signs it with the rest of the manifest.
  - `stanza_policy`: `x25519`, `dual` or `hybrid`, and, while it is `dual`, a `dual_until` date.

### The transition, step by step

1. **The recovery recipient moves first.** `kit secrets recovery init` creates a second, hybrid
   (`mlkem768x25519`) offline recovery key and adds it as a normal recipient. The X25519 recovery
   key stays until step 5. If anything below fails, the recovery recipient can still re-wrap
   every file.
2. **Each recipient adds a hybrid key when their kit can read it.** That means a kit on Node 24.7
   or later. The manifest's `reads` shows who is ready. No file changes yet.
3. **The window opens.** An admin sets `stanza_policy = "dual"` and `dual_until`. Each file is
   re-encrypted with one stanza per recipient: `mlkem768x25519` for those whose `reads` includes
   it, and `X25519` for the rest. A recipient on an old kit still opens the file through their
   X25519 stanza, because their kit ignores the hybrid one.
4. **The window is reported, then enforced.** While the policy is `dual`, `kit check` warns with
   the number of files that still carry an X25519 stanza and the recipients holding them back.
   After `dual_until` the warning becomes a fail.
5. **The window closes.** When every recipient's `reads` includes `mlkem768x25519`, an admin sets
   `stanza_policy = "hybrid"` and kit re-encrypts every file without an X25519 stanza. The
   *Re-encrypt before removal* rule applies per type: kit refuses the step unless every file
   opens for at least two hybrid recipients, the hybrid recovery recipient included. Then the
   X25519 recovery key is retired.
6. **An old kit after the window** finds no stanza it can open. It fails with the stanza types it
   saw (`mlkem768x25519`) and the fix (a kit on Node 24.7 or later). The canary check in *No
   lockout* shows this as a red `kit check` on that machine before a deploy finds it.

### Why the window must end

Every file that keeps an X25519 stanza can be opened by breaking X25519 alone. Adding a hybrid
stanza does not change that, because any one stanza unwraps the file key. During the window a
file is exactly as harvest-exposed as before the move. So the window has an end date in the signed
manifest, and `kit check` fails after it. Closing the window does not remove the old ciphertext
from git history either (*Consequences*, *Removal does not revoke history*). Secrets that must stay
confidential for years are rotated after the window closes.

## Rationale

- **GitHub cannot limit reads.** Rulesets, push rulesets and CODEOWNERS limit writes and
  review only. No per-path or per-branch read access was found in the primary documentation.
- **age is the format.** Its design is specified, small, and maps to `node:crypto`. kit already
  has X25519 and HKDF in `src/memory/backup.ts`, for one recipient and with AES-256-GCM. That
  code is a starting point, not the format: the payload cipher and the header differ.
- **git-crypt is the warning.** It is all or nothing per repo, has no user removal, and leaks
  file names and equal files through a deterministic IV.

## Consequences

- **Removal does not revoke history.** Old ciphertext stays in git. After a removal the secrets
  themselves must be rotated. `kit secrets rotate` is the existing path, and the removal command
  prints the list of keys to rotate.
- **Metadata is public.** File names, sizes, change times and the number of recipients are
  visible. The recipient stanzas carry no recipient name.
- **X25519 is not quantum resistant.** An attacker who keeps the ciphertext today can read it
  later if X25519 breaks. The hybrid `mlkem768x25519` type is a later change, made as
  *Changing a recipient type without lockout* describes, on a Node that has ML-KEM. This is
  stated in the feature's documentation.
- **Scanners need a rule.** Secret scanning and `check-gitignore` must accept the format, and
  still flag any plaintext. `.env.keys`-style private keys stay a leak if tracked.
- **Open questions, to settle before accept:**
  - Where the pinned admin key lives (`~/.kit`, the OS keychain, or the vault).
  - Whether the manifest needs a protected-branch rule from `kit check`.
  - Per-value encryption (clean diffs and merges) against whole-file encryption (simple).
- **Enforcement.** No `kit-enforce` block fits, because the rules are behavioural. When
  accepted and implemented, `enforced_by:` must name tests for at least:
  - a manifest with fewer than two decryptable recipients is refused;
  - removal is refused if any file would lose all but one reader;
  - an unsigned or wrongly signed manifest is never used to wrap a key;
  - an unknown format version fails closed;
  - a tracked plaintext secret is still flagged;
  - the `age` tool decrypts kit's output, and kit decrypts the `age` tool's output;
  - the private files switch does not turn on the secrets switch;
  - a file with an unknown stanza and a stanza this machine can open is opened, and one with no
    such stanza fails, naming the stanza types;
  - an unknown `manifest_version` refuses every write and re-encryption;
  - dropping X25519 stanzas is refused unless every file opens for two hybrid recipients;
  - `kit check` warns during a `dual` window and fails after `dual_until`.

## Sources

- age specification: https://github.com/C2SP/C2SP/blob/main/age.md (read 2026-12-06 for the
  recipient type change: *Header*, *Recipient stanza*, the `mlkem768x25519` and `scrypt` sections)
- Node.js `node:crypto` ML-KEM (`ml-kem-768`, `crypto.encapsulate`), from v24.7; kit #1370 (primary
  Node 26); `docs/plans/2026-11-01-node-runtime-policy.md` (the `>=22` floor until 2027-04-30)
- git-crypt: https://github.com/AGWA/git-crypt
- GitHub rulesets and CODEOWNERS documentation (write and review controls only)
- kit: `src/memory/backup.ts`, `src/secret-backends.ts`, `src/check-gitignore.ts`
- the owner's request of 2026-11-21 that the feature must not lock anyone out
