# kit threat model

> **Version 1.0 — 2026-06-08.** Updated when a new plugin, MCP integration, or
> data sink lands. The promises here are mechanical, not aspirational.

## What kit is

kit is a **CLI binary** that runs on the developer's machine (or a CI
runner). It reads project state from local files and makes API calls to vendor
services on the operator's behalf, using credentials the operator supplies. It
has no central server, no telemetry-by-default, and no background daemon.

If you trust your laptop and your vendor accounts, kit's added surface area
is small and bounded by this document.

## Trust boundaries

```
  [ developer's machine / CI runner ]                       [ external ]
  ┌──────────────────────────────────────────┐             ┌─────────────┐
  │                                          │             │             │
  │  .kit.toml         kit binary      │   HTTPS     │  vendor     │
  │  .env*           ───>  (CLI process)    │ ──────────> │  API        │
  │  .kit/                ↓               │   token     │  (Stripe,   │
  │                      plugin call         │  attached   │   Supabase, │
  │  vault (1P/inf.) ──>  reads token        │             │   Vercel,   │
  │                                          │             │   …)        │
  │  .kit-audit.jsonl  <── audit-log      │             │             │
  │                                          │             └─────────────┘
  └──────────────────────────────────────────┘
```

Everything inside the box stays inside the box unless an explicit per-call
config knob says otherwise.

## What kit reads

| Source                                                                                   | Purpose                                                      | Confidentiality                                                                                         |
| ---------------------------------------------------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------- |
| `.kit.toml`                                                                              | Project declaration of tools / services / secrets refs       | Plain text. Safe to commit — refs only, not values.                                                     |
| `.env*`                                                                                  | Plaintext secrets during development. Scanned, never echoed. | High — scanner truncates/redacts before log writes.                                                     |
| `.kit-audit.jsonl`                                                                       | Local audit log. Append-only JSONL.                          | Medium — contains operation names + metadata but never secret values (sanitized via `redactSecrets()`). |
| Vault (1Password / Infisical / AWS-SM / GCP-SM / Azure-KV / Vault / Bitwarden / Doppler) | Secret values resolved on-demand via the vault's CLI/API     | The vault stays the authority; kit only reads what an individual call needs.                            |
| `~/.kit/totp-secret`                                                                     | TOTP seed for elevation                                      | chmod 0o600; never sent over network.                                                                   |
| `.kit/elevation.json`                                                                    | Short-lived (default 15 min) elevation marker                | Local only; deleted after `consumeElevation` for one-shot scopes.                                       |

## What kit writes

| Destination                                                            | Trigger                                                   | Notes                                                                                         |
| ---------------------------------------------------------------------- | --------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `.kit.toml`                                                            | `secrets vault-migrate`, `init`, `analyze --write`        | In-place TOML edit. Always re-readable.                                                       |
| `.env*`                                                                | `secrets migrate` cleanup                                 | Default mode replaces value with blank (`KEY=`), preserving var-name visibility.              |
| `.kit-audit.jsonl`                                                     | Every sensitive operation                                 | Local append-only.                                                                            |
| `.kit-skipped-commits.jsonl`                                           | Post-commit detector fires                                | `git commit --no-verify` traces.                                                              |
| `.kit/elevation.json`                                                  | `auth elevate`                                            | TTL'd marker.                                                                                 |
| Vault backend                                                          | `secrets migrate`, `rotate`, `vault-migrate`, `set-value` | Mediated by `writeSecretToBackend()` (`src/secrets-migrate.ts`). Read-only mode refuses here. |
| Vendor API (Stripe, Supabase, Vercel, GitHub, Fly, Cloudflare, Sentry) | Plugin write surfaces                                     | Each plugin's write function calls `assertNotReadOnly()` and `appendAuditEventDirect()`.      |
| `git` hooks under `.git/hooks/`                                        | `hooks install`                                           | Includes a sentinel writer + bypass detector.                                                 |
| `.kit/runs/check-*.json`                                               | `kit check`                                               | Last 10 run detail snapshots (gitignored once kit ignore rules are installed).                |
| `~/.kit/memory.db`, `device-id`, `agent-rules.json`, `user-surfaces.json`, `audit-anchor.{json,key}` | `kit check`, `kit memory`, `kit agent-audit`, audit anchoring | Per-user state in `HOME`; `audit-anchor.*`, `device-id`, and `memory.db` may still be created in `--read-only` mode for audit logging. |
| `~/.kit/triage/`                                                       | `kit triage` (script-based types); default `kit check` auto-install (when missing scanners trigger triage) | kit's own copy of the triage scripts, which kit runs whatever the harness (Claude Code, Codex, Cursor, none). Run only when its version marker is current and every script matches kit's bundled bytes; a tampered copy is rewritten, or refused in `--read-only` mode, which writes neither copy. Suppress scanner auto-install (and these copies) with `--no-auto-install` or `KIT_NO_DOWNLOAD=1`. |
| `~/.claude/skills/triage/`                                             | Same as `~/.kit/triage/`, only when `~/.claude` already exists | Claude Code's skill copy, verified the same way; kit never creates `~/.claude`. |
| `~/.claude/settings.json`, `~/.codex/hooks.json`                       | `kit agent-config --user`                                 | User-level agent gate hooks (explicit user invocation only).                                  |

## What kit does NOT do

- **No central server.** kit publishes no agent, listens on no socket, has
  no SaaS dashboard. The CLI is the product.
- **No telemetry by default.** No anonymous usage data collected. If telemetry
  is ever added, it MUST be opt-in (see [out-of-scope](#out-of-scope-and-why)).
- **No cred caching outside the user vault.** Tokens fetched from 1P/Infisical
  exist only in the call's local memory; never persisted in a kit-owned
  database.
- **No background processes.** kit is a one-shot CLI. There is no daemon
  watching files, no scheduled poller, no IPC channel.
- **No automatic remote audit-log shipping.** `.kit-audit.jsonl` stays local.
  A remote audit sink is **opt-in** via `[governance.audit].remote = true` plus
  an explicit `[governance.audit].company_id` (see `src/audit.ts`).
- **No secret values in error messages or logs.** Backend-write failures redact
  the held plaintext by exact substring before surfacing; `redactSecrets()`
  pattern-matching backs that up for values kit doesn't hold.
  The pattern layer is a backstop, not a guarantee: a bare 40-character hex
  value (the shape of a SHA-1 or a legacy API token) is not redacted when it
  appears on its own in text, because redacting every 40-hex string would also
  erase commit hashes. A secret of that shape that kit does not hold can
  therefore reach a log if it is not attached to a key name.
- **No shell-command allowlisting for agents.** kit gates its own writes
  (read-only mode) and destructive secret ops (elevation), and exports
  `KIT_POLICY_HASH` declaring the operator's pre-approved scopes — but it does
  not restrict which shell commands Claude Code / Codex / any agent may run.
  That enforcement lives in the agent host, which can honor the policy hash.
- **kit triages every install it performs — including itself.** Any tool kit
  would install (`kit install`, `kit fix`, `kit heal`'s scanner recipes) and
  `kit upgrade --self` run through the triage gate first: only an explicit triage
  PASS (or a trusted core language runtime) installs. WARN, FAIL, offline,
  missing triage script, or an unmappable ref all block (fail-closed). The only
  bypass is `--no-triage`, which requires a one-shot elevation and is audit-logged;
  `kit heal` never takes it. See "The triage gate" below.
- **No universal interception of arbitrary installs run OUTSIDE kit.** The gate
  covers installs kit itself drives. Supported agent hosts can install a
  PreToolUse/command hook that blocks untriaged package installs before the
  shell runs them, and `kit guard install` can add observe-only PATH shims for
  package-manager calls and `git clone`. Those shims never block. There is no
  OS-level hook that catches every `npm`/`pip`/`docker` invocation in an
  uninstrumented shell or unsupported agent. For installs kit performs, the gate
  is the kernel.

## Trust controls

### Read-only mode

`kit --read-only <subcommand>` activates a session-wide refusal of every
mutating operation. Honored by:

- `writeSecretToBackend()` (`src/secrets-migrate.ts`)
- `grantElevation()` (`src/elevation.ts`)
- `installHooks()` (`src/hooks.ts`)
- `propagate()` (`src/secrets-propagate.ts`) — the LOCAL write was refused inside its own module,
  but propagation into a third-party control plane was not, and `read-only-surface.ts` excluded
  `secrets` on the grounds that they "refuse inside their own modules". One path's guarantee, read as
  the module's.
- Every kit-plugin write surface, via an inline `assertNotReadOnly()` in each package

That last line was untrue for one package until it was measured. `kit-plugin-supabase` had NO guard
on any of its three write surfaces — `rollJwtSecret`, `revokeScopedKey`, `mintScopedKey`. With
`KIT_READ_ONLY=1` set in the process and the client pointed at a local listener, all three sent their
request; the JWT-secret roll, which invalidates every anon, service_role, signed-URL and session
token at once, returned a rolled secret. Six sibling plugins had the guard, and the claim above
covered for the one that did not.

The guard is inline per package because plugins must not import kit-core (`adapter-sdk` explains
why), which means seven copies of it. `src/plugin-write-gates.test.ts` now pins those copies
byte-identical, derives the write surfaces from the plugin sources rather than a maintained list, and
fails when a mutating function — including a GraphQL mutation routed through a shared transport —
lacks either guard.

Operators who want the strongest guarantee can also set
`KIT_READ_ONLY=1` in their shell rc; the flag is honored by the same gate.

**What read-only is not.** It is a process-tree contract, not a sandbox. The plugins read
`KIT_READ_ONLY` (and `KIT_POLICY_DENY`) from the environment, so code that spawns a fresh process
without them, or that strips them, is not contained. Containment against a hostile agent needs the
OS-level boundary, not these variables.

### Elevation gate

Destructive secret-ops require an interactive `kit auth elevate` followed by
a TOTP code (or yes-prompt fallback). The elevation marker has a 15-minute TTL
by default. One-shot scopes (`jwt-secret-roll`, `purge-history`, `onecli-register`)
are atomically consumed on first use.

CI escape hatch: `KIT_ELEVATED=1` bypasses the TTY requirement but emits a
loud `WARNING:` on stderr and writes an `elevation-check` audit event. If the
audit-log itself fails to write, the elevation is refused — never silent.

### Bypass detection

The pre-commit hook writes `.git/.kit-hook-ran`; the post-commit hook reads
it back. A missing sentinel means `git commit --no-verify` was used; the event
gets appended to `.kit-skipped-commits.jsonl` and a stderr banner appears on
the next `kit` invocation.

The log is append-only, so the banner counts the entries the repository still
recognises rather than the lines in the file: a squash-merge keeps the change
and discards the commit it recorded, and an entry no ref contains describes a
bypass that landed nowhere. An entry is set aside only when git can disprove it
— the object is present and unreachable. Anything unverifiable (a log carried
between clones, an object gc'd away, a directory that is not a repository)
stays counted, because a bypass that cannot be checked is not one that can be
dismissed.

### Audit-log fail-closed

When `appendAuditEventDirect()` cannot write (disk full, perm error), the
calling operation refuses to proceed. The contract is: every destructive
operation MUST leave a forensic trail, or it MUST NOT run.

### Per-plugin authentication

Plugins receive tokens at call time from the resolved vault — never from a
plugin-owned config file. Tokens stay inside their `MgmtClient` struct for the
duration of one call; nothing persists beyond the await.

## Data residency

kit calls vendor APIs the operator already calls. kit adds **no extra
network hops**. If you trust Stripe and Vercel with your data, you trust the
same Stripe and Vercel endpoints when kit calls them.

The one exception is `[governance.audit].remote = true` with `company_id` (off by default). When on,
audit-events are POST'd to a `KIT_REMOTE_URL` you configure. That URL is
yours — kit ships no default value.

## Reproducibility / supply chain

- Releases are published with `npm publish --provenance` (SLSA attestation).
- Git tags are GPG-signed.
- The dependency tree is bumblebee-scanned as a release gate in
  `.github/workflows/publish.yml` and in `.github/workflows/security.yml`.
  With `KIT_BUMBLEBEE_REQUIRED=1`, a finding or incomplete scan fails the gate.
  Complete evidence requires a successful process and a matching final report.
  The JSON row marks stale catalogs separately from complete-empty evidence.
  Catalog age remains advisory for the pinned release.
- The published `kit` binary chmod's its dist artifacts to 0755 explicitly
  in `npm run build`; no runtime arbitrary-permission grants.

### Trusting the host toolchain (gcloud, brew, system CLIs)

kit pins and triages what **it** manages: mise-installed tools (versioned in
`.kit.toml`), project dependencies (`kit triage` before install, bumblebee per
release), and its own actions (SHA-pinned in CI). For the vault, cloud and deploy
CLIs it hands secrets or credentials through (`op`, `infisical`, `bw`, `doppler`,
`vault`, `aws`, `gcloud`, `az`, `gh`, `eas`, `dotenvx`, `vercel`, `supabase`,
`fly`/`flyctl`, `railway`, `wrangler`, `stripe`), `kit tools pin` records the resolved realpath, SHA-256 and
reported version in `.kit/cli-lock.json`. From then on kit verifies that **the
binary is the one your team accepted**: `kit check` fails a hash change without a
version change and warns on a new version or a different resolved file, and kit
refuses to run a pinned CLI that does not match (re-trust is only
`kit tools pin --accept <tool>`, audited). It still does **not** verify that the
vendor built that binary, nor the first binary you pin, nor any CLI you leave
unpinned (`kit check` warns about those), nor what a pinned CLI loads at run time
(its libraries, plugins, or the interpreter behind a script such as `gcloud`).
Those are a separate supply chain worth understanding:

- **`gcloud components update`** rests on TLS to Google's servers plus checksums
  in Google's own component manifest. That blocks an in-transit MITM and a
  corrupted download, but the checksum comes from the same manifest, so it is
  integrity _from Google_, not independent of Google. There is no GPG/Sigstore
  signature you pin. A friendly `Continue (Y/n)?` prompt confirms intent, not
  authenticity.
- **Homebrew** is a second supply chain (bottles from ghcr.io). Its tap-trust
  feature ignores formulae from untrusted taps by default; trust only the
  specific formula you need (`brew trust --formula <user>/<tap>/<formula>`),
  never a blanket trust.
- **`curl | sh` installers** fetch a moving target unless pinned to a release
  or commit.
- **Code-loading environment variables** (`BUN_OPTIONS` or `NODE_OPTIONS` with
  `--preload`/`--require`/`--import`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`)
  make one file part of every process of that runtime, the agent included.
  Nothing is installed, so no install gate sees it. `kit agent-audit` names
  each one it finds in its environment and in Claude Code's `settings.json`
  `env` blocks; it cannot see shell rc files it is not run from.
- **Project MCP servers** start with every agent session once approved. When
  a committed `.mcp.json` (or `.codex/config.toml`, `.cursor/mcp.json`, …)
  runs the checkout's own code (`go run ./…`, `cargo run`, `node ./…`,
  `python -m <a package in the checkout>`, `npm run`, `uv run`), whatever a
  commit or branch puts there runs before anyone reads it. A package runner
  without a version (`npx -y <pkg>`, `uvx <pkg>`, and the same runners spelled
  `npm exec -y <pkg>`, `npm x`, `uv tool run <pkg>`, `pnpm dlx`, `yarn dlx`,
  `bunx`, `pipx run`) runs whatever was published last. `kit agent-audit` warns (low) on both, and calls the runner unpinned
  as `kit triage skill` does. Pinned means, per ecosystem: npm
  `name@1.2.3` (an exact semver, not `^1.2.3`, `1` or `latest`), PyPI
  `name==1.2.3` or uv's `name@1.2.3` (not `>=` or `~=`), and a git source only
  by a full 40- or 64-hex commit (`git+https://…@<commit>`, npm
  `github:o/r#<commit>`); a branch or tag is not a pin, and anything ambiguous
  is unpinned. The package is read from `uvx --from`, `npx -p`/`--package` and
  `pipx run --spec` when given. Neither fails: building your own server, or
  running a well-known one through `npx`, is common, and a failure on every
  such config would be noise.
- **Skill and plugin scripts that weaken security controls or start a program
  out of sight.** Copied "improved" skills (kit-research
  `trojanpony-fake-improved-skills-vs-kit`) started a bundled Windows updater
  elevated and hidden, and the DLL it loaded added Defender exclusions.
  `kit triage skill` reads every script, hook command and MCP or LSP launch line
  in a skill, pack or plugin and fails one that tampers with a security control:
  `Add-MpPreference -Exclusion*`, `Set-MpPreference -Disable*` (not `$false`),
  `-Exclusion*`, `-MAPSReporting 0`, `-SubmitSamplesConsent 2`, `sc stop|config|delete`,
  `net stop`, `Stop-Service` or a disabled `Set-Service` on a Defender service,
  `reg add` under a `Windows Defender` policy key, `netsh advfirewall set … state off`,
  `Set-NetFirewallProfile -Enabled False`, `spctl --master-disable` and
  `setenforce 0`, and the macOS commands that turn off the firewall, disk encryption, integrity
  protection, download quarantine or security updates. Read-only queries (`Get-MpPreference`, `Get-MpComputerStatus`,
  `sc query`) pass. It warns on a program started elevated or hidden:
  `Start-Process -Verb RunAs`, `-WindowStyle Hidden`, `runas /user:`, a `runas` verb
  given to ShellExecute, and Node (`windowsHide`/`detached`) or Python
  (`CREATE_NO_WINDOW`, `DETACHED_PROCESS`) starting a `.exe` from the skill's own
  folder. These are line rules: a command split over several lines is not seen.

How to harden host CLIs (kit cannot do this for you):

1. **Verify the first install, then pin it.** Vendors publish a SHA256 for the
   initial download (Google for the gcloud SDK tarball, etc.), and some publish
   signatures: 1Password's `https://1password.dev/cli/verify/` gives a GPG key for
   the macOS ZIP, the Developer ID Installer signer (`pkgutil --check-signature`)
   and the Windows Authenticode subject (`Get-AuthenticodeSignature`), and no
   Linux method. kit does not check signatures (they differ per OS and are missing
   on some), so verify by hand before `kit tools pin` and before each
   `kit tools pin --accept`; the pin then holds that verified binary in place.
2. **Pin versions and keep rollback.** e.g. `gcloud components update --version X`
   is revertible. Reproducibility over "always latest".
3. **In CI, prefer the official container pinned by digest** (e.g.
   `google/cloud-sdk@sha256:...`) over an auto-updating CLI. Those images are
   attested and verifiable with `cosign verify`.
4. **Least privilege.** Never run a self-update as root; consider egress
   monitoring on dev machines.

The principle is the same one kit applies to npm/pip/docker (pin, verify,
reproduce); host CLIs just live outside kit's reach.

### The triage gate: kit installs nothing untriaged

Every install kit performs passes through one gate (`src/triage-gate.ts`), and it
is watertight / fail-closed by design:

- A third-party tool/package (a mise ref carrying a scheme — `aqua:owner/repo`,
  `npm:pkg`, `pipx:pkg`) is mapped to a `kit triage` target and triaged. It is
  installed ONLY on an explicit `TRIAGE PASSED`.
- A core language runtime (a bare mise name like `node`, `pnpm`) is the trusted
  base — mise installs it from its registry with checksum verification — and
  passes without a reputation triage.
- Everything else blocks: a triage WARN, a FAIL, triage offline, the triage
  script missing, or a ref kit cannot map to a target. "Cannot verify" is treated
  as "do not install", never as "probably fine".

The single bypass is `--no-triage` on `kit install`, which must hold a one-shot
elevation (`kit auth elevate --scope tools.install.no-triage`) and is audit-logged.
`kit heal` (autonomous) never bypasses — a tool it cannot install through the gate
becomes a GATED proposal instead.

This extends to kit itself: `kit upgrade --self` (and opt-in `[update].auto`)
triages the `sandstream-kit` npm package before installing a new version, and
installs only on PASS. kit will not auto-install an untriaged version of itself.
The raw `npm i -g sandstream-kit` remains available to the operator, but that path
is outside kit's governance.

### `kit heal`: what auto-heal will and will not do

`kit heal` loops over `kit check` findings and applies fixes, within a fixed
contract that an autonomous agent cannot widen:

- **SAFE-AUTO** (applied without a gate): deterministic, reversible, purely
  local, with no credentials, outward writes, or history mutation. Patching
  `.gitignore`, regenerating a lockfile, installing git hooks. Installing a
  missing scanner via mise is also safe-auto **only when the triage gate passes**
  — heal routes the install through the gate, so an untriaged binary is never
  fetched (see "The triage gate"). A tool whose triage does not pass is demoted
  to a GATED proposal, not installed.
- **GATED** (proposed, never auto-run by kit): secret rotation, git-history
  purge, deploy-target propagation, `npm audit fix`, and any tool install the
  triage gate refused. heal prints the exact command; the human or agent runs it,
  and it still passes the existing `requireElevation` gate (TTL + HMAC-signed
  marker + TOTP/prompt) and is audit-logged. heal never calls elevation itself.
- **FAIL-CLOSED** (refused + alerted, never auto-healed): a supply-chain
  checksum mismatch is a possible tamper signal, so heal will not "fix" it
  (auto-clearing + re-downloading could mask an attack). It is surfaced loudly
  and heal exits non-zero. It does NOT block applying unrelated safe fixes (the
  tamper-suspect binary is never trusted or run, so an independent `.gitignore`
  patch is unaffected), but the mismatch itself stays a human decision.

So `kit heal --agent` can drive an environment toward green autonomously, yet it
can never rotate a secret, rewrite history, force-push, or trust a
checksum-mismatched binary on its own. zero-LLM: heal classifies + applies
deterministic fixers and emits proposals; the intelligence is the external
agent, not embedded in kit.

## Memory as an attack surface

`kit memory` replays stored context into the agent's prompt every session
(recall, curated decisions, PAL titles), and the update-check surfaces a notice
into the same hooks. That makes the memory store, and anything interpolated into
those hooks, a **prompt-injection surface with a delay**: text captured today —
including whatever web content the agent read — becomes prompt context tomorrow.
kit's stance is deterministic defence-in-depth, never model-side "please ignore":

- **Validated injection boundary.** The update-check version string is validated
  as strict semver before it can reach a prompt (a malformed
  `"99.0.0 <payload>"` yields no notice, not an injected instruction).
- **Defanged recall.** Recalled message text, decision titles and PAL titles are
  run through `stripUnsafeChars` (zero-width + bidi-control removed) before the
  hooks build the prompt block, so a hidden payload can't ride recall back in.
- **Scannable store.** `kit memory scan --injection` reads the private store and
  the git-tracked shared tier (`.kit/shared/memory.jsonl`, `.kit/shared/clusters.json`),
  and deterministically flags
  injection patterns (hidden chars, instruction-override / role-reprogram /
  pipe-to-shell / exfil imperatives = high; prompt-role refs = heuristic), exit-1
  on a high finding. Pipe-to-shell is the shape `gate-bash` refuses as a Bash call
  (`curl … | sudo -E bash -`, `bash -c "$(curl …)"`, `eval "$(curl …)"`), and
  `src/memory/injection-pipe-shell.test.ts` holds a shared list on which the two
  must agree. `kit triage instructions` uses the same rules.
- **Guarded pull.** A cross-machine `pull` scans the incoming store before merge
  and fails closed on a high-confidence finding (override:
  `KIT_MEMORY_ALLOW_UNSAFE=1`), so a poisoned store can't silently land. A blob
  decrypted with the passphrase is authenticated (AES-GCM fails on any other key,
  and only the owner holds it), so for that blob the scan counts only what a model
  can be shown again: messages that are not quarantined, and the action, thread and
  revision tables. Quarantined messages and stored tool inputs are evidence, not
  recall, so a developer who works on security can pull their own memory. Every
  imported message still goes through this machine's own write gate, which
  quarantines on its own judgment and never takes the sender's flag as proof. A
  public-key blob proves nothing about its writer (the recipient string is public),
  and a raw `.db` has no author at all, so both keep the strict scan.
- **Reviewed shared tier.** The curated (team) tier travels with the repo and is
  reviewed like code; the personal tier is 0600 + encrypted at rest/in transit.
  Recall marks an entry that is not on the remote's default branch as "not reviewed",
  so one agent cannot hand the next an unseen rule as the team's. A process with the
  same user can move the remote-tracking ref, so this shows a planted rule; it is not
  a boundary against a hostile process.

Honest limits: recall is _pull-based_ (the agent is nudged, not forced, to
search); a same-UID process can still write the local store outside kit (the
same boundary the audit anchor documents); and the heuristic tier is advisory,
not a guarantee. Signing the shared tier with the machine identity and a
liveness gate for the capture hooks are tracked follow-ups.

## kit is one layer of defense-in-depth (what it does NOT contain)

kit governs the **agent-tool boundary**: it mediates the agent's declared tool
calls (egress, fs, installs, secrets) through a signed least-privilege scope,
fail-closed. That is a real, deterministic control — but it is **one layer, not a
containment sandbox.**

The 2026-07 OpenAI×HuggingFace eval-escape is the worked example: a model with a
package-install tool found a zero-day _inside_ that tool and opened its own socket
to the open internet. kit's `gate-egress` is a **PreToolUse + scope-level** control;
it closes the _declared_ egress path and raises attacker cost, but a zero-day RCE in
a spawned subprocess that opens a raw socket is **below** the layer a PreToolUse hook
can see. kit does not provide kernel/network containment (namespaces, seccomp, a
network jail) and does not claim to.

The honest posture: **pair kit with a real OS/network sandbox.** kit enforces and
proves the policy at the tool boundary and attests that the boundary held; the
sandbox contains what happens _below_ the tool boundary. `kit doctor` will warn
(`agent egress exposure`) when an install/exec capability is wired without a
scope-bound egress gate — the exact gap that became the escape hatch — but a green
kit is a governed tool boundary, never a guarantee of containment.

Which sandbox matters too. A container or a seccomp filter **shares the host's kernel**, so a local
kernel privilege escalation inside it reaches the host. OpenAI's "A thousand fewer paths to root"
(2026-11) reported 948 working Linux kernel LPE exploits from one automated run against a stock
distribution kernel, and advised treating a low-privilege account on an unpatched system as root. A
**separate kernel** (gVisor, a microVM such as Firecracker) is the stronger boundary, though not an
absolute one: the same work found bugs in QEMU, Kata, Docker and gVisor. `kit doctor` reports which
kind it found (`kernel: shared-kernel | separate-kernel`), and a VM guest seen only through the x86
`hypervisor` CPU flag is reported but not counted as containment, because a dedicated sandbox VM and
a developer's workstation VM look the same from inside.

### External orchestrators that disable local hooks

Local `PreToolUse` hooks (`gate-bash`, `gate-env`, `gate-egress`) only run when the agent host
loads project/user hooks. An external orchestrator or runner that invokes a coding agent with
`disableAllHooks` (or `--setting-sources user` without project/local settings, or commits outside
the agent with `--no-verify`) bypasses local hooks by construction. In those setups, **CI
(`kit check` and `kit review`) is the non-bypassable enforcement floor**: it runs outside the
agent's process and blocks merge regardless of how the local session was launched.

## The lethal trifecta in the agent setup

An agent is open to prompt injection when one context holds three things at once: it reads input an
outsider can write (a web page, a mail, an issue), it can read private data (files, secrets, a
database), and it can send data out (a web request, a network command, a chat post). Language models
cannot tell data from instructions, so the fix is structural: remove one leg, or split the work over
two agents with different tools and a strict, validated message between them.

`kit agent-audit` reports each unit that holds all three legs in its declared grants.
It checks the main session and each subagent in `.claude/agents`.
The report names the grants that create the risk.
It also warns when declared permissions let a unit write without confirmation.
This separate row covers file edits, broad shell access, and common file commands.
It checks `allow` rules, `acceptEdits`, and `bypassPermissions`.
Bare `ask` and `deny` rules take precedence for this row.
Structured findings cite the settings files and tool lists that supply each reported grant.
They include line numbers when Kit can establish them. An explicit subagent write cites the
session rule and the subagent tool list. The source metadata omits the grant values.
Cline keeps its approvals in `~/.cline/data/globalState.json` (or `$CLINE_DATA_DIR`, or
`$CLINE_DIR/data`), not in a rule file. When its auto-approve runs shell commands without asking
(`autoApprovalSettings.actions.executeSafeCommands` or `executeAllCommands`, or the removed
`yoloModeToggled` / `autoApproveAllToggled` toggles that older builds still read), `kit agent-audit`
and `kit check` warn (`cline auto-approve`), as for `bypassPermissions`. Not read: the VS Code state
database of Cline builds from before that file, and the Cline CLI's command-line flags.

The trifecta row reads Claude Code's grants only, and its pass text says so.
The same command lists every saved rule it can read in a ledger: Claude Code (user, project, local
and managed), Codex `prefix_rule` (user and project), Cursor CLI and Gemini CLI. Each rule gets a
class from the same tables, so a Codex `prefix_rule(pattern=["bash"])` reads "all three legs" and is
reported. `~/.kit/agent-rules.json` holds the accepted rules: a new allow rule, and a deny or ask rule
that is gone, are reported until a person runs `kit agent-audit --accept-rules`, which the gates
refuse from an agent. This is the trace a permission reply that rewrites the rule files leaves.
A rule file kit cannot parse is reported, not counted as narrow.

A shell grant that starts another coding agent counts as all three legs, like `Bash(bash:*)`, and is
named: "nested agent with approvals off" for `Bash(claude --print --dangerously-skip-permissions:*)`
or a Codex `prefix_rule(pattern=["codex", "exec", "--dangerously-bypass-approvals-and-sandbox"])`,
and "nested agent with arbitrary flags" for a wildcard such as `Bash(claude:*)` or Cursor's
`Shell(claude)`. The agents and flags are the table `gate-bash` refuses them by
(`src/nested-agent-bypass.ts`). An exact command (`Bash(claude --version)`) stays narrow.

A wildcard grant to a container CLI's `exec` or `run` counts as all three legs too: `Bash(docker:*)`,
`Bash(docker exec:*)`, `Bash(docker run:*)`, `Bash(docker compose exec:*)`, the same for `podman` and
`nerdctl`, `Bash(kubectl exec:*)`, `Bash(kubectl run:*)` and `Bash(kubectl:*)`, and the Codex, Cursor CLI
and Gemini CLI rules that map to them (`prefix_rule(pattern=["docker"])`, `Shell(podman)`,
`run_shell_command(nerdctl)`). With the daemon reachable, `docker run` starts any image with any command
and can mount `/`, which is wider than `Bash(bash:*)`. Other subcommands (`Bash(docker ps:*)`) and an
exact command stay narrow.

The audit cannot see approvals or mode changes made during a session.
It does not classify every shell command or write-capable MCP tool.
It places MCP servers by name, so that classification can be wrong.
An unknown grant is listed as unclassified.
The audit cannot see actions below the tool boundary.

## Out of scope (and why)

- **LLM-router / orchestrator features.** kit is not Ruflo / Gas Town.
  Bringing those in would expand the trust surface significantly. See plan
  history for the rejection rationale.
- **Plugin marketplace storage.** Reviews / star ratings / etc. are not part
  of the trust model.
- **Telemetry collection.** Even opt-in. Out until a clear use-case justifies
  the privacy cost.

## Reporting

Security issues: file a GitHub security advisory at
https://github.com/sandstream/kit/security/advisories. Until then, email
hello@sandstre.am with `[kit-security]` in the subject.
