# Running kit in an air-gapped / no-egress environment

kit is local-first and makes **zero LLM calls and no telemetry**, so it fits a
restricted enclave when air-gap posture is enabled. In normal connected mode,
operator-invoked triage, provider commands and network-backed scanners can reach
their declared services; interactive commands can also perform cached kit and
Bumblebee update checks. Air-gap posture suppresses those update checks, prevents
Bumblebee binary downloads, removes cloud-only scanners and requires triage to use
the internal mirrors below. Heavy scanners must use pre-synced **local databases**.

> Fail-closed by design: if a registry/mirror is unreachable, triage records a
> CRITICAL ("cannot verify") and withholds `TRIAGE PASSED`, so kit **blocks** the
> install rather than waving it through. Point the endpoints at reachable
> internal mirrors so triage can actually evaluate targets.

## Declarative config (recommended)

Everything below can be set with `KIT_*` env vars **or** checked into
`.kit.toml` so the enclave posture is reproducible and versioned. Either source
can enable air-gap mode. Environment variables override mirror values from the
file.

```toml
[air_gap]
enabled = true                                   # turns on offline scan mode
npm_registry = "https://npm.corp.internal"
pypi_index = "https://pypi.corp.internal"
github_api = "https://ghe.corp.internal/api/v3"
docker_registry = "https://registry.corp.internal"
threat_data_dir = "/opt/kit/threat-data"
threat_data_pubkey = "/etc/kit/threat-data.pub"
```

## 1. Point the triage gate at internal mirrors

The triage script reads its registry hosts from the environment, defaulting to
the public registries. Set these (in the shell, CI job, or the environment kit
runs under) to your internal mirrors:

| Env var                  | Default                        | Used for                                                                                                                                                                                                               |
| :----------------------- | :----------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `KIT_NPM_REGISTRY`       | `https://registry.npmjs.org`   | npm package metadata (`kit triage npm:…`)                                                                                                                                                                              |
| `KIT_PYPI_INDEX`         | `https://pypi.org`             | PyPI metadata (`pip:…`); expects `/pypi/<name>/json`                                                                                                                                                                   |
| `KIT_GITHUB_API`         | `https://api.github.com`       | repo metadata (`repo:…`, `skill` fallback) — GitHub Enterprise API base                                                                                                                                                |
| `KIT_DOCKER_REGISTRY`    | `https://hub.docker.com`       | image metadata (`docker:…`); expects the `/v2/repositories/<repo>` shape                                                                                                                                               |
| `KIT_DOCKER_V2_REGISTRY` | `https://registry-1.docker.io` | the image's OCI source label (`docker:…`): manifest and config blob only, never a layer. When `KIT_DOCKER_REGISTRY` is set and this is not, the label is reported as not checked instead of asking the public registry |

The mirror must expose the same JSON shapes as the upstream it mirrors (most
internal npm/PyPI proxies and GitHub Enterprise do). The package/repo name is
the only attacker-influenceable part and is only ever interpolated into the URL
_path_ — the host comes from these operator-set vars, never from the target.

```bash
export KIT_NPM_REGISTRY="https://npm.corp.internal"
export KIT_PYPI_INDEX="https://pypi.corp.internal"
export KIT_GITHUB_API="https://ghe.corp.internal/api/v3"
export KIT_DOCKER_REGISTRY="https://registry.corp.internal"
kit triage npm:left-pad      # now evaluated against the internal mirror
```

## 2. Run the scanners locally / offline

Set **`KIT_AIRGAP=1`** and `kit scan` switches to offline mode: it drops
cloud-only scanners and folds each remaining scanner's offline flags/env in so it
runs against a **pre-synced local DB with no network**.

```bash
export KIT_AIRGAP=1
kit scan      # → air-gap mode: offline scanners only; cloud-only scanners are skipped
```

What the mode does per scanner:

| Scanner         | Air-gap behavior                                                                                                                                         |
| :-------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **trivy**       | Uses the pre-synced vulnerability databases and local or embedded checks. Disables updates, telemetry and analyzers that can download Terraform modules. |
| **grype**       | sets `GRYPE_DB_AUTO_UPDATE=false` (provide a cached DB via `GRYPE_DB_CACHE_DIR`, synced with `grype db update` on a connected host)                      |
| **osv-scanner** | adds `--offline` (point at a synced local OSV DB)                                                                                                        |
| **snyk**        | **skipped** — talks to the Snyk cloud                                                                                                                    |
| **semgrep**     | Registry configs are refused; an explicit local ruleset path can run offline.                                                                            |

Kit's npm advisory checks do not start npm in air-gap mode. `kit check` reports unavailable npm
coverage, and a direct `kit security advisories --accept` leaves the baseline unchanged. The
explicit CI npm audit gate reports unavailable coverage and fails. The session-start skill check
can still show recent findings tied to the same lockfile from its cache.

In `kit check`, air-gap mode also prevents Bumblebee binary downloads and
refuses Semgrep registry rules before starting the scanner. An installed
Bumblebee, local Semgrep rules and cached OSV advisory answers remain available.
Both `kit check` and `kit scan` use the local OSV database and local Trivy data in
air-gap mode. Kit reports missing scanner data as incomplete coverage. Trivy
reports findings from the local configuration analyzers. Discovered Terraform
modules leave the configuration coverage incomplete. Child projects inherit
the root's air-gap mode.

The `pip-audit` and GuardDog verification checks require registry services.
For applicable manifests, `kit check` reports unavailable coverage and does
not start either tool in air-gap mode.

Install scanners through your internal package mirror or an approved binary
cache. In connected mode kit may provision its pinned Bumblebee binary; air-gap
posture forbids that download and requires a pre-populated cache or
`KIT_BUMBLEBEE_BIN`.

### Verified offline threat-data bundle (signed)

Stale or tampered threat data silently degrades every verdict. To give the
sync-in a trust chain that is **fully offline-verifiable** (no Fulcio/Rekor),
ship the DBs as a _signed bundle_ and point kit at it:

```bash
export KIT_AIRGAP=1
export KIT_THREAT_DATA_DIR=/opt/kit/threat-data
export KIT_THREAT_DATA_PUBKEY=/etc/kit/threat-data.pub   # PEM (path or inline)
kit scan
```

The bundle dir contains:

- `manifest.json` contains `version: 1` and a non-empty `artifacts` array.
  Each artifact has `path` and `sha256` fields and can include an `env` field.
- `manifest.json.sig` — a base64 **Ed25519** signature over `manifest.json`, made
  on the connected host with the key whose public half is `KIT_THREAT_DATA_PUBKEY`
- the artifacts themselves (e.g. `grype.db`, `osv.db`, a bumblebee catalog)

kit verifies the manifest **signature**, then the **SHA-256** of every artifact,
then sets each artifact's declared `env` var to its absolute path (e.g.
`GRYPE_DB_CACHE_DIR`). Keep the bundle and key on a local filesystem. Keep the
bundle read-only during the scan so the scanner reads the same data Kit verified.
Kit requires regular files for the manifest, signature and artifacts. It refuses
symbolic links for these files. A bad signature, checksum mismatch or invalid
path rejects the entire bundle and stops `kit scan`.

The manifest limit is 1 MiB. The signature limit is 1 KiB, and the public key
limit is 64 KiB. Kit hashes regular artifact files in blocks. The limit is
16 GiB per artifact and 64 GiB for all artifacts in the bundle.

Set `threat_data_max_age_days` to a positive integer in `[air_gap]` to require
a signed bundle with an ISO-8601 `created` timestamp. Kit rejects a bundle
older than this limit. When present, `created` must be valid and cannot be in
the future. Kit reports rejected bundles as partial coverage in JSON and SARIF.

Build the bundle on a connected host (sync DBs → write manifest with SHA-256 →
`openssl pkeyutl -sign` / equivalent Ed25519 signing), then transfer it in.

## 3. Bumblebee (known-compromise scan) offline

- `KIT_BUMBLEBEE_BIN` — use a pre-installed, internally-vetted bumblebee binary
  instead of letting kit fetch the pinned release from GitHub.
- `KIT_BUMBLEBEE_CATALOG` — point at an internally-mirrored exposure catalog.
- `KIT_BUMBLEBEE=0` — disable the download/scan entirely where policy forbids it.

## 4. Offline provenance verification

cosign/SLSA verification normally reaches Sigstore's Fulcio CA + Rekor log
(public). `kit verify-provenance` runs cosign **fully offline** instead: it uses
the bundle's inclusion proof (`--offline`) and a **shipped-in** Sigstore
`trusted_root.json` (`--trusted-root`) that you distribute and refresh into the
enclave — no Fulcio/Rekor egress. kit does not reimplement the crypto; it
orchestrates cosign and is **fail-closed** (missing cosign, missing trust root,
missing identity constraints, or any non-zero cosign exit ⇒ NOT verified).

```bash
kit verify-provenance dist/app.tar.gz \
  --bundle dist/app.sigstore \
  --trusted-root /etc/kit/trusted_root.json \
  --identity "https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1" \
  --issuer  "https://token.actions.githubusercontent.com"
```

Defaults for `--trusted-root` / `--identity` / `--issuer` can live in
`.kit.toml [air_gap]` (`provenance_trusted_root` / `provenance_cert_identity` /
`provenance_cert_issuer`) or the matching `KIT_PROVENANCE_*` env vars, so the
command is just `kit verify-provenance <artifact> --bundle <file>`.

**Operational note:** the enclave owner is responsible for distributing and
periodically refreshing `trusted_root.json` (a TUF mirror snapshot or pinned
roots) from a connected host — that is the trust anchor for offline
verification.

## 5. Memory in a classified enclave

kit's memory store inherits the **classification of the machine it runs on**.
There is intentionally **no per-row classification column**, for two reasons:

1. **Under system-high it is redundant.** A workstation accredited at one level
   (e.g. SECRET) treats everything on it at that level — every captured row is
   already SECRET, so a column adds no information.
2. **kit cannot enforce it.** Multi-level separation is the job of a trusted
   reference monitor in the OS (SELinux MLS, labeled IPC/filesystems), not a CLI
   reading and writing its own SQLite file. A classification field that kit
   manages itself would be advisory metadata dressed up as a control — it would
   imply a separation guarantee kit cannot keep. kit does not claim to separate
   classification levels internally.

The operational posture instead:

- **The whole `memory.db` carries the enclave's level.** Run kit at system-high;
  treat the database, its WAL, and any backups at the accredited level.
- **File handling is already conservative.** Encrypted backups and restores are
  written `0o600` (owner-only); store `memory.db` on the same labeled volume as
  the rest of the enclave's data at that level.
- **Purge = delete the database.** On a system-high machine there is no lower
  level to preserve, so spill or decommission response is to destroy `memory.db`
  (and backups) per your media-handling procedure, not to filter a column.
- **Capture-time redaction still applies.** `KIT_MEMORY_REDACT` strips secrets
  before they ever reach the store (see redaction docs); that is orthogonal to
  classification and worth enabling regardless of level.
- **Spill (wrong-level content pasted into a higher machine) is a procedural
  matter**, handled by your incident process — not something an application-level
  tag can prevent or remediate.

If you genuinely need a single install to span multiple levels, that is an
OS/MLS platform requirement: accredit the platform for multi-level operation and
run kit on top of it. It is not, and should not be, a kit feature.

## Local-state boundary

With air-gap posture enabled, scanners pointed at local artifacts, remote audit
disabled and triage pointed at internal mirrors, kit's verdicts, agent/MCP config,
local audit file and local memory database remain inside the enclave. Commands
explicitly configured to use provider-backed secret stores, a private memory-sync
remote or remote audit are network operations and must be disabled or redirected to
approved internal endpoints; air-gap posture is not permission to call them.
