/**
 * CI pipeline-snippet generation for non-GitHub hosts (#145).
 *
 * `kit ci` is host-agnostic ("run → exit code + JUnit report"), so the only
 * host-specific piece is the pipeline file that invokes it. This emits a ready
 * `.gitlab-ci.yml` job and `bitbucket-pipelines.yml` step that run `kit ci`, and a merge-request /
 * pull-request step that runs `kit scope --budget` (a pass until `[review]` sets a threshold).
 *
 * The snippets are written to pass kit's OWN ci-audit: container images use a
 * concrete version tag (never `:latest`/untagged), no remote `include:`, and no
 * pipe-to-shell. Pure (host → {file, content}); the CLI handles stdout/--write.
 *
 * GitHub is intentionally not generated here — kit ships its own SHA-pinned
 * Actions and the gha-audit would (correctly) flag a hand-written unpinned one;
 * see docs/CI_AND_GIT_HOSTS.md for the GitHub path.
 */
export type CiHost = "gitlab" | "bitbucket" | "cloud";

export const CI_HOSTS: readonly CiHost[] = ["gitlab", "bitbucket", "cloud"];

export function isCiHost(value: string): value is CiHost {
  return (CI_HOSTS as readonly string[]).includes(value);
}

export interface PipelineSnippet {
  /** Conventional pipeline file for the host. */
  file: string;
  /** The snippet to place in that file. */
  content: string;
}

/** Node image pinned to a concrete major tag (ci-audit-clean: not :latest/untagged). */
const NODE_IMAGE = "node:22";

const GITLAB = `# kit security gate — runs \`kit ci\` and publishes a JUnit report.
# Make this a required check on protected branches:
#   Settings → Merge requests → "Pipelines must succeed".
kit-ci:
  image: ${NODE_IMAGE}
  script:
    - npx --yes sandstream-kit ci --format gitlab
  artifacts:
    when: always
    reports:
      junit: kit-report.xml

# Branch growth past its first commit (\`kit scope\`). Passes with one line until
# .kit.toml sets a [review] threshold (max_growth, max_new_files, ...).
kit-scope:
  image: ${NODE_IMAGE}
  variables:
    GIT_DEPTH: "0"
    BASE_REF: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME
  script:
    - git fetch origin "$BASE_REF:refs/remotes/origin/$BASE_REF"
    - npx --yes sandstream-kit scope --budget --base "origin/$BASE_REF"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
`;

const BITBUCKET = `# kit security gate — runs \`kit ci\`.
# Add a required merge check in repo settings:
#   Repository settings → Merge checks → "Minimum successful builds".
image: ${NODE_IMAGE}
pipelines:
  default:
    - step:
        name: kit ci
        script:
          - npx --yes sandstream-kit ci
  # Branch growth past its first commit (\`kit scope\`). Passes with one line until
  # .kit.toml sets a [review] threshold (max_growth, max_new_files, ...).
  pull-requests:
    "**":
      - step:
          name: kit scope
          clone:
            depth: full
          script:
            - export BASE_REF="$BITBUCKET_PR_DESTINATION_BRANCH"
            - git fetch origin "$BASE_REF:refs/remotes/origin/$BASE_REF"
            - npx --yes sandstream-kit scope --budget --base "origin/$BASE_REF"
`;

const CLOUD = `#!/usr/bin/env sh
# kit cloud-session bootstrap — paste into your cloud agent's setup script
# (for example Claude Code web/cloud environment setup), or save with:
#   kit ci --init cloud --write
set -eu

# 1. Install mise when missing (as root, place on /usr/local/bin so every subshell finds it).
if ! command -v mise >/dev/null 2>&1; then
  curl -fsSL https://mise.run -o /tmp/mise-install.sh
  if [ "$(id -u)" -eq 0 ]; then
    MISE_INSTALL_PATH=/usr/local/bin/mise sh /tmp/mise-install.sh
  else
    sh /tmp/mise-install.sh
  fi
  rm -f /tmp/mise-install.sh
fi
export PATH="$HOME/.local/share/mise/shims:$HOME/.local/bin:/usr/local/bin:$PATH"

# 2. Allow pinned bumblebee scanner download inside agent sessions (remove for air-gap).
export KIT_ALLOW_DOWNLOAD=1

# 3. Install declared tools into gitignored mise.local.toml, refresh cli-lock.json,
#    harden .gitignore, and wire agent hooks.
kit fix
kit agent-config
`;

export function pipelineSnippet(host: CiHost): PipelineSnippet {
  switch (host) {
    case "gitlab":
      return { file: ".gitlab-ci.yml", content: GITLAB };
    case "bitbucket":
      return { file: "bitbucket-pipelines.yml", content: BITBUCKET };
    case "cloud":
      return { file: "scripts/kit-cloud-setup.sh", content: CLOUD };
  }
}
