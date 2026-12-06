# Contributing to kit

Thank you for contributing to kit! This document outlines the process for developing, testing, and publishing.

## Development

### Prerequisites

- Node.js 22.0.0 or higher (the `engines` floor). kit itself is built, tested and shipped on
  Node 26, which `mise.toml` pins; CI also runs the whole suite on Node 22 until its end of life.
- npm workspaces enabled (built into npm 7+)

### Setup

```bash
# Clone the repository
git clone https://github.com/sandstream/kit.git
cd kit

# Install dependencies
npm install

# Build for development
npm run build

# Run tests against the compiled tree
npm test

# Run CLI from source
npm run dev -- check
```

### Running Tests

```bash
# Build first, then run all tests
npm run build
npm test
```

`npm test` applies the fixture environment, one test file per core (2 on Windows; override
with `KIT_TEST_CONCURRENCY`), and complete TAP logging in `scripts/test.mjs`. A bare `node --test` invocation does not reproduce
that environment. Do not rebuild shared `dist` while another test run uses it.

Shared fixture helpers use `*.test-support.ts`. They compile in the development
test build but are excluded from production builds and production-only source
inventories. Do not import them from runtime modules: `production-build.test.ts`
checks the production compiler's resolved module graph for transitive test
imports. ADR checks still include test and test-support files explicitly.

### Code Style

- Use TypeScript for the CLI and library code (the `src/` tree). JavaScript is
  only for tooling — `eslint.config.js` and the `scripts/` helpers (`.js`/`.mjs`)
  — and the triage gate's sandboxed checker is Python (`skills/triage/`).
- Follow the existing patterns in the codebase
- ESM modules only (no CommonJS)
- Include tests for new features

### Creating Service Adapters

Adapters follow the `ServiceAdapter` interface:

1. Create `src/adapters/<service>-<type>.ts`
2. Implement the interface with `name`, `description`, `getRequiredTools()`, `check()`, and `provision()`
3. Register in `src/adapters/index.ts`
4. Add tests in `src/adapters-<service>.test.ts`
5. Document in README

See `PLUGIN_AUTHORING.md` for creating plugin-based adapters.

## Publishing to npm

### Automatic Publishing (GitHub Actions)

The kit CLI is automatically published to npm when a version tag is pushed:

```bash
# 1. Bump the CLI. Do NOT bump the workspaces with it: `sandstream-kit-adapter-sdk` is frozen
#    on its OWN semver track (README.md, and public-surface.test.ts asserts 1.x), and the
#    plugins version independently too. An SDK major that tracked the CLI would force every
#    third-party plugin to bump its peerDependency range on each kit release for no API reason.
#    Bump a workspace only when its own code changes, as its own semver decision.
npm version patch --no-git-tag-version  # or minor, major

# 2. Assemble the changelog fragments into [Unreleased] (`node scripts/changelog-fragments.mjs
#    assemble`), rename that section to the version, commit, then tag. publish.yml verifies the
#    version has an entry and refuses the tag while any fragment under changes/ is left.
#    The tag must be GPG-signed — publish.yml verifies the signature before it publishes.
git tag -s vX.Y.Z -m "kit X.Y.Z"
git push origin main --tags

# 3. The workflow then:
#    - verifies the tag signature, the tag↔package.json match, the CHANGELOG, that adapter-sdk
#      is still 1.x, and that every plugin's peer range admits the SDK version being published
#    - runs tests and builds production artifacts
#    - publishes `sandstream-kit` to npm with SLSA provenance
#    - publishes `sandstream-kit-adapter-sdk`, then the 11 first-party plugins — each at its OWN
#      declared version, skipping any already on the registry, so a re-run completes a partial
#      release instead of failing on a version that is already there
#    - creates the GitHub release and attaches the SBOMs

# 4. Users can then use:
npx sandstream-kit setup
```

**Why the plugins are published at all:** `packages/` is not in the root tarball, and
`plugin-loader.ts` resolves plugins by package name out of the consuming project's
`node_modules`. An unpublished workspace is therefore unreachable to anyone who has not cloned
this repo — and leaving a name unregistered that our own docs tell people to `npm install` is a
dependency-confusion invitation. Owning the name is the defensive position.

### Signed release tags

Release tags SHOULD be cryptographically signed so the tag itself shows as
**Verified** on GitHub (this is separate from — and in addition to — the npm
**provenance** attestation the publish workflow already produces via GitHub OIDC,
and from GitHub's own signing of squash-merge commits).

Git's signing config lives in your local/global git config, NOT in the repo (it
can't be committed), so each maintainer enables it once on their own machine.
kit uses **SSH signing** (despite the `gpg.*` config names):

```bash
# One-time, per machine — sign tags (and commits) with your SSH key:
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global tag.gpgsign true      # auto-sign every annotated tag
git config --global commit.gpgsign true   # (optional) auto-sign commits too
```

Make sure that same public key is added to your GitHub account under
**Settings → SSH and GPG keys → New SSH key → key type: Signing Key**, or GitHub
can't mark the tag Verified.

Then cut a signed release tag:

```bash
git tag -s v1.2.3 -m "kit 1.2.3"   # -s = signed (or just `git tag` once tag.gpgsign=true)
git push origin v1.2.3             # pushing the tag triggers the publish workflow
```

Prereleases (e.g. `v1.2.3-alpha.1`) publish under the npm `next` dist-tag, not
`latest` — see `.github/workflows/publish.yml`.

### Local Package Check

Check the release package locally before opening the release-prep PR:

```bash
npm run build:prod
npm pack --dry-run
```

Publishing runs from a signed release tag through GitHub Actions. See
[Releasing kit](docs/RELEASING.md) for the tag, approval, and verification steps.

### Version Management

- Follow [Semantic Versioning](https://semver.org/)
- Start at 0.1.0 for initial release
- Increment: major.minor.patch
  - **major**: Breaking changes
  - **minor**: New features (backwards compatible)
  - **patch**: Bug fixes

### npm Configuration

The package is configured in `package.json` for automatic publishing:

- **bin**: Exports the `kit` command globally
- **exports**: Exports the MCP server for programmatic use
- **files**: Includes dist/, README.md, skills/, the monkey-test guide, and the two runtime scripts
- **prepublishOnly**: Automatically builds before publishing

### npm Publishing Identity

The publish workflow uses npm Trusted Publishing with GitHub OIDC and the
`npm-publish` environment. It does not consume `NPM_TOKEN` or `NODE_AUTH_TOKEN`.
Configure each package's trusted publisher and the environment reviewer before
tagging; [Releasing kit](docs/RELEASING.md) records the required settings.

## Pull Request Process

1. Create a branch: `git checkout -b feature/my-feature`
2. Make changes and commit: `git commit -am "feat: add my feature"`
   - Describe a user-visible change in a changelog fragment, `changes/<name>.md`, not in
     `CHANGELOG.md` (see [`changes/README.md`](./changes/README.md)).
3. Push: `git push origin feature/my-feature`
4. Open a pull request with a clear description
5. Address code review comments
6. PR will be merged once tests pass and changes are approved

## Issue Reports

When reporting issues:

- Include the output of `kit check`
- Include your OS and Node.js version
- Include minimal reproduction steps
- Tag with appropriate label (bug, feature-request, docs)

## Questions?

- Check [README.md](README.md) for usage
- See [PLUGIN_AUTHORING.md](PLUGIN_AUTHORING.md) for adapter development
- Open an issue for questions or discussions
