# ─── kit CLI Container ────────────────────────────────────────────────
# Multi-stage build for production-ready CLI executable
# Final image: Node 26 Alpine, size unmeasured. The last measured image was Node 22 Alpine, 394MB
# (arm64, `docker images`); the Node 26 base has not been built and measured locally.
# An earlier image copied the builder's node_modules into runtime, including
# TypeScript, ESLint, and esbuild. The prod-deps stage below uses the committed
# lockfile and omits dev dependencies instead.

# One external base lets Dependabot update the digest used by every stage.
# The tag names the Alpine branch (3.24): `kit check` judges the apk floors below against that
# branch's security database, and a tag without one made it assume the newest branch (3.25),
# whose fixed versions do not exist on 3.24. Moving to a newer Alpine branch is a change to this tag.
# The digest is the multi-arch index (linux/amd64, linux/arm64) that node:26-alpine3.24 and
# node:26.13.1-alpine3.24 named when Docker Hub last pushed them together, 2026-11-11T20:41Z
# (NODE_VERSION=26.13.1). It is the newest 26-alpine3.24 digest outside kit's 14-day cooling
# period on 2026-12-06; the 26.14.0 index (2026-12-01) was still inside it.
FROM node:26-alpine3.24@sha256:dd6f241b9c59c6b93629e3b597f4581a834bce342b9834a68cd6cb264abe113f AS node-base

# Stage 1: Builder
FROM node-base AS builder

WORKDIR /build

# Copy package files
COPY package*.json ./
COPY packages ./packages

# Install dependencies (npm ci = reproducible from the committed lockfile)
RUN npm ci

# Copy source code
COPY src ./src
COPY tsconfig*.json ./
COPY .kit ./.kit
COPY scripts ./scripts
COPY skills ./skills

# Build TypeScript → JavaScript
RUN npm run build

# Stage 2: Production dependencies only.
# Resolved from the same committed lockfile as the builder, so the runtime tree is
# reproducible rather than a pruned leftover of the build tree. Scripts are ignored:
# both runtime deps are pure JS, and an install script in the image build is
# exactly the supply-chain surface kit's own install gate exists to refuse.
FROM node-base AS prod-deps

WORKDIR /deps

COPY package*.json ./
COPY packages ./packages

RUN npm ci --omit=dev --ignore-scripts

# Stage 3: Runtime
FROM node-base AS runtime

WORKDIR /app

# Plugin installation needs npm; its mandatory triage gate needs Python and the
# bundled triage skill copied below. Keep npm on the triaged release (it supports Node 22
# and 26) instead of inheriting whichever version ships in the base image.
#
# The apk packages use a FLOOR (>=), not an exact pin: Alpine replaces a package in its
# index when a fix lands (libexpat 2.8.5 became 2.9.0), and an exact pin then fails the
# whole image build with "unable to select packages". The floor keeps the security
# minimum and still builds when the index moves on. Raise the floor for each affected package
# to invalidate cached vulnerable layers. OpenSSL 3.5.10-r0 fixes CVE-2026-107494.
# BusyBox 1.37.0-r35 updates BusyBox, its shell, and ssl_client past CVE-2026-140044 and CVE-2026-38754.
# Expat 2.11.0-r0 fixes CVE-2026-124317, CVE-2026-128241 and CVE-2026-134703 on Alpine 3.24.
# SQLite 3.54.1-r2 fixes CVE-2026-154739 and CVE-2026-154740 (plus 3.54.1-r1 CVE-2026-119373, CVE-2026-119374, CVE-2026-119379 and CVE-2026-119586) in sqlite-libs.
RUN apk add --no-cache --upgrade \
        'bash>=5.3.9-r1' \
        'busybox>=1.37.0-r35' \
        'busybox-binsh>=1.37.0-r35' \
        'dumb-init>=1.2.5-r4' \
        'libcrypto3>=3.5.10-r0' \
        'libexpat>=2.11.0-r0' \
        'libssl3>=3.5.10-r0' \
        'python3>=3.14.10-r1' \
        'sqlite-libs>=3.54.1-r2' \
        'ssl_client>=1.37.0-r33' \
    && npm install -g npm@11.21.1 --ignore-scripts \
    && npm cache clean --force

# npm 11.21.1 ships fixed brace-expansion (5.0.12) and http-cache-semantics (4.3.0), which this
# image used to swap in by hand. Its bundled undici is 6.29.0, still inside GHSA-xjj6-f33q-929c
# (excessive content-encodings DoS, affected >= 6.23.0 < 6.29.1), so that one copy is replaced
# with 6.29.1 (same major, no dependencies, triaged) until npm ships it.
# `npm pack` verifies each tarball's integrity against the registry.
RUN bundled=/usr/local/lib/node_modules/npm/node_modules \
    && tarball="/tmp/$(npm pack undici@6.29.1 --silent --pack-destination /tmp)" \
    && rm -rf "${bundled:?}/undici" && mkdir "$bundled/undici" \
    && tar -xzf "$tarball" -C "$bundled/undici" --strip-components=1 \
    && rm -f "$tarball" \
    && npm cache clean --force \
    && npm --version

# npm 11.21.1 bundles tar 7.5.22, which is affected by CVE-2026-140252.
# tar 8.1.6 also fixes CVE-2026-162048 (8.1.5) and CVE-2026-162092 (8.1.4).
# The replacement uses the official tar distribution. Patch npm's callers for
# the tar 8 API until an upstream npm release supports it.
RUN --mount=type=bind,source=patches/npm-11.21.1-tar-8.patch,target=/tmp/kit-npm-tar.patch \
    set -eu; \
    npm_dir=/usr/local/lib/node_modules/npm; \
    test "$(npm --version)" = 11.21.1; \
    test "$(node -p "require('$npm_dir/node_modules/tar/package.json').version")" = 7.5.22; \
    tarball=/tmp/tar-8.1.6.tgz; \
    wget -q -O "$tarball" https://registry.npmjs.org/tar/-/tar-8.1.6.tgz; \
    printf '%s  %s\n' \
        '3952ee2d6f7a136c6617a0a1e9e8f6c29f25d3078ade2fdfaa2944cb3b24e7d07794220e117a3852f3389d327f226da7f5ffbb327253cc3637048b5d364b7ff9' \
        "$tarball" > /tmp/kit-npm-tar.sha512; \
    sha512sum -c /tmp/kit-npm-tar.sha512; \
    apk add --no-cache --virtual .kit-npm-tar-patch patch=2.8.1-r0; \
    patch --batch --forward --fuzz=0 -p1 --directory "$npm_dir" < /tmp/kit-npm-tar.patch; \
    rm -rf "${npm_dir:?}/node_modules/tar"; \
    mkdir "$npm_dir/node_modules/tar"; \
    tar -xzf "$tarball" -C "$npm_dir/node_modules/tar" --strip-components=1; \
    rm -f "$tarball" /tmp/kit-npm-tar.sha512; \
    npm cache clean --force; \
    apk del .kit-npm-tar-patch

# Create non-root user
RUN addgroup -g 1001 -S kit && \
    adduser -S kit -u 1001

# Keep kit's executable and bundled triage code root-owned. The unprivileged
# runtime user can install project plugins in /workspace without rewriting the
# program that performs the trust check.
COPY --from=builder /build/dist ./dist
COPY --from=prod-deps /deps/node_modules ./node_modules
COPY --from=builder /build/package.json ./
COPY --from=builder /build/skills ./skills
# Runtime code reads only these two scripts. Exclude build/test scripts (and
# their synthetic secret fixtures) from the executable image.
COPY --from=builder /build/scripts/chatgpt-web-wizard.sh ./scripts/chatgpt-web-wizard.sh
COPY --from=builder /build/scripts/windows-private-acl.ps1 ./scripts/windows-private-acl.ps1
RUN mkdir -p /workspace && chown kit:kit /workspace
WORKDIR /workspace

# Set environment
ENV NODE_ENV=production
# node:sqlite backs kit memory; its ExperimentalWarning is noise on every invocation.
ENV NODE_OPTIONS="--enable-source-maps --disable-warning=ExperimentalWarning"

# Switch to non-root user
USER 1001:1001

# Exercise the exact runtime npm command without network access or package scripts.
RUN --network=none \
    set -eu; \
    scratch="$(mktemp -d)"; \
    trap 'rm -rf "$scratch"' EXIT; \
    export npm_config_cache="$scratch/cache"; \
    test "$(node -p "require('/usr/local/lib/node_modules/npm/node_modules/tar/package.json').version")" = 8.1.6; \
    mkdir "$scratch/fixture"; \
    printf '%s\n' '{"name":"kit-image-fixture","version":"1.0.0"}' > "$scratch/fixture/package.json"; \
    printf '%s\n' 'kit-image-payload' > "$scratch/fixture/payload.txt"; \
    npm pack "$scratch/fixture" --pack-destination "$scratch" --ignore-scripts --silent; \
    printf '%s\n' '{"name":"kit-image-probe","version":"1.0.0","private":true}' > "$scratch/package.json"; \
    npm --prefix "$scratch" install "$scratch/kit-image-fixture-1.0.0.tgz" --offline --ignore-scripts --no-audit --no-fund; \
    npm --prefix "$scratch" ci --offline --ignore-scripts --no-audit --no-fund; \
    test "$(cat "$scratch/node_modules/kit-image-fixture/payload.txt")" = kit-image-payload

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["node", "/app/dist/cli.js", "--version"]

# Entrypoint with dumb-init for proper signal handling.
# Bake `node dist/cli.js` into ENTRYPOINT so `docker run kit --help` works
# (args after the image name pass straight to the CLI, not replacing CMD).
ENTRYPOINT ["/usr/bin/dumb-init", "--", "node", "/app/dist/cli.js"]
CMD ["--help"]

# Metadata (version comes from the image tag, not a hardcoded label)
LABEL maintainer="kit Team"
LABEL description="kit CLI - Automated developer environment setup"
