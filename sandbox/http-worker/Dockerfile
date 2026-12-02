# syntax=docker/dockerfile:1.7
#
# HTTP Snapshot Worker image.
#
# Security controls that live in the Dockerfile:
#   - exact, pinned Node.js base image (tag; pin the digest in production);
#   - multi-stage build: compilers and dev dependencies never reach runtime;
#   - runtime application content is only the compiled worker, its one
#     dependency (zod) and the Node runtime;
#   - dedicated non-root user (10001);
#   - no build tooling, package-manager cache or application secrets in the
#     runtime stage; the worker never spawns processes or a shell.
#
# Runtime controls (read-only root, cap-drop, no-new-privileges, seccomp,
# AppArmor, network, memory/CPU/PID limits, one-shot lifecycle) are applied by
# the trusted DockerSandboxProvider; see src/security/sandbox/docker-provider.ts.
#
# Update process: bump NODE_IMAGE here and in sandbox/egress-proxy/Dockerfile,
# run the tests, rebuild, then pin the digest:
#   docker pull node:22.20.0-alpine3.21
#   docker inspect --format='{{index .RepoDigests 0}}' node:22.20.0-alpine3.21
# Replace the tag with `node:22.20.0-alpine3.21@sha256:<digest>`.

ARG NODE_IMAGE=node:22.20.0-alpine3.21
ARG PNPM_VERSION=12.21.0

FROM ${NODE_IMAGE} AS build
ARG PNPM_VERSION
# Corepack in this Node image cannot activate pnpm 12.21.0 (the package layout
# it expects is absent), so install the same pinned pnpm version explicitly.
RUN npm install -g "pnpm@${PNPM_VERSION}" --no-fund --no-audit
WORKDIR /app

# Install the workspace dev dependencies needed to compile TypeScript.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

COPY tsconfig.json ./
COPY src ./src
COPY sandbox/http-worker ./sandbox/http-worker

# Compile the worker and the shared security modules it imports. The shared
# modules only need zod at runtime, so only that package is copied forward.
RUN pnpm exec tsc -p sandbox/http-worker/tsconfig.build.json \
    && test -f dist-worker/sandbox/http-worker/src/index.js \
    && mkdir -p /out/node_modules \
    && cp -RL "$(dirname "$(node -p "require.resolve('zod/package.json')")")" /out/node_modules/zod

FROM ${NODE_IMAGE} AS runtime
LABEL org.opencontainers.image.title="agent-sec-lab-http-snapshot-worker"

ENV NODE_ENV=production
WORKDIR /app

RUN addgroup -S -g 10001 sandbox \
    && adduser -S -D -H -u 10001 -G sandbox sandbox

# `package.json` is required so Node treats the compiled .js files as ESM.
COPY --from=build --chown=10001:10001 /app/package.json ./package.json
COPY --from=build --chown=10001:10001 /app/dist-worker ./dist-worker
COPY --from=build --chown=10001:10001 /out/node_modules ./node_modules

USER 10001:10001

# One-shot worker: it reads one JSON request from stdin and exits. There is no
# HEALTHCHECK because a healthy worker is an exited worker; the provider owns
# the deadline, result validation and cleanup.
ENTRYPOINT ["node", "dist-worker/sandbox/http-worker/src/index.js"]
