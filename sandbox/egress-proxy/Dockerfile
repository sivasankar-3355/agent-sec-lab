# syntax=docker/dockerfile:1.7
#
# Sandbox egress proxy image.
#
# The proxy is the only component allowed to open outbound connections for
# sandboxed workers. It has no application runtime dependencies beyond Node,
# never spawns processes, and runs as a dedicated non-root user (10002).
#
# Runtime controls (read-only root, cap-drop, no-new-privileges, memory/CPU/PID
# limits, dual networks, no published ports) are applied in
# deploy/compose.yaml. The proxy listens only on its container networks and has
# no administration endpoint.

ARG NODE_IMAGE=node:22.20.0-alpine3.21
ARG PNPM_VERSION=12.21.0

FROM ${NODE_IMAGE} AS build
ARG PNPM_VERSION
# Corepack in this Node image cannot activate pnpm 12.21.0 (the package layout
# it expects is absent), so install the same pinned pnpm version explicitly.
RUN npm install -g "pnpm@${PNPM_VERSION}" --no-fund --no-audit
WORKDIR /app

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

COPY tsconfig.json ./
COPY src ./src
COPY sandbox/egress-proxy ./sandbox/egress-proxy

RUN pnpm exec tsc -p sandbox/egress-proxy/tsconfig.build.json \
    && test -f dist-egress/sandbox/egress-proxy/src/index.js

FROM ${NODE_IMAGE} AS runtime
LABEL org.opencontainers.image.title="agent-sec-lab-egress-proxy"

ENV NODE_ENV=production
WORKDIR /app

RUN addgroup -S -g 10002 egress \
    && adduser -S -D -H -u 10002 -G egress egress

# Required so Node loads the compiled .js files as ESM.
COPY --from=build --chown=10002:10002 /app/package.json ./package.json
COPY --from=build --chown=10002:10002 /app/dist-egress ./dist-egress

USER 10002:10002
EXPOSE 3128
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.EGRESS_PROXY_PORT||3128)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "dist-egress/sandbox/egress-proxy/src/index.js"]
