.PHONY: install build typecheck lint test dev start compose-up compose-down sandbox-images sandbox-seccomp-check sandbox-apparmor-check

install:
	pnpm install

typecheck:
	pnpm typecheck

lint:
	pnpm lint

test:
	pnpm test

build:
	pnpm build

dev:
	pnpm dev

start:
	pnpm start

compose-up:
	docker compose -f deploy/compose.yaml up -d

compose-down:
	docker compose -f deploy/compose.yaml down

# Build the Worker + egress proxy images. Runtime isolation (read-only root,
# --cap-drop ALL, no-new-privileges, limits, internal network) is applied by the
# DockerSandboxProvider and deploy/compose.yaml, not baked into the images.
sandbox-images:
	docker build -f sandbox/http-worker/Dockerfile -t agent-sec-lab/http-snapshot-worker:0.1.0 .
	docker build -f sandbox/egress-proxy/Dockerfile -t agent-sec-lab/egress-proxy:0.1.0 .

# Verify the checked-in seccomp profile matches its generator and passes the
# structural tests. Live Docker checks are documented in
# sandbox/http-worker/seccomp/README.md.
sandbox-seccomp-check:
	node sandbox/http-worker/seccomp/generate.mjs --check
	pnpm exec vitest run tests/unit/seccomp-profile.test.ts

# Validate the AppArmor profile text and its structural security invariants.
# Kernel loading/enforcement is a host step documented in
# sandbox/http-worker/apparmor/README.md.
sandbox-apparmor-check:
	pnpm exec vitest run tests/unit/apparmor-profile.test.ts tests/unit/docker-config.test.ts
