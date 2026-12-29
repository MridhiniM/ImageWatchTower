# All pipeline logic lives here and in scripts/. CI and Jenkins only call these targets.
# Written for GNU Make 3.81 (the macOS default), so no .SHELLFLAGS.
SHELL := /bin/bash
UV_RUN := uv run --locked

# Local settings (git-ignored, from scripts/dev-db-secret.sh) and the pinned tools.
-include .env
export POSTGRES_PASSWORD IMGWATCH_DATABASE_URL IMGWATCH_DEMO_DATABASE_URL IMGWATCH_API_DB_PASSWORD
export PATH := $(CURDIR)/.tools/bin:$(PATH)
DEMO := IMGWATCH_DATABASE_URL="$(IMGWATCH_DEMO_DATABASE_URL)"

# Ports and tags can be overridden (a fresh clone uses its own; see scripts/fresh-clone-check.sh).
API_PORT ?= $(or $(IMGWATCH_API_PORT),8000)
REGISTRY_PORT ?= $(or $(IMGWATCH_REGISTRY_PORT),5001)
TAG ?= $(or $(IMGWATCH_IMAGE_TAG),dev)
LOCAL_REGISTRY := localhost:$(REGISTRY_PORT)
DOCKERFILE := docker/Dockerfile

.DEFAULT_GOAL := help

.PHONY: help
help: ## List targets
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(firstword $(MAKEFILE_LIST)) | awk -F':.*## ' '{printf "  %-20s %s\n", $$1, $$2}'

# ---- Implemented ---------------------------------------------------------

.PHONY: check
check: ## Lint, type check and unit tests
	$(UV_RUN) ruff check .
	$(UV_RUN) ruff format --check .
	$(UV_RUN) mypy
	$(UV_RUN) shellcheck scripts/*.sh
	$(UV_RUN) pytest

.PHONY: tools
tools: ## Install pinned Syft and Grype into .tools/bin
	scripts/install-tools.sh

.PHONY: freeze-db
freeze-db: tools ## Save today's Grype DB to .frozen-db (once; never overwrites)
	scripts/freeze-db.sh

.PHONY: frozen-db-status
frozen-db-status: ## Show the frozen DB status (age check relaxed for the frozen copy only)
	GRYPE_DB_CACHE_DIR=.frozen-db GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_VALIDATE_AGE=false \
		.tools/bin/grype db status

.PHONY: frozen-db-archive
frozen-db-archive: ## Pack .frozen-db and the exact Grype binary into one archive + SHA-256
	@set -euo pipefail; \
	want=$$(awk '/^grype_binary_sha256:/ {print $$2}' .frozen-db/FROZEN.txt); \
	got=$$(shasum -a 256 .tools/bin/grype | cut -d' ' -f1); \
	if [[ "$$want" != "$$got" ]]; then \
		echo "grype binary $$got does not match FROZEN.txt ($$want)" >&2; exit 1; \
	fi; \
	day=$$(awk '/^frozen_at_utc:/ {print substr($$2,1,10)}' .frozen-db/FROZEN.txt | tr -d -); \
	out="frozen-db-$$day.tar.gz"; \
	tar -czf "$$out" .frozen-db -C .tools/bin grype; \
	shasum -a 256 "$$out" | tee "$$out.sha256"; \
	ls -lh "$$out"

.PHONY: test-integration
test-integration: ## Integration tests against a throwaway Postgres in Docker
	scripts/test-integration.sh

.PHONY: db-secret db-up db-down migrate run diff
db-secret: ## Create the git-ignored .env with a random local DB password
	scripts/dev-db-secret.sh
db-up: ## Start local Postgres (127.0.0.1:55432) and apply migrations
	docker compose up -d --wait
	$(UV_RUN) alembic upgrade head
db-down: ## Stop the local stack (keeps its data volume)
	docker compose stop
migrate: ## Apply database migrations
	$(UV_RUN) alembic upgrade head
run: ## Scan watchlist.yaml once, record changes, send alerts
	$(UV_RUN) imgwatch run --watchlist watchlist.yaml

.PHONY: demo-reset demo-monday demo-friday
demo-reset: ## Empty and re-migrate ONLY the imgwatch_demo database
	scripts/demo-reset.sh
demo-monday: ## Demo baseline: demo watchlist with the FROZEN DB, into imgwatch_demo
	$(DEMO) $(UV_RUN) imgwatch run --watchlist demo/watchlist.yaml --frozen-db .frozen-db
demo-friday: ## Demo: same images with today's DB, into imgwatch_demo
	$(DEMO) $(UV_RUN) imgwatch run --watchlist demo/watchlist.yaml

.PHONY: dashboard dashboard-demo
dashboard: ## Build and start the stack, then open the dashboard (imgwatch database)
	docker compose up -d --build --wait
	@echo "Dashboard (read-only, no login, localhost only): http://127.0.0.1:$(API_PORT)"
	@if command -v open >/dev/null; then open "http://127.0.0.1:$(API_PORT)"; fi
dashboard-demo: ## Same, on imgwatch_demo (run make demo-reset / demo-monday first)
	IMGWATCH_API_DB=imgwatch_demo docker compose up -d --build --wait
	@echo "Demo dashboard (read-only, no login, localhost only): http://127.0.0.1:$(API_PORT)"
	@if command -v open >/dev/null; then open "http://127.0.0.1:$(API_PORT)"; fi

.PHONY: image image-amd64 registry-up push-local scan-own
image: ## Build the api and scanner images for this machine (arm64 on Apple Silicon)
	docker build -f $(DOCKERFILE) --target api -t imgwatch-api:$(TAG) .
	docker build -f $(DOCKERFILE) --target scanner -t imgwatch-scanner:$(TAG) .
image-amd64: ## Build both images for linux/amd64 (what GKE runs; emulated on a Mac)
	docker buildx build --platform linux/amd64 --load -f $(DOCKERFILE) --target api -t imgwatch-api:$(TAG)-amd64 .
	docker buildx build --platform linux/amd64 --load -f $(DOCKERFILE) --target scanner -t imgwatch-scanner:$(TAG)-amd64 .
registry-up: ## Start a local registry on 127.0.0.1 (port 5001 by default)
	docker compose --profile registry up -d --wait registry
push-local: registry-up ## Push the amd64 images to the local registry
	for t in api scanner; do \
		docker tag imgwatch-$$t:$(TAG)-amd64 $(LOCAL_REGISTRY)/imgwatch/$$t:$(TAG)-amd64 && \
		docker push -q $(LOCAL_REGISTRY)/imgwatch/$$t:$(TAG)-amd64; \
	done
scan-own: ## Scan our own amd64 images from the local registry with imgwatch
	for t in api scanner; do \
		IMGWATCH_INSECURE_REGISTRIES=$(LOCAL_REGISTRY) $(UV_RUN) imgwatch scan \
			$(LOCAL_REGISTRY)/imgwatch/$$t:$(TAG)-amd64 --platform linux/amd64 || exit $$?; \
	done

# ---- Stubs: fail loudly until their milestone ----------------------------

define not_implemented
	@echo "make $@: not implemented until $(1) (SPEC section 14)" >&2; exit 1
endef

.PHONY: kind-up kind-down scan-now backup
kind-up: ## Create the local kind cluster (M4)
	$(call not_implemented,M4)
kind-down: ## Delete the local kind cluster (M4)
	$(call not_implemented,M4)
scan-now: ## Trigger the scanner CronJob once (M4)
	$(call not_implemented,M4)
backup: ## Back up Postgres (M4)
	$(call not_implemented,M4)

.PHONY: up down leftovers deploy
up: ## Create the GKE cluster (M6)
	$(call not_implemented,M6)
down: ## Back up, remove PVC disks, destroy the cluster (M6)
	$(call not_implemented,M6)
leftovers: ## Report any billable GCP resources left behind (M6)
	$(call not_implemented,M6)
deploy: ## Deploy to GKE by digest (M7)
	$(call not_implemented,M7)
