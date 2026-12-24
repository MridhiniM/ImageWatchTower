# All pipeline logic lives here and in scripts/. CI and Jenkins only call these targets.
# Written for GNU Make 3.81 (the macOS default), so no .SHELLFLAGS.
SHELL := /bin/bash
UV_RUN := uv run --locked

.DEFAULT_GOAL := help

.PHONY: help
help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-20s %s\n", $$1, $$2}'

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

# ---- Stubs: fail loudly until their milestone ----------------------------

define not_implemented
	@echo "make $@: not implemented until $(1) (SPEC section 14)" >&2; exit 1
endef

.PHONY: test-integration
test-integration: ## Integration tests (M2)
	$(call not_implemented,M2)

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
