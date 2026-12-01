# Run from the project root, or use make -C <project-path> <target>.
.DEFAULT_GOAL := help

CARGO ?= cargo

.PHONY: help build build-release check fmt fmt-check clippy doc test

help: ## List available targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-zA-Z0-9_-]+:.*## / { printf "  %-14s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build debug binaries
	$(CARGO) build --locked

build-release: ## Build release binaries
	$(CARGO) build --locked --release

check: fmt-check clippy doc ## Check formatting, lints, and documentation without changing sources

fmt: ## Format Rust code
	$(CARGO) fmt --all

fmt-check: ## Check Rust formatting without changing files
	$(CARGO) fmt --all -- --check

clippy: ## Run Clippy on all targets and treat warnings as errors
	$(CARGO) clippy --locked --all-targets -- -D warnings

doc: ## Build documentation and treat warnings as errors
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --locked --no-deps

test: ## Run unit, integration, and documentation tests
	$(CARGO) test --locked
