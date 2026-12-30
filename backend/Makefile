SHELL := /bin/sh
CARGO ?= cargo

.PHONY: help fmt clippy deny arch-check schema-check openapi-export openapi-check surface-check surface-record doccheck test test-integration-feat cold-check linux-check gate-auto verify

help:
	@echo "Targets: fmt, clippy, deny, arch-check, schema-check, openapi-export, openapi-check, surface-check, surface-record, doccheck, test, cold-check, linux-check, gate-auto, verify"

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings

deny:
	$(CARGO) deny check advisories licenses sources

arch-check:
	$(CARGO) run --locked -p xtask -- arch-check
	$(CARGO) test --locked -p xtask

schema-check:
	$(CARGO) run --locked -p xtask -- schema-check

openapi-export:
	$(CARGO) run --locked -p xtask -- openapi-export

openapi-check:
	$(CARGO) run --locked -p xtask -- openapi-check

surface-check:
	$(CARGO) run --locked -p xtask -- surface-check

surface-record:
	$(CARGO) run --locked -p xtask -- surface-record

doccheck:
	$(CARGO) run --locked -p xtask -- doccheck

test:
	$(CARGO) test --workspace --locked

test-integration-feat:
	$(CARGO) test --workspace --locked --features integration-test

cold-check:
	$(CARGO) run --locked -p xtask -- cold-check

linux-check:
	@if [ "$$(uname -s 2>/dev/null)" = "Linux" ]; then \
		$(CARGO) check --workspace --all-targets --locked; \
	elif command -v rustup >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -qx 'x86_64-unknown-linux-gnu'; then \
		$(CARGO) check --workspace --locked --target x86_64-unknown-linux-gnu; \
	elif command -v wsl >/dev/null 2>&1 && wsl -- bash -lc 'command -v cargo >/dev/null 2>&1' >/dev/null 2>&1; then \
		wsl -- bash -lc 'cargo check --workspace --all-targets --locked'; \
	else \
		echo "linux-check prerequisite not installed: add target via 'rustup target add x86_64-unknown-linux-gnu' or run inside WSL/Docker Linux toolchain."; \
	fi

gate-auto:
	$(CARGO) run --locked -p xtask -- gate-auto

verify: fmt clippy arch-check schema-check openapi-check surface-check doccheck test cold-check
