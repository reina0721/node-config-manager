SHELL := /bin/sh
CARGO ?= cargo

.PHONY: help fmt clippy deny arch-check schema-check openapi-export openapi-check surface-check surface-record doccheck test test-integration-feat cold-check verify

help:
	@echo "Targets: fmt, clippy, deny, arch-check, schema-check, openapi-export, openapi-check, surface-check, surface-record, doccheck, test, cold-check, verify"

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
	$(CARGO) check --locked -p nodectl-assemble --no-default-features

verify: fmt clippy arch-check schema-check openapi-check surface-check doccheck test cold-check
