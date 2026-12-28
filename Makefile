# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# ---- Configuration ----
# Requires GNU Make 4.0+ (abspath). Portable per OP-017: run from any dir via
# make -f <path/to/Makefile> <target>
MKFILE_DIR := $(abspath $(lastword $(MAKEFILE_LIST)))
MKFILE_DIR := $(patsubst %/,%,$(dir $(MKFILE_DIR)))
SCRIPTS_DIR := $(MKFILE_DIR)/scripts
REUSE_SCRIPT := $(SCRIPTS_DIR)/ensure-reuse.sh
COVERAGE_SCRIPT := $(SCRIPTS_DIR)/coverage.sh
FUZZ_SCRIPT := $(SCRIPTS_DIR)/fuzz.sh
LINT_PYTHON_SCRIPT := $(SCRIPTS_DIR)/lint-python.sh
MAKE_RUN_LEAF := $(SCRIPTS_DIR)/lib/make-run-leaf.sh
# Leaf recipes that print tool output (check-* gates and cargo build prereqs)
# should use MAKE_RUN_LEAF so CI brief mode (VLZ_CHECK_BRIEF=1 via
# scripts/run-check.sh) suppresses success chatter. Do not wrap lint-python
# (per-scanner status lives in lint-python.sh). Check-reachable helpers
# invoked as prerequisites or via $(MAKE) must still prefix recipes with @;
# tool commands need MAKE_RUN_LEAF (see tests/scripts/makefile_graph.py).
VENV_LINT := $(MKFILE_DIR)/.venv-lint
VENV_REUSE := $(MKFILE_DIR)/.venv-reuse
VENV_TEST := $(MKFILE_DIR)/.venv-test
# Pip/venv temp under target/ avoids /tmp quota partial installs (broken coverage htmlfiles).
PIP_TMPDIR := $(MKFILE_DIR)/target/tmp-pip
# Override for CI or a pinned binary (NFR-009, SEC-012).
CARGO_DENY ?= cargo deny
# Match scripts/lib/check-quiet-env.sh (quiet log during cargo test).
VLZ_QUIET_LOG_ENV := RUST_LOG=off RUST_LOG_STYLE=never
# Deterministic default linker toolchain; users can override at invocation:
#   CC=clang RUSTFLAGS="-Clink-arg=-fuse-ld=lld" make debug
CC ?= gcc
VLZ_LINKER_RUSTFLAG ?= -Clink-arg=-fuse-ld=bfd
RUSTFLAGS ?= $(VLZ_LINKER_RUSTFLAG)
# Recursive $(MAKE) calls share this repo; suppress Entering/Leaving directory noise.
MAKEFLAGS += --no-print-directory
# clean targets use +stable so a broken rust-toolchain.toml install cannot block
# removing target/ and coverage data (cargo clean does not need the pin).
CARGO_FOR_CLEAN ?= cargo +stable

.PHONY: help all debug release
.PHONY: setup setup-hooks setup-dev-tools setup-system-deps
.PHONY: setup-cargo-deny setup-cargo-about setup-cargo-llvm-cov setup-cargo-afl
.PHONY: check check-parallel check-fast check-fast-parallel check-pr check-slow check-dco check-signatures
.PHONY: check-headers check-header-duplicates headers
.PHONY: update-doc-diagrams check-doc-diagrams
.PHONY: cargo-check cargo-check-locked cargo-test cargo-test-mem cargo-test-fips204 unit-tests test-scripts
.PHONY: fmt fmt-check clippy
.PHONY: lint-python lint-shell super-linter super-linter-full
.PHONY: fuzz fuzz-changed fuzz-extended fuzz-then-coverage coverage coverage-quick
.PHONY: coverage-quick-rust coverage-quick-python coverage-new-rust-check coverage-extended
.PHONY: generate-config-example check-config-docs
.PHONY: generate-manpages check-manpages
.PHONY: generate-completions completions completions-release check-completions
.PHONY: generate-packaging check-packaging check-obs-signing
.PHONY: release-preflight release-verify-upload release-tag-push release-tag-move
.PHONY: sync-vlz-crate-assets check-crates-publish check-distro-rust
.PHONY: sync-rpm-specs check-rpm-spec-sync
.PHONY: check-obs-packaging check-super-linter-native obs-upload-dry-run
.PHONY: sync-license-config check-license-config sync-deny-skips check-deny-skips deny-check
.PHONY: generate-third-party-licenses generate-third-party-licenses-docker
.PHONY: check-third-party-licenses
.PHONY: sync-upload-sarif-example check-upload-sarif-example
.PHONY: check-github-action-pin-comments
.PHONY: check-renovate-rust-constraint
.PHONY: check-ci-tool-pins
.PHONY: check-fuzz-target-parity
.PHONY: cli-contract

.PHONY: benchmark-gate
.PHONY: check-public-repo-pins public-repo-benchmark
.PHONY: check-reproducible-build
.PHONY: check-report-schema
.PHONY: deb rpm aur apk docker
.PHONY: install clean distclean dist

.DEFAULT_GOAL := help

# ---- Help ----
help:
	@echo "verilyze development targets:"
	@echo ""
	@echo "  Onboarding:"
	@echo "    make setup       - Check system deps + bootstrap dev tools and Python venvs"
	@echo "    make setup-dev-tools - Install cargo-deny/about/llvm-cov/afl if missing"
	@echo "    make setup-hooks - Install git hooks (REUSE headers, DCO signoff, signature check)"
	@echo ""
	@echo "  Quick iteration:"
	@echo "    make cargo-check - Run cargo check"
	@echo "    make cargo-check-locked - Run cargo check --locked (dependency manifest changes)"
	@echo "    make debug       - Build debug binary (after check-headers)"
	@echo "    make unit-tests  - Run cargo test + mem and fips204 feature tests + script tests"
	@echo ""
	@echo "  Full CI check:"
	@echo "    make check       - Headers, build, fmt, clippy, cargo-deny, fuzz-changed, coverage-quick, lint"
	@echo "    make -j check    - Same, faster (runs independent targets in parallel)"
	@echo "    make check-fast  - Headers, build, fmt, clippy, cargo-deny, lint only (~2-4 min)"
	@echo "    make check-pr    - check-fast then coverage-quick (production PR gate; sequential)"
	@echo "    make check-slow  - Fuzz-changed + coverage-quick only (~5-10+ min)"
	@echo "    make check-dco   - Verify commits have DCO signoff (before push)"
	@echo "    make check-signatures - Verify commits are signed (before push)"
	@echo ""
	@echo "  Lint:"
	@echo "    make check-headers     - Verify REUSE headers (lint + no duplicates)"
	@echo "    make check-header-duplicates - Verify no duplicate copyright holders"
	@echo "    make headers           - Add/update headers (mutates files)"
	@echo "    make update-doc-diagrams - Embed Mermaid diagrams into README/CONTRIBUTING"
	@echo "    make check-doc-diagrams  - Verify diagram content is in sync"
	@echo "    make generate-config-example - Generate verilyze.conf.example, docs, man page"
	@echo "    make generate-manpages - Generate CLI man page (man/vlz.1)"
	@echo "    make check-manpages - Verify CLI man page is in sync"
	@echo "    make check-config-docs   - Verify config docs are in sync"
	@echo "    make generate-completions - Generate shell completions (bash, zsh, fish)"
	@echo "    make check-completions   - Verify completions are in sync"
	@echo "    make generate-packaging  - Update packaging specs with version from Cargo.toml"
	@echo "    make release-preflight  - CHANGELOG, OBS, packaging, upload round-trip"
	@echo "    make check-crates-publish - crates.io manifest/package validation"
	@echo "    make check-distro-rust   - Verify MSRV fits Rust on enabled distro targets"
	@echo "    make sync-vlz-crate-assets - Sync vlz crate assets for crates.io"
	@echo "    make release-tag-push TAG=vX.Y.Z - Signed tag + push tag only"
	@echo "    make release-tag-move TAG=vX.Y.Z - Retarget signed tag if no channel published"
	@echo "    make check-packaging     - Verify packaging versions are in sync"
	@echo "    make sync-rpm-specs      - Regenerate local RPM spec from OBS RPM spec"
	@echo "    make check-rpm-spec-sync - Verify local RPM spec matches OBS-derived output"
	@echo "    make check-obs-signing   - Verify OBS signing key metadata"
	@echo "    make obs-upload-dry-run  - Build OBS source artifacts locally (no upload)"
	@echo "    make sync-license-config - Sync deny.toml [licenses] allow to about.toml accepted"
	@echo "    make check-license-config - Verify about.toml accepted matches deny.toml"
	@echo "    make sync-deny-skips    - Sync deny.toml [bans.skip] pins with Cargo.lock"
	@echo "    make check-deny-skips   - Verify deny.toml skip pins match Cargo.lock"
	@echo "    make deny-check       - cargo deny check (licenses, advisories, bans, sources)"
	@echo "    make generate-third-party-licenses - Generate THIRD-PARTY-LICENSES for packaging"
	@echo "    make check-third-party-licenses - Verify THIRD-PARTY-LICENSES is up to date"
	@echo "    make generate-sbom    - Generate workspace SBOM under sbom/v1/ (SEC-019)"
	@echo "    make check-sbom       - Verify committed SBOM is up to date"
	@echo "    make sync-upload-sarif-example - Sync example workflow upload-sarif pin"
	@echo "    make check-upload-sarif-example - Verify example pin matches supply-chain"
	@echo "    make check-github-action-pin-comments - Require # vX.Y.Z on action digest pins"
	@echo "    make check-renovate-rust-constraint - Verify renovate.json rust pin matches toolchain"
	@echo "    make check-ci-tool-pins - Verify CI cargo tools read the shared pin file"
	@echo "    make check-fuzz-target-parity - AFL and cargo-fuzz target name parity"
	@echo "    make generate-pylock-dev - Generate pylock.dev.toml (PEP 751, pip >= 25.1)"
	@echo "    make check-pylock-dev  - Offline validate committed pylock.dev.toml"

	@echo "    make check-report-schema - Validate JSON report schema (DOC-005)"
	@echo "    make check-public-repo-pins - Offline W5-4 public-repo pin file check"
	@echo "    make public-repo-benchmark - W5-4 live public-repo proof (nightly/manual)"
	@echo "    make check-reproducible-build - Two clean release builds; SHA-256 match (NFR-006)"
	@echo "    make fmt-check      - Verify Rust formatting (cargo fmt --check)"
	@echo "    make fmt           - Auto-format Rust code (cargo fmt)"
	@echo "    make clippy        - Run Clippy lints (all-targets, all-features)"
	@echo "    make lint-python   - modern-style, black, pylint, mypy, bandit"
	@echo "    make lint-shell    - ShellCheck (requires shellcheck)"
	@echo "    make super-linter  - super-linter slim (Docker; incremental)"
	@echo "    make super-linter-full - super-linter slim full tree (like nightly CI)"
	@echo ""
	@echo "  Advanced (slower):"
	@echo "    make fuzz         - AFL fuzz smoke test (needs cargo-afl, AFL++)"
	@echo "    make fuzz-changed  - Fuzz only targets for changed code (skip if none)"
	@echo "    make fuzz-extended - Fuzz all targets, extended timeout (30 min each)"
	@echo "    make coverage     - Coverage report (runs fuzz first; needs cargo-llvm-cov)"
	@echo "    make coverage-quick - Coverage without fuzz (faster dev iteration)"
	@echo "    make coverage-quick-rust - Rust coverage only (ship-pr scoped gate)"
	@echo "    make coverage-quick-python - Python coverage only (ship-pr scoped gate)"
	@echo "    make coverage-new-rust-check - Ship-pr gate for new .rs files (95/90/95)"
	@echo "    make coverage-extended - Nightly coverage (fuzz + optional features)"
	@echo "    make cli-contract - CLI contract vs built/installed vlz"
	@echo "                       (CLI_CONTRACT_MODE=smoke|full;"
	@echo "                       CLI_CONTRACT_BINARY=/path/to/vlz)"
	@echo ""
	@echo "  Packaging (OP-013):"
	@echo "    make deb        - Build .deb package (needs cargo-deb)"
	@echo "    make rpm        - Build .rpm package (needs rpmbuild)"
	@echo "    make aur        - Build AUR tarball + PKGBUILD (needs cargo-aur)"
	@echo "    make apk        - Build Alpine APK (needs abuild, Alpine env)"
	@echo "    make docker     - Build Docker image (needs docker)"
	@echo "    make dist       - Build local Linux platform archive under dist/"
	@echo ""
	@echo "  Clean:"
	@echo "    make clean      - Remove build artifacts, reports"
	@echo "    make distclean  - clean + remove venvs"
	@echo ""
	@echo "  Other:"
	@echo "    make all       - Build release-ready (debug build)"
	@echo "    make release   - Build release binary"
	@echo "    make install   - Install binary, config example, man page (PREFIX=/usr/local)"

# ---- Setup & environment ----
# Prepare dev environment: bootstrap Python venvs and non-system Rust CLI tools.
# System deps (rust, python3, shellcheck, gitleaks, afl++) must be installed
# separately; see CONTRIBUTING.md "Quick setup".
setup: setup-system-deps setup-dev-tools $(VENV_LINT)/bin/black venv-test-ready
ifeq ($(filter setup,$(MAKECMDGOALS)),setup)
	@echo "Dev environment ready. Run: make check"
	@echo "Recommended:"
	@echo "  make setup-hooks # git hooks (REUSE headers, DCO signoff, signature check)"
	@echo "  make fuzz # needs cargo-afl, AFL++"
	@echo "  make coverage # runs fuzz first; needs cargo-llvm-cov"
	@echo "  make coverage-quick # coverage without fuzz (faster)"
	@echo "  make coverage-extended # nightly: optional features + badges"
endif

setup-hooks:
	$(SCRIPTS_DIR)/install-hooks.sh

setup-system-deps:
	@command -v python3 >/dev/null 2>&1 || \
		(echo "ERROR: python3 is required. Install via your OS package manager." >&2 && exit 1)
	@command -v cargo >/dev/null 2>&1 || \
		(echo "ERROR: cargo is required. Install rustup from https://rustup.rs/." >&2 && exit 1)
	@command -v gcc >/dev/null 2>&1 || \
		(echo "ERROR: gcc is required for default Makefile linker settings." >&2 && exit 1)
	@command -v ld.bfd >/dev/null 2>&1 || \
		(echo "ERROR: ld.bfd is required for default Makefile linker settings." >&2 && exit 1)
	@command -v shellcheck >/dev/null 2>&1 || \
		(echo "ERROR: shellcheck is required for make check." >&2 && \
		 echo "Install hint (Debian/Ubuntu): sudo apt install shellcheck" >&2 && \
		 echo "Install hint (Fedora): sudo dnf install ShellCheck" >&2 && \
		 echo "Install hint (openSUSE): sudo zypper install ShellCheck" >&2 && \
		 exit 1)
	@command -v gitleaks >/dev/null 2>&1 || \
		(cd "$(MKFILE_DIR)" && PYTHONPATH="$(MKFILE_DIR)" python3 -c \
		'from scripts.gitleaks_native import report_missing_gitleaks; \
		raise SystemExit(report_missing_gitleaks())')

setup-dev-tools: setup-cargo-deny setup-cargo-about setup-cargo-llvm-cov setup-cargo-afl

setup-cargo-deny:
	@$(MAKE_RUN_LEAF) setup-cargo-deny -- bash -c 'source "$(SCRIPTS_DIR)/lib/ci-tool-versions.sh" && ver=$$(vlz_ci_tool_version CARGO_DENY_VERSION) && \
	if ! command -v cargo-deny >/dev/null 2>&1 \
		|| ! cargo deny --version 2>/dev/null | grep -Fq "$$ver"; then \
		cargo install cargo-deny --locked --version "$$ver" --force; \
	fi'

setup-cargo-about:
	@$(MAKE_RUN_LEAF) setup-cargo-about -- bash -c 'source "$(SCRIPTS_DIR)/lib/ci-tool-versions.sh" && ver=$$(vlz_ci_tool_version CARGO_ABOUT_VERSION) && \
	if ! command -v cargo-about >/dev/null 2>&1 \
		|| ! cargo-about --version 2>/dev/null | grep -Fq "$$ver"; then \
		cargo install cargo-about --locked --version "$$ver" --features cli --force; \
	fi'

setup-cargo-llvm-cov:
	@$(MAKE_RUN_LEAF) setup-cargo-llvm-cov -- bash -c 'source "$(SCRIPTS_DIR)/lib/ci-tool-versions.sh" && ver=$$(vlz_ci_tool_version CARGO_LLVM_COV_VERSION) && \
	if ! command -v cargo-llvm-cov >/dev/null 2>&1 \
		|| ! cargo llvm-cov --version 2>/dev/null | grep -Fq "$$ver"; then \
		cargo install cargo-llvm-cov --locked --version "$$ver" --force; \
	fi'

setup-cargo-afl:
	@$(MAKE_RUN_LEAF) setup-cargo-afl -- bash -c 'source "$(SCRIPTS_DIR)/lib/ensure-cargo-afl.sh" && vlz_ensure_cargo_afl'

# ---- Headers ----
# check-header-duplicates: verify no duplicate copyright holders per .mailmap (DOC-013)
check-header-duplicates:
	@$(MAKE_RUN_LEAF) check-header-duplicates -- bash -c 'cd "$(MKFILE_DIR)" && PYTHONPATH="$(MKFILE_DIR)" python3 "$(SCRIPTS_DIR)/check_header_duplicates.py"'

# check-headers: verify REUSE compliance + no duplicate copyright holders
check-headers: check-header-duplicates
	@$(MAKE_RUN_LEAF) check-headers -- "$(REUSE_SCRIPT)" lint

# headers: add headers to covered text files (mutates files)
headers:
	python3 $(SCRIPTS_DIR)/update_headers.py

# ---- Build ----
cargo-check:
	@$(MAKE_RUN_LEAF) cargo-check -- bash -c 'cd "$(MKFILE_DIR)" && cargo check'

cargo-check-locked:
	@$(MAKE_RUN_LEAF) cargo-check-locked -- bash -c 'cd "$(MKFILE_DIR)" && cargo check --locked'

# Binary path: use cargo metadata to respect CARGO_TARGET_DIR.
VLZ_DEBUG := $(shell cd "$(MKFILE_DIR)" && cargo metadata --no-deps --format-version 1 2>/dev/null | \
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | head -1)/debug/vlz
VLZ_RELEASE := $(shell cd "$(MKFILE_DIR)" && cargo metadata --no-deps --format-version 1 2>/dev/null | \
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | head -1)/release/vlz

# Implicit rule: when completions need the binary, build it.
$(VLZ_DEBUG):
	@$(MAKE_RUN_LEAF) vlz-debug -- bash -c 'cd "$(MKFILE_DIR)" && cargo build -p vlz'

debug: check-headers
	@$(MAKE) -C "$(MKFILE_DIR)" -f "$(MKFILE_DIR)/Makefile" generate-manpages
	@$(MAKE_RUN_LEAF) debug-cargo -- bash -c 'cd "$(MKFILE_DIR)" && cargo build'
	@$(MAKE) -C "$(MKFILE_DIR)" -f "$(MKFILE_DIR)/Makefile" completions

release: check-headers
	@$(MAKE) -C "$(MKFILE_DIR)" -f "$(MKFILE_DIR)/Makefile" generate-manpages
	@$(MAKE_RUN_LEAF) release-cargo -- bash -c \
	  'cd "$(MKFILE_DIR)" && source "$(SCRIPTS_DIR)/lib/reproducible-build-env.sh" && \
	  export RUSTFLAGS="$(RUSTFLAGS) -Dwarnings" && \
	  vlz_apply_reproducible_build_env "$(MKFILE_DIR)" && \
	  cargo build --release --locked'

# ---- Shell completions (FR-028) ----
# Incremental: regenerate when the debug binary is newer than the stamp.
# Stamp avoids running generate_completions.sh once per completion file
# (Make 4.0+; no grouped-target &: which needs 4.3+).
# Touch the stamp only after a successful generate so a failed run retries.
# Uses scripts/generate_completions.sh (DRY: same script used by packaging).
# Always `cargo build -p vlz` (default features) so a prior
# `cargo test --features testing` binary cannot leak mock provider names.
GENERATE_COMPLETIONS = cd "$(MKFILE_DIR)" && cargo build -p vlz && "$(SCRIPTS_DIR)/generate_completions.sh" "$(VLZ_DEBUG)"

completions: completions/.generated

completions/.generated: $(VLZ_DEBUG)
	@mkdir -p "$(MKFILE_DIR)/completions"
	@$(MAKE_RUN_LEAF) generate-completions -- bash -c '$(GENERATE_COMPLETIONS)'
	@touch "$@"

generate-completions: $(VLZ_DEBUG)
	@mkdir -p "$(MKFILE_DIR)/completions"
	@$(MAKE_RUN_LEAF) generate-completions -- bash -c '$(GENERATE_COMPLETIONS)'
	@touch "$(MKFILE_DIR)/completions/.generated"

# Completions from release binary; used by packaging targets (deb, etc.).
completions-release: release
	@cd "$(MKFILE_DIR)" && $(SCRIPTS_DIR)/generate_completions.sh "$(VLZ_RELEASE)"
	@touch "$(MKFILE_DIR)/completions/.generated"

check-completions: debug
	@$(MAKE_RUN_LEAF) check-completions -- bash -c 'cd "$(MKFILE_DIR)" && git diff --exit-code completions/ || (echo "Completions out of sync; run make generate-completions and commit." && exit 1)'

# ---- Tests ----
cargo-test:
	@$(MAKE_RUN_LEAF) cargo-test -- bash -c 'cd "$(MKFILE_DIR)" && \
	  if [ "$${VLZ_CHECK_VERBOSE:-}" = "1" ]; then \
	    RUST_LOG=info RUST_LOG_STYLE=auto cargo test --features vlz/testing; \
	  else \
	    $(VLZ_QUIET_LOG_ENV) cargo test --features vlz/testing --quiet; \
	  fi'

# Mem / Docker CVE-cache feature matrix (FR-015 portable ignore + ephemeral cache).
cargo-test-mem:
	@$(MAKE_RUN_LEAF) cargo-test-mem -- bash -c 'cd "$(MKFILE_DIR)" && \
	  $(VLZ_QUIET_LOG_ENV) cargo test -p vlz --no-default-features \
	    --features "testing,mem,python" \
	    --test mem_cache_ignore --test minimal_features'

# SEC-005 cache seal matrix: ML-DSA-65 keys and real-binary verify/migrate.
cargo-test-fips204:
	@$(MAKE_RUN_LEAF) cargo-test-fips204 -- bash -c 'cd "$(MKFILE_DIR)" && \
	  $(VLZ_QUIET_LOG_ENV) cargo test -p vlz-integrity --features fips204 --quiet && \
	  $(VLZ_QUIET_LOG_ENV) cargo test -p vlz --features testing,integrity-fips204 \
	    --test cache_integrity --quiet'

# Bootstrap .venv-test with pytest and pytest-cov (NFR-021).
# flock: parallel check leaves (venv-test-ready) must not rm -rf the venv
# while another leaf is importing pytest (check-report-schema race).
$(VENV_TEST)/bin/pytest:
	@mkdir -p "$(MKFILE_DIR)/target"
	@$(MAKE_RUN_LEAF) venv-test -- flock "$(MKFILE_DIR)/target/venv-test.lock" bash -c ' \
	  if [ -x "$(VENV_TEST)/bin/pytest" ] && \
	        "$(VENV_TEST)/bin/python" -m pytest --version >/dev/null 2>&1 && \
	        "$(VENV_TEST)/bin/codespell" --version >/dev/null 2>&1 && \
	        "$(VENV_TEST)/bin/python" -c "import jsonschema" 2>/dev/null && \
	        "$(VENV_TEST)/bin/python" -c "import pathlib, coverage; p=pathlib.Path(coverage.__file__).resolve().parent/\"htmlfiles\"/\"index.html\"; assert p.is_file(), p" 2>/dev/null; then \
	  	exit 0; \
	  fi; \
	  rm -rf "$(VENV_TEST)"; \
	  mkdir -p "$(PIP_TMPDIR)"; \
	  TMPDIR="$(PIP_TMPDIR)" python3 -m venv "$(VENV_TEST)"; \
	  cd "$(MKFILE_DIR)" && TMPDIR="$(PIP_TMPDIR)" "$(VENV_TEST)/bin/pip" install ".[dev]" \
	'

# Re-run .venv-test health check even when $(VENV_TEST)/bin/pytest exists (stale cache).
.PHONY: venv-test-ready
venv-test-ready:
	@$(MAKE) --always-make $(VENV_TEST)/bin/pytest

test-scripts: venv-test-ready
	@$(MAKE_RUN_LEAF) test-scripts -- bash -c 'cd "$(MKFILE_DIR)" && $(VENV_TEST)/bin/python -m pytest tests/scripts/'

unit-tests: cargo-test cargo-test-mem cargo-test-fips204 test-scripts

# CLI contract against an installed or built binary. Not part of make check:
# PR/nightly GitHub jobs own the three-OS matrix (see cli-contract.yml).
cli-contract:
	@$(MAKE_RUN_LEAF) cli-contract -- "$(SCRIPTS_DIR)/cli-contract.sh"

# ---- Lint ----
# Bootstrap .venv-lint with linters if missing
$(VENV_LINT)/bin/black:
	@if [ -x "$(VENV_LINT)/bin/black" ] && \
	      "$(VENV_LINT)/bin/black" --version >/dev/null 2>&1 && \
	      "$(VENV_LINT)/bin/pylint" --version >/dev/null 2>&1 && \
	      "$(VENV_LINT)/bin/mypy" --version >/dev/null 2>&1 && \
	      "$(VENV_LINT)/bin/bandit" --version >/dev/null 2>&1 && \
	      "$(VENV_LINT)/bin/codespell" --version >/dev/null 2>&1; then \
		exit 0; \
	fi
	@rm -rf $(VENV_LINT)
	@mkdir -p $(PIP_TMPDIR)
	@$(MAKE_RUN_LEAF) venv-lint -- bash -c 'TMPDIR="$(PIP_TMPDIR)" python3 -m venv "$(VENV_LINT)" && cd "$(MKFILE_DIR)" && TMPDIR="$(PIP_TMPDIR)" "$(VENV_LINT)/bin/pip" install ".[dev]"'

# lint-python: modern-style, black, pylint, mypy, bandit (aggregates failures; NFR-021)
lint-python: $(VENV_LINT)/bin/black
	@$(LINT_PYTHON_SCRIPT)

# lint-shell: ShellCheck (NFR-022). Requires shellcheck. Run from scripts/ so
# shellcheck source= paths in repo scripts resolve; -x follows sourced libs.
lint-shell:
	@$(MAKE_RUN_LEAF) lint-shell -- bash -c 'cd "$(SCRIPTS_DIR)" && shellcheck -x *.sh lib/*.sh && shellcheck "$(MKFILE_DIR)/completions/vlz.bash" && shellcheck "$(MKFILE_DIR)/.cursor/skills/verilyze-ship-pr/scripts/ship-pr.sh" "$(MKFILE_DIR)"/.github/actions/*/*.sh'

# super-linter: Docker slim image; VALIDATE_ALL_CODEBASE=false (changed files only).
super-linter:
	cd "$(MKFILE_DIR)" && VALIDATE_ALL_CODEBASE=false $(SCRIPTS_DIR)/super-linter.sh

# super-linter-full: full tree scan (parity with scheduled GitHub workflow).
super-linter-full:
	cd "$(MKFILE_DIR)" && VALIDATE_ALL_CODEBASE=true $(SCRIPTS_DIR)/super-linter.sh

# fmt-check: verify Rust formatting without changes (used by make check)
fmt-check:
	@$(MAKE_RUN_LEAF) fmt-check -- bash -c 'cd "$(MKFILE_DIR)" && cargo fmt --check'

# fmt: auto-format Rust code (run locally; CI uses fmt-check)
fmt:
	cd "$(MKFILE_DIR)" && cargo fmt

# clippy: Rust linter; fail on all warnings (NFR-008)
clippy:
	@$(MAKE_RUN_LEAF) clippy -- bash -c 'cd "$(MKFILE_DIR)" && RUSTFLAGS="$(RUSTFLAGS) -Dwarnings" cargo clippy --all-targets --all-features'

# ---- Advanced (fuzz, coverage) ----
# fuzz: AFL smoke test (NFR-020, SEC-017). Requires cargo-afl and AFL++.
fuzz:
	@$(MAKE_RUN_LEAF) fuzz -- "$(FUZZ_SCRIPT)"

# fuzz-changed: run only targets whose mapped files changed; skip if none.
# Does not depend on debug: fuzz.sh resolves targets before AFL bootstrap.
fuzz-changed:
	@$(MAKE_RUN_LEAF) fuzz-changed -- "$(FUZZ_SCRIPT)" --changed

# fuzz-extended: run all targets with extended timeout (FUZZ_TIMEOUT=1800 by default).
fuzz-extended:
	@$(MAKE_RUN_LEAF) fuzz-extended -- "$(FUZZ_SCRIPT)" --extended

# coverage: Rust + script coverage; runs fuzz first (cargo-llvm-cov + AFL, NFR-012, NFR-020)
# coverage-quick: same but skips fuzz for faster dev iteration
# Prereqs: cargo-llvm-cov, rustup stable + llvm-tools, .venv-test (via setup)
coverage: setup fuzz
	$(COVERAGE_SCRIPT)

coverage-quick: setup
	@$(MAKE_RUN_LEAF) coverage-quick -- "$(COVERAGE_SCRIPT)"

coverage-quick-rust: setup
	VLZ_COVERAGE_SCOPE=rust $(COVERAGE_SCRIPT)

coverage-quick-python: venv-test-ready
	VLZ_COVERAGE_SCOPE=python $(COVERAGE_SCRIPT)

# Ship-pr only: stricter per-file gate for newly added Rust files (not in make check).
coverage-new-rust-check: venv-test-ready
	@cd "$(MKFILE_DIR)" && PYTHONPATH=. $(VENV_TEST)/bin/python \
	  scripts/coverage_new_rust_check.py reports/cobertura-rust.xml \
	  --git-base origin/main

# coverage-extended: default coverage plus optional-feature and minimal-feature
# test passes (perf-instrumentation, python-tier-d, no-default-features). Used by
# nightly badge publishing; PR CI stays on coverage-quick / make coverage.
coverage-extended: setup fuzz
	$(SCRIPTS_DIR)/coverage-extended.sh

# fuzz-then-coverage: run fuzz-changed before coverage-quick. make -j check must not
# run cargo afl and cargo llvm-cov in parallel (shared target/; mixed RUSTFLAGS; rustc SIGILL).
fuzz-then-coverage:
	@$(MAKE) fuzz-changed
	@$(MAKE) coverage-quick

# ---- Doc diagrams ----
# Embed Mermaid diagrams from architecture/*.mmd into README and CONTRIBUTING
update-doc-diagrams:
	python3 $(SCRIPTS_DIR)/embed-diagrams.py README.md CONTRIBUTING.md

check-doc-diagrams:
	@$(MAKE_RUN_LEAF) check-doc-diagrams -- python3 "$(SCRIPTS_DIR)/embed-diagrams.py" --check README.md CONTRIBUTING.md

# generate-config-example: produce verilyze.conf.example, docs/configuration.md, man/verilyze.conf.5
# Uses .venv-test for pytest (generate_config_example uses stdlib tomllib).
generate-config-example: debug $(VENV_TEST)/bin/pytest
	$(VENV_TEST)/bin/python $(SCRIPTS_DIR)/generate_config_example.py

# generate-manpages: produce man/vlz.1 from the Clap CLI definition.
# Use a unique temp file so parallel make jobs do not race.
generate-manpages:
	@$(MAKE_RUN_LEAF) generate-manpages -- bash -c 'cd "$(MKFILE_DIR)" && TMP_MANPAGE="$$(mktemp man/vlz.1.tmp.XXXXXX)" && \
		if [ "$${VLZ_CHECK_VERBOSE:-}" = "1" ]; then \
		  cargo run -p vlz --bin vlz-manpage-gen --features manpage-gen > "$$TMP_MANPAGE"; \
		else \
		  cargo run -q -p vlz --bin vlz-manpage-gen --features manpage-gen > "$$TMP_MANPAGE"; \
		fi && mv "$$TMP_MANPAGE" man/vlz.1'
	@$(MAKE) sync-vlz-crate-assets

# check-manpages: verify CLI man page is in sync (CI/local).
check-manpages: generate-manpages
	@$(MAKE_RUN_LEAF) check-manpages -- bash -c 'cd "$(MKFILE_DIR)" && git diff --exit-code man/vlz.1 || (echo "man/vlz.1 is out of sync. Run: make generate-manpages" && exit 1)'

# check-config-docs: verify config docs and published vlz assets are in sync (CI)
check-config-docs: debug $(VENV_TEST)/bin/pytest
	@$(MAKE_RUN_LEAF) check-config-docs -- bash -c '$(SCRIPTS_DIR)/sync-vlz-crate-assets.sh --check && "$(VENV_TEST)/bin/python" "$(SCRIPTS_DIR)/generate_config_example.py" --check'

# generate-packaging: Update APKBUILD, PKGBUILD, and the OBS RPM spec (version
# and MSRV BuildRequires from Cargo.toml), then sync the local RPM spec.
# Run after bumping version or rust-version; required before make apk.
generate-packaging:
	PYTHONPATH="$(MKFILE_DIR)" python3 $(SCRIPTS_DIR)/generate_packaging_versions.py
	python3 $(SCRIPTS_DIR)/sync_rpm_specs.py

# check-packaging: Verify packaging spec versions match Cargo.toml.
check-packaging: check-rpm-spec-sync
	@$(MAKE_RUN_LEAF) check-packaging -- bash -c 'cd "$(MKFILE_DIR)" && PYTHONPATH="$(MKFILE_DIR)" python3 "$(SCRIPTS_DIR)/generate_packaging_versions.py" --check'

# sync-rpm-specs: Regenerate local RPM spec from OBS RPM spec source of truth.
sync-rpm-specs:
	python3 $(SCRIPTS_DIR)/sync_rpm_specs.py

# check-rpm-spec-sync: Ensure local RPM spec is synced from OBS RPM spec.
check-rpm-spec-sync:
	@$(MAKE_RUN_LEAF) check-rpm-spec-sync -- python3 "$(SCRIPTS_DIR)/sync_rpm_specs.py" --check

# check-obs-packaging: Verify OBS packaging metadata consistency.
check-obs-packaging:
	@$(MAKE_RUN_LEAF) check-obs-packaging -- "$(SCRIPTS_DIR)/check-obs-packaging.sh"

# check-super-linter-native: ENV key order, Checkov skip, codespell, gitleaks
# (no Docker). Requires host gitleaks (see setup-system-deps).
check-super-linter-native: venv-test-ready
	@$(MAKE_RUN_LEAF) check-super-linter-native -- "$(SCRIPTS_DIR)/check-super-linter-native.sh"

# check-obs-signing: Verify OBS project signing key metadata.
check-obs-signing:
	$(SCRIPTS_DIR)/check-obs-signing.sh

# obs-upload-dry-run: Build verilyze tarball, vendor.tar.zst, and spec without osc.
# Override VERSION= when testing a non-workspace version.
ifndef VERSION
VERSION := $(shell python3 -c "import tomllib; print(tomllib.load(open('Cargo.toml','rb'))['workspace']['package']['version'])")
endif
obs-upload-dry-run:
	$(SCRIPTS_DIR)/obs-upload-release-sources.sh --version "$(VERSION)" --dry-run

# sync-license-config: Copy deny.toml [licenses] allow to about.toml accepted.
sync-license-config:
	cd "$(MKFILE_DIR)" && python3 $(SCRIPTS_DIR)/sync_license_config.py

# check-license-config: Fail if about.toml accepted is out of sync with deny.toml.
check-license-config:
	@$(MAKE_RUN_LEAF) check-license-config -- bash -c 'cd "$(MKFILE_DIR)" && python3 "$(SCRIPTS_DIR)/sync_license_config.py" --check'

# sync-deny-skips: Align deny.toml [bans.skip] version pins with Cargo.lock.
sync-deny-skips:
	cd "$(MKFILE_DIR)" && python3 $(SCRIPTS_DIR)/sync_deny_skips.py

# check-deny-skips: Fail when bans.skip pins drift from Cargo.lock.
check-deny-skips:
	@$(MAKE_RUN_LEAF) check-deny-skips -- bash -c 'cd "$(MKFILE_DIR)" && python3 "$(SCRIPTS_DIR)/sync_deny_skips.py" --check'

# check-renovate-rust-constraint: Fail when constraints.rust drifts from
# rust-toolchain.toml channel (Renovate Containerbase install pin).
check-renovate-rust-constraint:
	@$(MAKE_RUN_LEAF) check-renovate-rust-constraint -- bash -c 'cd "$(MKFILE_DIR)" && PYTHONPATH=. python3 "$(SCRIPTS_DIR)/renovate_rust_constraint.py" --check'

# deny-check: dependency policy via deny.toml (NFR-009, SEC-012).
deny-check:
	@$(MAKE_RUN_LEAF) deny-check -- bash -c 'cd "$(MKFILE_DIR)" && $(CARGO_DENY) check'

# generate-third-party-licenses: Produce THIRD-PARTY-LICENSES for Docker and packages.
# Syncs license config first, then runs cargo-about (scripts/generate-third-party-
# licenses.sh). Uses cargo-about (cargo install cargo-about). Docker variant:
# --no-default-features --features docker.
generate-third-party-licenses:
	$(SCRIPTS_DIR)/generate-third-party-licenses.sh

generate-third-party-licenses-docker:
	$(SCRIPTS_DIR)/generate-third-party-licenses.sh --docker

# check-third-party-licenses: Regenerate THIRD-PARTY-LICENSES and fail if it differs from committed.
check-third-party-licenses:
	@$(MAKE_RUN_LEAF) check-third-party-licenses -- bash -c '$(SCRIPTS_DIR)/generate-third-party-licenses.sh && cd "$(MKFILE_DIR)" && git diff --exit-code THIRD-PARTY-LICENSES || (echo "THIRD-PARTY-LICENSES is out of sync. Run: make generate-third-party-licenses" && exit 1)'

# sync-upload-sarif-example: align examples/github-action-vlz-scan.yml with supply-chain.yml.
sync-upload-sarif-example:
	PYTHONPATH=. python3 $(SCRIPTS_DIR)/upload_sarif_pins.py

# check-upload-sarif-example: fail when example upload-sarif pin drifts from supply-chain.yml.
check-upload-sarif-example:
	@$(MAKE_RUN_LEAF) check-upload-sarif-example -- bash -c 'PYTHONPATH=. python3 "$(SCRIPTS_DIR)/upload_sarif_pins.py" --check'

# check-github-action-pin-comments: full-semver (# vX.Y.Z) on digest pins (zizmor).
check-github-action-pin-comments:
	@$(MAKE_RUN_LEAF) check-github-action-pin-comments -- bash -c 'PYTHONPATH=. python3 "$(SCRIPTS_DIR)/github_action_pin_comments.py" --check'

# check-ci-tool-pins: fail when CI cargo tool consumers drift from the pin file.
check-ci-tool-pins:
	@$(MAKE_RUN_LEAF) check-ci-tool-pins -- bash -c 'cd "$(MKFILE_DIR)" && PYTHONPATH=. python3 "$(SCRIPTS_DIR)/check_ci_tool_pins.py"'

# check-fuzz-target-parity: AFL [[bin]] names match cargo-fuzz fuzz_targets basenames.
check-fuzz-target-parity:
	@$(MAKE_RUN_LEAF) check-fuzz-target-parity -- \
		env PYTHONPATH=. python3 $(SCRIPTS_DIR)/check_fuzz_target_parity.py

# generate-sbom: Produce CycloneDX + SPDX workspace SBOM via vlz scan (SEC-019).
generate-sbom: release
	$(SCRIPTS_DIR)/generate-sbom.sh

# check-sbom: Regenerate sbom/v1/ and fail if it differs from committed.
check-sbom: release
	@$(MAKE_RUN_LEAF) check-sbom -- bash -c '$(SCRIPTS_DIR)/generate-sbom.sh && cd "$(MKFILE_DIR)" && git diff --exit-code sbom/ || (echo "sbom/ is out of sync. Run: make generate-sbom" && exit 1)'

# generate-pylock-dev: PEP 751 lock for pyproject.toml [dev] extra (SEC-015).
generate-pylock-dev:
	$(SCRIPTS_DIR)/generate-pylock-dev.sh

# check-pylock-dev: Offline structural/parity validation of pylock.dev.toml.
check-pylock-dev:
	@$(MAKE_RUN_LEAF) check-pylock-dev -- $(SCRIPTS_DIR)/check-pylock-dev.sh

# check-report-schema: Validate JSON report schema (DOC-005, NFR-014).
check-report-schema: debug venv-test-ready
	@$(MAKE_RUN_LEAF) check-report-schema -- "$(SCRIPTS_DIR)/check-report-schema.sh"

# benchmark-gate: NFR-001 performance gate via --benchmark on multi-manifest fixture.
# Quiet stderr (FR-022a path dump) inside the script; MAKE_RUN_LEAF for brief CI.
benchmark-gate: release setup
	@$(MAKE_RUN_LEAF) benchmark-gate -- "$(SCRIPTS_DIR)/benchmark-gate.sh"

# check-public-repo-pins: offline W5-4 pin-file shape check (no clone).
check-public-repo-pins: venv-test-ready
	@$(MAKE_RUN_LEAF) check-public-repo-pins -- \
	  "$(SCRIPTS_DIR)/public-repo-benchmark.sh" --check-pins

# public-repo-benchmark: W5-4 live proof on pinned public repos.
# Not in check-fast/check-parallel. Nightly + manual.
public-repo-benchmark: release setup
	@$(MAKE_RUN_LEAF) public-repo-benchmark -- \
	  env VLZ_BIN="$(VLZ_RELEASE)" "$(SCRIPTS_DIR)/public-repo-benchmark.sh"

# check-reproducible-build: NFR-006 / HC-6 -- two clean release builds must match.
# Not in check-fast/check-parallel (two full release compiles). Nightly + release CI.
check-reproducible-build: setup
	@$(MAKE_RUN_LEAF) check-reproducible-build -- bash -c \
	  'cd "$(MKFILE_DIR)" && RUSTFLAGS="$(RUSTFLAGS) -Dwarnings" \
	  "$(SCRIPTS_DIR)/check-reproducible-build.sh"'

# check-dco: verify commits have Signed-off-by (DCO); for local use before push
check-dco:
	@cd "$(MKFILE_DIR)" && ./scripts/check-dco.sh

# check-signatures: verify commits are signed (GPG or SSH); for local use
# before push. Uses strict mode (requires valid signature, not just presence).
check-signatures:
	@cd "$(MKFILE_DIR)" && ./scripts/check-signatures.sh

# release-preflight: CHANGELOG, tag/version, OBS, packaging, upload round-trip
release-preflight:
	$(SCRIPTS_DIR)/release-preflight.sh

sync-vlz-crate-assets:
	@$(MAKE_RUN_LEAF) sync-vlz-crate-assets -- "$(SCRIPTS_DIR)/sync-vlz-crate-assets.sh"

check-crates-publish:
	@$(MAKE_RUN_LEAF) check-crates-publish -- "$(SCRIPTS_DIR)/check-crates-publish.sh"

# check-distro-rust: workspace MSRV must not exceed Rust on any enabled OBS
# distro target (packaging/obs/distro-rust.toml). Offline; use
# `PYTHONPATH=. python3 scripts/distro_rust.py --live` to probe containers.
check-distro-rust:
	@$(MAKE_RUN_LEAF) check-distro-rust -- bash -c 'cd "$(MKFILE_DIR)" && PYTHONPATH="$(MKFILE_DIR)" python3 "$(SCRIPTS_DIR)/distro_rust.py"'

# Signed tag push/move: agents use these so Cursor can allowlist one command.
# TAG must be vX.Y.Z. Never pushes main.
release-tag-push:
	@test -n "$(TAG)" || (echo "error: TAG is required (example: TAG=v0.9.0)" >&2; exit 2)
	$(SCRIPTS_DIR)/release-signed-tag.sh push "$(TAG)"

release-tag-move:
	@test -n "$(TAG)" || (echo "error: TAG is required (example: TAG=v0.9.0)" >&2; exit 2)
	$(SCRIPTS_DIR)/release-signed-tag.sh move "$(TAG)"

# release-verify-upload: local publish layout and SHA256SUMS round-trip (no cosign)
release-verify-upload:
	$(SCRIPTS_DIR)/release-verify-upload-roundtrip.sh

# dist: build a local Linux platform archive from target/release/vlz
# VERSION defaults to [workspace.package].version. OUTPUT_DIR defaults to dist/.
DIST_OUT ?= $(MKFILE_DIR)/dist
dist: release generate-manpages completions-release generate-config-example
	@mkdir -p "$(DIST_OUT)"
	@VERSION_VAL="$(VERSION)"; \
	if [ -z "$${VERSION_VAL}" ]; then \
	  VERSION_VAL="$$($(SCRIPTS_DIR)/release-read-workspace-version.sh)"; \
	fi; \
	$(SCRIPTS_DIR)/release-build-platform-archive.sh \
	  --platform linux-x86_64 \
	  --version "$${VERSION_VAL}" \
	  --binary "$(MKFILE_DIR)/target/release/vlz" \
	  --repo-root "$(MKFILE_DIR)" \
	  --output-dir "$(DIST_OUT)"

# release-notes: preview GitHub Release body for VERSION=x.y.z
release-notes:
	@test -n "$(VERSION)" || (echo "VERSION is required, e.g. make release-notes VERSION=0.2.2" && exit 2)
	@$(SCRIPTS_DIR)/extract-changelog-for-release.sh "$(VERSION)"

# ---- Check (full CI gate) ----
# check-fast: headers, build, fmt, clippy, cargo-deny, lint (no coverage/fuzz; ~2-4 min)
# check-headers runs before -j parallel work so reuse lint does not race cargo
# writing under target/ (REUSE.toml annotates target/fake-toolchain/**).
check-fast: setup
	@$(MAKE) check-headers
	@$(MAKE) --output-sync=target -k -j check-fast-parallel

# check-pr: production behavior PR gate. Sequential sub-makes so `make -j check-pr`
# does not run check-fast and coverage-quick in parallel against shared target/.
check-pr:
	@$(MAKE) check-fast
	@$(MAKE) coverage-quick

check-fast-parallel: check-doc-diagrams \
            check-config-docs \
            check-manpages \
            check-packaging \
            check-obs-packaging \
            check-distro-rust \
            check-super-linter-native \
            check-completions \
            check-license-config \
            check-upload-sarif-example \
            check-github-action-pin-comments \
            check-ci-tool-pins \
            check-renovate-rust-constraint \
            check-fuzz-target-parity \
            check-public-repo-pins \
            deny-check \
            cargo-check fmt-check \
            clippy \
            lint-python \
            lint-shell

# check-slow: coverage and fuzz (~5-10+ min)
check-slow: setup fuzz-then-coverage

# check: full pre-commit/CI gate (NFR-021, NFR-022, DOC-007)
check: setup
	@$(MAKE) check-headers
	@$(MAKE) --output-sync=target -k -j check-parallel
	@$(MAKE) fuzz-then-coverage

check-parallel: check-doc-diagrams \
       check-config-docs \
       check-manpages \
       check-packaging \
       check-obs-packaging \
       check-distro-rust \
       check-completions \
       check-license-config \
       check-ci-tool-pins \
       check-renovate-rust-constraint \
       check-fuzz-target-parity \
       check-public-repo-pins \
       deny-check \
       check-third-party-licenses \
       check-sbom \
       check-report-schema \
       benchmark-gate \
       cargo-check \
       fmt-check \
       clippy \
       lint-python \
       lint-shell

# ---- Install ----
# Optional: install binary, verilyze.conf.example, and man page.
# PREFIX=/usr/local, DESTDIR= for staged installs.
PREFIX ?= /usr/local
BINDIR := $(PREFIX)/bin
MANDIR := $(PREFIX)/share/man
DOCDIR := $(PREFIX)/share/doc/verilyze

BASH_COMPLETION_DIR := $(PREFIX)/share/bash-completion/completions
ZSH_SITE_FUNCTIONS := $(PREFIX)/share/zsh/site-functions
FISH_VENDOR_COMPLETIONS := $(PREFIX)/share/fish/vendor_completions.d

install: release generate-config-example completions generate-manpages
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 755 "$(MKFILE_DIR)/target/release/vlz" "$(DESTDIR)$(BINDIR)/vlz"
	install -d "$(DESTDIR)$(DOCDIR)"
	install -m 644 "$(MKFILE_DIR)/verilyze.conf.example" "$(DESTDIR)$(DOCDIR)/"
	install -d "$(DESTDIR)$(MANDIR)/man1"
	install -d "$(DESTDIR)$(MANDIR)/man5"
	install -m 644 "$(MKFILE_DIR)/man/vlz.1" "$(DESTDIR)$(MANDIR)/man1/"
	install -m 644 "$(MKFILE_DIR)/man/verilyze.conf.5" "$(DESTDIR)$(MANDIR)/man5/"
	install -d "$(DESTDIR)$(BASH_COMPLETION_DIR)"
	install -m 644 "$(MKFILE_DIR)/completions/vlz.bash" "$(DESTDIR)$(BASH_COMPLETION_DIR)/vlz"
	install -d "$(DESTDIR)$(ZSH_SITE_FUNCTIONS)"
	install -m 644 "$(MKFILE_DIR)/completions/_vlz" "$(DESTDIR)$(ZSH_SITE_FUNCTIONS)/"
	install -d "$(DESTDIR)$(FISH_VENDOR_COMPLETIONS)"
	install -m 644 "$(MKFILE_DIR)/completions/vlz.fish" "$(DESTDIR)$(FISH_VENDOR_COMPLETIONS)/"
	@if [ -z "$(DESTDIR)" ] && [ ! -f /etc/verilyze.conf ]; then \
		echo "Installing /etc/verilyze.conf from example (file did not exist)"; \
		install -d /etc 2>/dev/null || true; \
		install -m 644 "$(MKFILE_DIR)/verilyze.conf.example" /etc/verilyze.conf 2>/dev/null || \
		echo "Note: could not install /etc/verilyze.conf (run as root or copy manually)"; \
	fi

# ---- Packaging (OP-013) ----
# Read workspace version from root Cargo.toml for packaging.
PKG_VERSION := $(shell cd "$(MKFILE_DIR)" && \
  grep -E '^\s*version\s*=' Cargo.toml | head -1 | sed 's/.*"\([^"]*\)".*/\1/')
PKG_NAME := verilyze
RPM_TOPDIR := $(MKFILE_DIR)/packaging/rpm

# deb: Build .deb via cargo-deb. Requires: cargo install cargo-deb
deb: completions-release
	cd "$(MKFILE_DIR)" && cargo deb -p vlz --no-build

# rpm: Build .rpm via rpmbuild. Requires: rpmbuild (rpm-build package).
# Generates a source tarball from git (committed state only). Commit all
# changes before running make rpm.
rpm: release
	@mkdir -p "$(RPM_TOPDIR)/SOURCES"
	cd "$(MKFILE_DIR)" && git archive --format=tar.gz \
	  --prefix=$(PKG_NAME)-$(PKG_VERSION)/ \
	  -o "$(RPM_TOPDIR)/SOURCES/$(PKG_NAME)-$(PKG_VERSION).tar.gz" HEAD
	rpmbuild -ba "$(RPM_TOPDIR)/SPECS/verilyze.spec" \
	  --define "_topdir $(RPM_TOPDIR)" \
	  --define "version $(PKG_VERSION)" \
	  --nodeps

# aur: Generate PKGBUILD + tarball via cargo-aur. Requires: cargo install cargo-aur
aur:
	cd "$(MKFILE_DIR)" && cargo aur

# apk: Build Alpine APK. Requires Alpine build environment (abuild, alpine-sdk).
# Run inside an Alpine container or chroot. Regenerates packaging versions first.
apk: generate-packaging
	cd "$(MKFILE_DIR)/packaging/alpine" && abuild checksum && abuild -r

# docker: Build Docker image from scratch (FR-025, OP-013).
docker:
	cd "$(MKFILE_DIR)" && docker build \
	  -f packaging/docker/Dockerfile \
	  -t $(PKG_NAME):$(PKG_VERSION) \
	  -t $(PKG_NAME):latest .

# ---- Clean ----
clean:
	@cd "$(MKFILE_DIR)" && $(CARGO_FOR_CLEAN) clean
	@cd "$(MKFILE_DIR)" && $(CARGO_FOR_CLEAN) llvm-cov clean --workspace 2>/dev/null || true
	@bash -c '. "$(SCRIPTS_DIR)/lib/coverage-artifacts.sh" && vlz_remove_profraw_files "$(MKFILE_DIR)"'
	@find $(MKFILE_DIR) -type f \( -name "vlz-cache.redb" -o \
                                 -name "vendor.tar.zst" \) -delete
	@find $(MKFILE_DIR) -type d -name "__pycache__" -exec rm -rf {} +
	@find $(MKFILE_DIR) -maxdepth 1 -type d -name "*.egg-info" -exec rm -rf {} +
	@rm -rfv $(MKFILE_DIR)/reports/ $(MKFILE_DIR)/.cache $(MKFILE_DIR)/dist
	@if [ -n "$(MKFILE_DIR)" ]; then rm -rf "$(MKFILE_DIR)/target/pytest-obs-work"; fi
	@rm -rfv $(RPM_TOPDIR)/BUILD $(RPM_TOPDIR)/BUILDROOT \
	         $(RPM_TOPDIR)/RPMS $(RPM_TOPDIR)/SRPMS \
	         $(RPM_TOPDIR)/SOURCES/*.tar.gz

distclean: clean
	@rm -rfv $(MKFILE_DIR)/.mypy_cache $(MKFILE_DIR)/.tmp-empty-xdg $(VENV_LINT) $(VENV_REUSE) $(VENV_TEST)

# ---- Default build ----
all: debug
