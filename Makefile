include tests/fixtures.mk

NIGHTLY_RUST_VERSION ?= nightly
TAPLO_CLI_VERSION ?= 0.9.3
# The OpenSSL binaries the golden files and the interop tests use.
OPENSSL_30 ?= openssl
OPENSSL_3 ?= openssl
OPENSSL_4 ?= openssl
OPENSSL ?= openssl
BALDSSL ?= target/debug/baldssl
# VERBOSE=1 makes make interop print a PASS line for every passing case.
VERBOSE ?= 0
export VERBOSE
FUZZ_TARGET ?= x509
FUZZ_SECONDS ?= 60
FUZZ_ARGS ?=
SHELL_SCRIPTS := $(wildcard scripts/*/*.sh)

.PHONY: help
help: ## Ask for help!
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; \
		{printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'
	@echo
	@echo "OpenSSL binaries on this machine, for make interop OPENSSL=..."
	@echo "(now OPENSSL=$(OPENSSL)):"
	@scripts/setup/find-openssl.sh

# --- Build -------------------------------------------------------------------

.PHONY: build
build: ## Build in debug mode
	cargo build --workspace

# baldssl imitates one OpenSSL release line, chosen by a Cargo feature;
# this builds it for the line of $(OPENSSL), as the interop harness names
# it.
.PHONY: build-for-openssl
build-for-openssl: ## Build baldssl for the release line of $(OPENSSL)
	feature=$$(python3 -m scripts.interop --feature \
		--openssl $(OPENSSL)) && \
		cargo build -p baldssl-bin --no-default-features --features "$$feature"

.PHONY: build-release
build-release: ## Build in release mode
	cargo build --workspace --release

.PHONY: check
check: ## Check for compilation errors
	cargo check --workspace --all-targets

.PHONY: build-wasm
build-wasm: ## Build the libraries (browser) and the CLI (WASI) for WebAssembly
	cargo build --target wasm32-unknown-unknown \
		-p baldssl-core -p baldssl-math -p baldssl-crypto -p baldssl-x509
	cargo build --release --target wasm32-wasip1 -p baldssl-bin

.PHONY: test-wasm
test-wasm: build-wasm fixtures ## Run the library tests and the golden suite as WebAssembly (needs wasmtime)
	CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run --dir /" \
		cargo test --release --target wasm32-wasip1 \
		-p baldssl-core -p baldssl-math -p baldssl-crypto -p baldssl-x509
	BALDSSL_BIN=$(CURDIR)/scripts/platforms/wasmtime-baldssl.sh \
		cargo test -p baldssl-bin --test golden --test commands

# The website's in-memory WASI host (website/src/wasi.ts), which runs the
# WASI build in the browser: its own tests, then the golden suite through it
# with Node, as through wasmtime above.
.PHONY: test-wasi-js
test-wasi-js: build-wasm fixtures ## Test the website's WASI host, and run the golden suite through it (needs Node)
	node --test website/test/wasi.test.ts
	BALDSSL_BIN=$(CURDIR)/website/test/baldssl-node.ts \
		cargo test -p baldssl-bin --test golden --test commands </dev/null

.PHONY: check-aeneas
check-aeneas: ## Check the Lean-extraction subset builds with --cfg aeneas
	RUSTFLAGS="--cfg aeneas" cargo check -p baldssl-core -p baldssl-math \
		-p baldssl-crypto \
		--target-dir target/aeneas

.PHONY: doc
doc: ## Build the public API documentation, warnings as errors
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

.PHONY: doc-private
doc-private: ## Build the documentation of private items too, warnings as errors
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps \
		--document-private-items --target-dir target/doc-private

# --- Formatting and lints ----------------------------------------------------

.PHONY: format
format: format-md ## Format Rust (nightly rustfmt), TOML (taplo), markdown
	cargo +$(NIGHTLY_RUST_VERSION) fmt --all
	taplo format

.PHONY: check-format
check-format: check-md ## Check Rust, TOML and markdown formatting
	cargo +$(NIGHTLY_RUST_VERSION) fmt --all -- --check
	taplo format --check

.PHONY: format-md
format-md: ## Format markdown with prettier
	npx --yes prettier@3 --write "**/*.md"

.PHONY: check-md
check-md: ## Check markdown formatting with prettier
	npx --yes prettier@3 --check "**/*.md"

.PHONY: lint
lint: ## Run clippy, warnings as errors
	cargo clippy --workspace --all-targets -- -D warnings

# The OpenSSL release lines, one Cargo feature each (see baldssl-x509's
# profile module).
# The command crates, each built and tested per release line.
COMMAND_CRATES := baldssl-cmd-verify baldssl-cmd-genpkey baldssl-cmd-pkey baldssl-cmd-dgst baldssl-cmd-req baldssl-cmd-x509 baldssl-cmd-enc baldssl-cmd-rand baldssl-cmd-pkeyutl

PROFILES := openssl-3-0 openssl-3-5 openssl-3-6 openssl-4 openssl-4-1

.PHONY: check-profiles
check-profiles: fixtures ## Lint and test each OpenSSL release line compiled alone
	for p in $(PROFILES); do \
		cargo clippy -p baldssl-x509 -p baldssl-cli -p baldssl-bin \
			$(COMMAND_CRATES:%=-p %) \
			--no-default-features --features $$p --all-targets \
			-- -D warnings && \
		cargo test -p baldssl-x509 -p baldssl-cli -p baldssl-bin \
			$(COMMAND_CRATES:%=-p %) \
			--no-default-features --features $$p || exit 1; \
	done

.PHONY: lint-beta
lint-beta: ## Run clippy with the beta toolchain
	cargo +beta clippy --workspace --all-targets -- -D warnings

# --- Python scripts ------------------------------------------------------
# The tools are pinned in pyproject.toml and uv.lock; the scripts themselves
# use the standard library only.

.PHONY: format-py
format-py: ## Format the Python scripts (ruff)
	uv run ruff format

.PHONY: check-format-py
check-format-py: ## Check the Python scripts' formatting (ruff)
	uv run ruff format --check

.PHONY: lint-py
lint-py: ## Lint the Python scripts (ruff)
	uv run ruff check

.PHONY: typecheck-py
typecheck-py: ## Type-check the Python scripts and their tests (mypy, strict)
	uv run mypy

.PHONY: test-py
test-py: ## Test the Python checks (pytest)
	uv run pytest

.PHONY: check-nested-functions
check-nested-functions: ## Fail on a function or lambda inside a function
	find scripts -name '*.py' -not -path '*/__pycache__/*' -print0 | \
		xargs -0 python3 scripts/checks/nested_functions.py

.PHONY: check-py
check-py: check-format-py lint-py typecheck-py test-py \
	check-nested-functions ## All Python checks

.PHONY: lint-shell
lint-shell: ## Lint shell scripts with shellcheck
	shellcheck $(SHELL_SCRIPTS)

.PHONY: check-where-clauses
check-where-clauses: ## Fail on trait bounds written inline, not in where
	find crates fuzz/fuzz_targets -name '*.rs' -not -path '*/target/*' \
		-print0 | xargs -0 uv run python scripts/checks/where_clauses.py

.PHONY: check-use-at-top
check-use-at-top: ## Fail on a `use` inside a function or block
	find crates fuzz/fuzz_targets -name '*.rs' -not -path '*/target/*' \
		-print0 | xargs -0 uv run python scripts/checks/use_at_top.py

.PHONY: check-library-apps
check-library-apps: ## Fail when a library crate cites OpenSSL's apps/
	find crates/baldssl-core/src crates/baldssl-math/src \
		crates/baldssl-crypto/src crates/baldssl-pkey/src \
		crates/baldssl-x509/src -name '*.rs' \
		-print0 | xargs -0 uv run python scripts/checks/library_apps.py

.PHONY: check-seal
check-seal: ## Fail when a crate outside the libraries names baldssl-math's seal
	find crates fuzz/fuzz_targets -name '*.rs' -not -path '*/target/*' \
		-print0 | xargs -0 uv run python scripts/checks/seal.py

.PHONY: check-openssl-releases
check-openssl-releases: ## Fail when CI and the OpenSSL release list differ
	uv run python scripts/checks/openssl_releases.py \
		scripts/setup/openssl-releases .github/workflows/ci.yml

.PHONY: check-opt-suffix
check-opt-suffix: ## Fail on a function returning an Option without _opt
	find crates fuzz/fuzz_targets -name '*.rs' -not -path '*/target/*' \
		-print0 | xargs -0 uv run python scripts/checks/opt_suffix.py

.PHONY: check-error-impls
check-error-impls: ## Fail on a public ...Error without std::error::Error
	find crates -name '*.rs' -not -path '*/target/*' -print0 | \
		xargs -0 uv run python scripts/checks/error_impls.py

.PHONY: check-drop-wipes
check-drop-wipes: ## Fail on a Drop that is not `self.wipe();`
	find crates fuzz/fuzz_targets -name '*.rs' -not -path '*/target/*' \
		-print0 | xargs -0 uv run python scripts/checks/drop_wipes.py

.PHONY: check-practices
check-practices: ## Fail if the README and the website list different practices
	python3 scripts/checks/practices.py README.md website/src/practices.json

.PHONY: check-layers
check-layers: ## Fail if a library crate depends on the OS or the command line
	cargo metadata --format-version 1 --no-deps --locked | \
		python3 scripts/checks/layers.py

.PHONY: pkcs8-agreement
pkcs8-agreement: fixtures ## Check OPENSSL_3 and OPENSSL_4 write equal PKCS#8
	scripts/checks/pkcs8-agreement.sh $(OPENSSL_3) $(OPENSSL_4)

.PHONY: check-urls
check-urls: doc ## Check every URL in the sources and the rendered docs
	python3 scripts/checks/urls.py crates fuzz/fuzz_targets scripts README.md \
		Makefile .github website/index.html website/try.html \
		website/vite.config.js \
		website/src website/test target/doc

.PHONY: check-unsafe
check-unsafe: ## Fail if unsafe code appears outside baldssl-os's os_rng
	@found=$$(grep -rlE 'unsafe *(\{|fn|extern|impl)' crates fuzz \
		--include='*.rs' | grep -v '^crates/baldssl-os/src/os_rng.rs$$' \
		|| true); \
	if [ -n "$$found" ]; then \
		echo "unsafe code outside os_rng.rs:"; echo "$$found"; exit 1; \
	fi; \
	echo "unsafe code only in crates/baldssl-os/src/os_rng.rs"

.PHONY: check-no-deps
check-no-deps: ## Fail if any third-party crate is a normal/build dependency
	@external=$$(cargo tree --workspace -e normal,build --prefix none \
		--format '{p}' | sort -u | grep -v '^$$' | \
		grep -vE '\((/|[A-Za-z]:)' || true); \
	if [ -n "$$external" ]; then \
		echo "third-party dependencies are not allowed:"; \
		echo "$$external"; exit 1; \
	fi; \
	echo "no third-party dependencies"

# --- Tests -------------------------------------------------------------------

.PHONY: fixtures
fixtures: ## Download the pinned test fixtures into tests/fixtures
	scripts/setup/fetch-fixtures.sh $(FIXTURES_TAG) $(FIXTURES_SHA256) \
		tests/fixtures

.PHONY: test
test: fixtures ## Run all tests (unit, property, golden)
	cargo test --workspace

.PHONY: test-release
test-release: fixtures ## Run all tests in release mode
	cargo test --workspace --release

# os_rng on every libc and OS version it supports. The versions CI tests are
# in website/src/platforms.json; the minimum versions are documented in
# crates/baldssl-os/src/os_rng.rs.
# Ubuntu 24.04 (noble), glibc 2.39.
IMAGE ?= buildpack-deps:noble
EXPECT ?= pass
MUSL_TARGET ?= x86_64-unknown-linux-musl
ANDROID_MODE ?= run
ANDROID_API ?= 28
ANDROID_RUN_API ?= 28

.PHONY: platform-matrix
platform-matrix: ## The os-rng CI matrices, from website/src/platforms.json
	python3 scripts/ci/platform_matrix.py

# Reads every upstream over the network and lists Android's images with the
# SDK under ANDROID_HOME (or SDKMANAGER=). PUBLISH=owner/name also opens or
# updates the monitor's issue there.
.PHONY: platform-versions
platform-versions: ## Platform versions upstream newer than or gone from CI
	python3 -m scripts.platform_versions \
		$(if $(SDKMANAGER),--sdkmanager "$(SDKMANAGER)") \
		$(if $(PUBLISH),--publish "$(PUBLISH)")

# A target run under QEMU also names its linker, its sysroot and the QEMU
# version; a native one (32-bit x86) names none of them.
CROSS_EMULATION = $(if $(CROSS_LINKER),"$(CROSS_LINKER)" "$(CROSS_SYSROOT)" \
	"$(CROSS_QEMU)")

.PHONY: ci-install-cross
ci-install-cross: ## Install a cross target's toolchain, and QEMU (CI)
	scripts/ci/install-cross.sh "$(CROSS_TARGET)" "$(CROSS_PACKAGES)" \
		$(CROSS_EMULATION)

.PHONY: ci-enable-kvm
ci-enable-kvm: ## Let the runner open /dev/kvm, for the Android emulator (CI)
	scripts/ci/enable-kvm.sh

.PHONY: ci-report-failure
ci-report-failure: ## Open or update the issue of a failed scheduled run (CI)
	scripts/ci/report-failure.sh "$(TITLE)" "$(REPOSITORY)" "$(RUN_URL)"

.PHONY: ci-timings
ci-timings: ## Wall clock, runner minutes and slowest jobs of a CI run (RUN=<id>)
	gh api "repos/{owner}/{repo}/actions/runs/$(RUN)/jobs?per_page=100" \
		--paginate --jq '.jobs[]' | python3 scripts/ci/timings.py

.PHONY: ci-changes
ci-changes: ## The CI job groups a change needs (CHANGES_BASE=<rev>; none: all)
ifeq ($(CHANGES_BASE),)
	python3 scripts/ci/changes.py --all
else
	mkdir -p target
	git diff --name-only $(CHANGES_BASE) HEAD > target/changed-files
	python3 scripts/ci/changes.py target/changed-files
endif

.PHONY: test-os-rng
test-os-rng: ## Run the os_rng tests on this machine
	cargo test -p baldssl-os --lib os_rng

.PHONY: test-os-rng-glibc
test-os-rng-glibc: ## os_rng in a Linux container (IMAGE, EXPECT)
	scripts/platforms/test-os-rng-glibc.sh "$(IMAGE)" "$(EXPECT)"

.PHONY: test-os-rng-musl
test-os-rng-musl: ## os_rng statically linked against musl (MUSL_TARGET=)
	rustup target add "$(MUSL_TARGET)"
	cargo test -p baldssl-os --lib --target "$(MUSL_TARGET)" os_rng

.PHONY: test-os-rng-android
test-os-rng-android: ## os_rng on Android (ANDROID_MODE, ANDROID_API, _RUN_API)
	scripts/platforms/test-os-rng-android.sh "$(ANDROID_MODE)" "$(ANDROID_API)" \
		"$(ANDROID_RUN_API)"

.PHONY: test-os-rng-system-rust
test-os-rng-system-rust: ## os_rng with the OS's packaged Rust (BSD VMs)
	rustc --version
	cargo test --ignore-rust-version -p baldssl-os --lib os_rng

# The timeout is how long a test binary may go without a response. The
# instrumented debug build of the curve arithmetic is slow: its
# scalar-multiplication and key-generation tests can stay silent for more
# than tarpaulin's default of 60 seconds, and the ECDSA property tests over
# every hash and curve (signature_laws_for_every_hash_and_curve,
# run_time_hashes) for more than 10 minutes on CI's runner.
COVERAGE_TIMEOUT = 1800

.PHONY: coverage
coverage: fixtures ## Coverage report (Cobertura XML + HTML) in target/coverage
	cargo tarpaulin --workspace --engine llvm --out Xml --out Html \
		--timeout $(COVERAGE_TIMEOUT) --output-dir target/coverage

.PHONY: mutants
mutants: fixtures ## Mutation testing (slow); MUTANTS_ARGS=--shard k/n
	cargo mutants --workspace $(MUTANTS_ARGS)

.PHONY: check-fuzz
check-fuzz: ## Compile the fuzz targets (stable is enough to check them)
	cd fuzz && cargo check --bins

.PHONY: fuzz
fuzz: ## Fuzz a target: make fuzz FUZZ_TARGET=x509 FUZZ_SECONDS=60
	mkdir -p fuzz/corpus/$(FUZZ_TARGET)
	cd fuzz && cargo +$(NIGHTLY_RUST_VERSION) fuzz run $(FUZZ_TARGET) \
		corpus/$(FUZZ_TARGET) seeds/$(FUZZ_TARGET) $(FUZZ_ARGS) \
		-- -max_total_time=$(FUZZ_SECONDS)

# The interop harness (scripts/interop): INTEROP_ARGS passes it more
# options, such as -k TEXT to run the cases whose name contains TEXT, or
# --keep to keep their directories. `make interop-<suite>` runs one suite
# (`make interop-usage`); `make interop-list` lists the suites' cases.
INTEROP_ARGS ?=
INTEROP = python3 -m scripts.interop --openssl $(OPENSSL) \
	--baldssl $(BALDSSL) $(if $(filter 1,$(VERBOSE)),-v) $(INTEROP_ARGS)

.PHONY: interop
interop: build-for-openssl fixtures ## Diff baldssl against $(OPENSSL) (VERBOSE=1: every case)
	$(INTEROP)
	@echo "interop: every suite passed against $$($(OPENSSL) version)."
	@echo "Another release: make interop OPENSSL=/path/to/openssl, which"
	@echo "builds baldssl for its line (3.0, 3.5, 3.6, 4.0 or 4.1). The"
	@echo "releases tested are in $(OPENSSL_RELEASES_FILE) (make"
	@echo "interop-release VERSION=...); make interop-list lists the cases."

# The WASI build (wasm32-wasip1), what the website's try page runs, through
# wasmtime, built for the line of $(OPENSSL). The cases the runtime cannot
# pass are skipped with their reasons (scripts/interop/wasi.py).
.PHONY: interop-wasi
interop-wasi: fixtures ## Diff the WASI build against $(OPENSSL) via wasmtime
	feature=$$(python3 -m scripts.interop --feature \
		--openssl $(OPENSSL)) && \
		cargo build --release --target wasm32-wasip1 -p baldssl-bin \
		--no-default-features --features "$$feature"
	python3 -m scripts.interop --openssl $(OPENSSL) \
		--baldssl scripts/platforms/wasmtime-baldssl-cwd.sh --platform wasi \
		$(if $(filter 1,$(VERBOSE)),-v) $(INTEROP_ARGS)

.PHONY: interop-list
interop-list: ## List the interop harness's cases and their skips by release line
	python3 -m scripts.interop --list

interop-%: build-for-openssl fixtures
	$(INTEROP) $*

# The OpenSSL releases baldssl is tested against, one source for CI, these
# targets and the virtual machines: scripts/setup/openssl-releases. Each is
# built from its checksum-verified source tarball into target/openssl/.
OPENSSL_RELEASES_FILE := scripts/setup/openssl-releases
OPENSSL_RELEASES := $(shell awk '!/^\#/ && NF { print $$1 }' \
	$(OPENSSL_RELEASES_FILE))
OPENSSL_BUILDS := $(CURDIR)/target/openssl

.PHONY: openssl
openssl: ## Build a listed OpenSSL release (VERSION=3.0.22)
	@test -n "$(VERSION)" || \
		{ echo "usage: make openssl VERSION=<one of: $(OPENSSL_RELEASES)>"; \
		exit 2; }
	scripts/setup/build-openssl.sh $(VERSION) $(OPENSSL_BUILDS)/$(VERSION)

.PHONY: interop-release
interop-release: openssl ## Interop against a listed release (VERSION=)
	$(MAKE) interop OPENSSL=$(OPENSSL_BUILDS)/$(VERSION)/bin/openssl

.PHONY: interop-releases
interop-releases: ## Interop against every listed OpenSSL release
	set -e; for v in $(OPENSSL_RELEASES); do \
		$(MAKE) interop-release VERSION=$$v; \
	done

.PHONY: golden
golden: fixtures ## Regenerate golden files from OpenSSL 3.0, 3.5 and 4.1
	scripts/gen/golden.sh $(OPENSSL_30) $(OPENSSL_3) $(OPENSSL_4)

# VERSION names the release the files were recorded from: a later patch
# release that prints the same needs no new recording.
.PHONY: check-golden
check-golden: fixtures ## Fail if OpenSSL's output differs from the fixtures
	rm -rf target/golden-pinned && mkdir -p target
	cp -R tests/fixtures/golden target/golden-pinned
	scripts/gen/golden.sh $(OPENSSL_30) $(OPENSSL_3) $(OPENSSL_4)
	diff -r -x VERSION target/golden-pinned tests/fixtures/golden

.PHONY: objects
objects: ## Regenerate the OID name table from OPENSSL_INCLUDE/obj_mac.h
	scripts/gen/objects.py $(OPENSSL_INCLUDE)/openssl/obj_mac.h \
		"$$($(OPENSSL_3) version | awk '{print $$2}')" \
		> crates/baldssl-x509/src/objects_table.rs

# --- Website ----------------------------------------------------------------

.PHONY: website-install
website-install: ## Install the website build tools (npm ci)
	cd website && npm ci

# The website's build tools, installed again only when the lockfile changes
# (npm ci writes node_modules/.package-lock.json).
website/node_modules/.package-lock.json: website/package-lock.json
	cd website && npm ci
	touch $@

# What pages.yml checks on a pull request, except the browser tests
# (website-e2e), which need Playwright's Chromium and an OpenSSL.
.PHONY: check-website
check-website: website/node_modules/.package-lock.json ## The website's format, types, tests and build
	$(MAKE) website-check-format website-typecheck website-test website-build

.PHONY: website-dev
website-dev: website-wasm ## Serve the website locally with live reload
	cd website && npx vite

# The WASI builds the page try.html runs, one per release line of
# website/src/lines.json, into target/website-wasm/<feature>.wasm;
# vite.config.js names each by its SHA-256.
WEBSITE_LINES = $(shell python3 -c 'import json, sys; \
	print(" ".join(l["feature"] for l in \
	json.load(open("website/src/lines.json"))["lines"]))')

.PHONY: website-wasm
website-wasm: ## Build the WASI modules the website's try page runs, one per release line
	mkdir -p target/website-wasm
	for feature in $(WEBSITE_LINES); do \
		cargo build --release --target wasm32-wasip1 -p baldssl-bin \
			--no-default-features --features "$$feature" && \
		cp target/wasm32-wasip1/release/baldssl.wasm \
			"target/website-wasm/$$feature.wasm" || exit 1; \
	done

.PHONY: website-build
website-build: website-wasm ## Build the static website into website/dist
	cd website && npx vite build

# The site in headless Chromium (website/e2e), after website-build; the key
# and certificate the page makes are checked with $(OPENSSL). Chromium is
# Playwright's (npx playwright install chromium, about 100 MB, in CI too).
.PHONY: website-e2e
website-e2e: ## Test the built website in headless Chromium (after website-build)
	cd website && OPENSSL=$(OPENSSL) npx playwright test

.PHONY: website-test
website-test: website-wasm ## Test the try page's command line, forms and viewer (every task on every line)
	node --test website/test/argv.test.ts website/test/forms.test.ts

# The website's TypeScript (website/tsconfig.json: strict), and its format,
# with the prettier pinned in website/package.json (after website-install),
# so that the check does not change with the newest release.
WEBSITE_TS = website/src/*.ts website/test/*.ts website/e2e/*.ts \
	website/playwright.config.ts website/tsconfig.json
WEBSITE_PRETTIER = website/node_modules/.bin/prettier

.PHONY: website-typecheck
website-typecheck: ## Type-check the website's TypeScript (after website-install)
	cd website && npx tsc -p .

.PHONY: website-check-format
website-check-format: ## Check the format of the website's TypeScript (after website-install)
	$(WEBSITE_PRETTIER) --check $(WEBSITE_TS)

.PHONY: website-format
website-format: ## Format the website's TypeScript
	$(WEBSITE_PRETTIER) --write $(WEBSITE_TS)

.PHONY: website-examples
website-examples: build-for-openssl ## Run every command shown on the website ($(OPENSSL))
	scripts/checks/website_examples.py --openssl $(OPENSSL) \
		--baldssl $(BALDSSL) $(if $(INSTALL),--install)

# The same commands with the WASI build in the website's in-memory host, as
# the browser runs them, built for the release line of $(OPENSSL).
.PHONY: website-examples-wasi
website-examples-wasi: ## Run every command shown on the website with the WASI build in the website's host ($(OPENSSL), needs Node)
	feature=$$(python3 -m scripts.interop --feature \
		--openssl $(OPENSSL)) && \
		cargo build --release --target wasm32-wasip1 -p baldssl-bin \
		--no-default-features --features "$$feature"
	scripts/checks/website_examples.py --openssl $(OPENSSL) \
		--baldssl website/test/baldssl-node.ts </dev/null

.PHONY: website-commands
website-commands: ## Regenerate website/src/commands.json from OpenSSL
	scripts/website/commands.py $(OPENSSL_3) $(OPENSSL_4) \
		website/src/commands.json

# --- Lean 4 -----------------------------------------------------------------

.PHONY: lean
lean: ## Build the Lean 4 project in proofs/ (Aeneas library, Mathlib cache)
	cd proofs && lake exe cache get && lake build

# Charon and Aeneas, at the revisions proofs/README.md pins: on the PATH, or
# given here (make extract CHARON=/path/to/charon AENEAS=/path/to/aeneas).
CHARON ?= charon
AENEAS ?= aeneas

.PHONY: extract
extract: ## Translate the kernel (proofs/kernel.txt) to Lean: Charon, Aeneas
	CHARON=$(CHARON) AENEAS=$(AENEAS) python3 scripts/proofs/extract.py

.PHONY: check-extract
check-extract: ## Fail when proofs/ is not what the kernel extracts to
	CHARON=$(CHARON) AENEAS=$(AENEAS) python3 scripts/proofs/extract.py \
		--check

# --- Aggregate ---------------------------------------------------------------

.PHONY: ci
# The source checks, the documentation, the aeneas build and the fuzz
# targets: CI's hygiene
# job runs this target, so the job and `make ci` check the same list.
.PHONY: check-hygiene
check-hygiene: check-no-deps check-unsafe check-where-clauses \
	check-use-at-top check-library-apps check-seal check-opt-suffix \
	check-error-impls check-drop-wipes check-layers check-practices \
	check-openssl-releases doc doc-private check-aeneas \
	check-fuzz ## Source checks, docs, fuzz

# Every check CI runs that needs nothing outside the repository but the
# tools of `make setup`, Node and wasmtime: run it before pushing. What it
# leaves to CI needs an OpenSSL build, the network, an emulator, a container
# or another operating system (listed, with the reason, in
# scripts/tests/ci/test_workflow_targets.py). lint-shell is outside
# check-hygiene: CI runs it in shellcheck.yaml.
.PHONY: ci
ci: check-format lint check-profiles test check-hygiene lint-shell \
	check-py test-wasm test-wasi-js test-os-rng platform-matrix \
	check-website ## Run the CI checks locally (before pushing)

.PHONY: clean
clean: ## Remove build artifacts
	cargo clean

.PHONY: setup
setup: ## Install the development tools
	rustup toolchain install $(NIGHTLY_RUST_VERSION) --component rustfmt
	rustup toolchain install beta --component clippy
	cargo install taplo-cli --version $(TAPLO_CLI_VERSION) --locked
	cargo install cargo-tarpaulin cargo-mutants cargo-fuzz --locked
