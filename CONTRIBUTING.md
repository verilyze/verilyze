<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Contributing to verilyze

Thank you for your interest in contributing. This document gives a short
overview of the crate layout and extension points.

## Crate architecture

Crates are organized by plugin type under `crates/`:

- **crates/core/** -- Binary and trait-defining crates:
  - **vlz** -- Binary; parses CLI, loads config, dispatches subcommands, runs the
    scan pipeline.
  - **vlz-db** -- Trait definitions: `Package`, `CveRecord`, `DatabaseBackend`, etc.
  - **vlz-manifest-finder** -- Trait `ManifestFinder`; no default implementation.
  - **vlz-manifest-parser** -- Traits `Parser` and `Resolver`; defines
    `DependencyGraph`; no default implementations.
  - **vlz-cve-client** -- Trait `CveProvider` and `RawVulnDecoder`; defines the
    provider contract and decoder registry; includes default OSV.dev client.
  - **vlz-report** -- Trait `Reporter`; plain, JSON, HTML, SARIF, CycloneDX, SPDX, OpenVEX, Markdown, GitLab
    reporters. Depends on `vlz-manifest-parser` so CycloneDX/SPDX writers
    can emit the retained `ResolvedGraph` (W6-2).
  - **vlz-integrity** -- Trait `IntegrityChecker` (default delegates to backend
    `verify_integrity`) and the cache `EntrySealer` implementations:
    `Sha256Sealer` (feature `sha256`, SEC-004) and `MlDsa65Sealer` (feature
    `fips204`, SEC-005). The `EntrySealer` trait lives in `vlz-db` so DB
    backends never depend on `vlz-integrity`.
  - **vlz-plugin-macro** -- `vlz_register!` macro for registering default plugins
    in the binary.
  - **vlz-remediate** -- Upgrade-plan planner (FR-040) and Remediator trait /
    npm + Cargo apply preview (FR-041 / MOD-011).
  - **vlz-lsp** -- Stdio Language Server Protocol adapter (FR-042).
- **crates/languages/** -- Language plugins (ManifestFinder, Parser, Resolver):
  - **vlz-python** -- Python: requirements.txt, pyproject.toml, Pipfile, setup.cfg, setup.py, etc.
  - **vlz-rust** -- Rust: Cargo.toml, Cargo.lock (workspace members supported).
  - **vlz-go** -- Go: go.mod (resolution via `go list -m all`).
  - **vlz-javascript** -- JavaScript and TypeScript: package.json with npm/Yarn/pnpm/Bun locks (language name `javascript`; OSV ecosystem `npm`).
  - **vlz-java** -- Java and Kotlin: Maven (`pom.xml`) and Gradle (`build.gradle`,
    `gradle.lockfile`, version catalog; language name `java`; OSV ecosystem
    `Maven`; Tier B/C reachability on `.java` / `.kt`).
  - **vlz-ruby** -- Ruby: Gemfile, gems.rb, `*.gemspec` with Gemfile.lock / gems.locked (language name `ruby`; OSV ecosystem `RubyGems`).
  - **vlz-sbom** -- SBOM inventory: CycloneDX 1.x / SPDX 2.x and 3.0 JSON via discovery and `--from-sbom` (language name `sbom`; FR-038).
- **crates/providers/** -- CVE providers (optional, feature-gated):
  - **vlz-cve-provider-nvd** -- NVD (NIST); `nvd` feature.
  - **vlz-cve-provider-github** -- GitHub Advisory Database; `github` feature.
  - **vlz-cve-provider-sonatype** -- Sonatype OSS Index; `sonatype` feature.
- **crates/db-backends/** -- Database backend implementations:
  - **vlz-db-redb** -- Default RedB implementation for the CVE cache
    (`vlz-cache.redb`). Legacy RedB ignore DB kept for migration only.
  - **vlz-db-mem** -- In-memory CVE cache for Docker / ephemeral builds.

The binary uses **per-trait registries** (e.g. `FINDERS`, `PARSERS`,
`RESOLVERS`, `PROVIDERS`, `DB_BACKENDS`, `REPORTERS`, `INTEGRITY_CHECKERS`,
`REMEDIATORS`) and
calls `ensure_default_*` at startup to push default implementations. Language
support (e.g. `vlz-python`) and optional backends (e.g. SQLite) are gated
behind Cargo features; see **Feature gating** below.

See [execution-flow.mmd](architecture/execution-flow.mmd) for the full scan
pipeline.

```mermaid
graph TD
    %% Core binary
    A["vlz (binary crate)"]
    %% Macro crate (used by binary for plugin registration)
    M["vlz-plugin-macro"]
    %% Library crates
    B["vlz-manifest-finder"]
    C["vlz-manifest-parser"]
    D["vlz-cve-client"]
    E["vlz-db (trait definitions)"]
    F["vlz-report"]
    G["vlz-integrity"]
    %% Concrete implementations (plug‑ins)
    H["vlz-db-redb (default DatabaseBackend)"]
    I["vlz-db-sqlite (optional, future)"]
    J["vlz-db-mem (ephemeral CVE cache)"]
    %% Edges from binary to libraries
    A --> B
    A --> C
    A --> D
    A --> E
    A --> F
    A --> G
    A --> M
    %% Edges from libraries to the traits they expose (collapsed for brevity)
    B -.->|defines| ManifestFinder
    C -.->|defines| Parser
    D -.->|defines| CveProvider
    E -.->|defines| DatabaseBackend
    F -.->|defines| Reporter
    G -.->|defines| IntegrityChecker
    %% Registration edges (plug‑in discovery)
    H -->|"vlz_register! (feature = redb)"| A
    I -->|"vlz_register! (feature = sqlite)"| A
    J -->|"vlz_register! (feature = mem)"| A
    K["vlz-cve-provider-nvd"] -->|"vlz_register! (feature = nvd)"| A
```

## Quick setup

**Required system dependencies (install before `make setup`)**

| Dependency         | Purpose                                    | Install                      |
| ------------------ | ------------------------------------------ | ---------------------------- |
| Rust, Cargo        | Build and test                             | [rustup](https://rustup.rs/) |
| C toolchain/linker | Link Rust crates on build (GCC/clang)      | OS package manager           |
| Python 3 (≥3.11)   | Scripts, linters, tests                    | OS package manager           |
| ShellCheck         | Shell script linting                       | OS package manager           |
| Gitleaks           | Secret scanning (`check-super-linter-native`) | OS package manager / [upstream](https://github.com/gitleaks/gitleaks#installing) |
| GNU Make (4.0+)    | Build orchestration                        | OS package manager           |
| Git                | Contributing, hooks, fuzz change detection | OS package manager           |
| GnuPG 2.x/SSH key  | Commit signing (GPG or SSH; required)      | OS package manager           |

**Auto-installed by `make setup` (when missing)**

| Dependency               | Purpose                                | Installed by |
| ------------------------ | -------------------------------------- | ------------ |
| cargo-deny               | `make deny-check` / `make check`       | `make setup` |
| cargo-about              | `make check-third-party-licenses`      | `make setup` |
| cargo-llvm-cov           | Coverage (`make coverage*`)            | `make setup` |
| cargo-afl                | Fuzzing (`make fuzz*`)                 | `make setup` |
| pytest/pytest-cov        | Script tests (`make test-scripts`)     | `make setup` (`pyproject.toml` `[dev]`) |
| black/pylint/mypy/bandit | Python lint (`make lint-python`)       | `make setup` (`pyproject.toml` `[dev]`) |

**Recommended system dependencies**

| Dependency | Purpose                                | Install                                             |
| ---------- | -------------------------------------- | --------------------------------------------------- |
| AFL++      | Fuzzing (`make fuzz`, `make coverage`) | [AFL++](https://github.com/AFLplusplus/AFLplusplus) |
| Dart SDK and/or Flutter SDK | Exercise `vlz fix` / `DartRemediator` (`pub add`) against real binaries; lock-first Dart scans do not need either SDK | [Dart](https://dart.dev/get-dart) / [Flutter](https://docs.flutter.dev/get-started/install) |

**Preferred linker policy**

- Default linker profile for this project: **gcc + GNU ld (`ld.bfd`)**.
- The Makefile sets default env values (`CC`, `RUSTFLAGS`) with `?=`,
  so users can override per command:
  - `CC=clang RUSTFLAGS="-Clink-arg=-fuse-ld=lld" make debug`
  - `CC=clang make check-fast`
- Coverage fallback remains available: `VLZ_COVERAGE_USE_BFD=1` enforces
  `-fuse-ld=bfd` for coverage runs (see [Running tests and coverage](#running-tests-and-coverage)).
- Typical first-time installs:
  - Debian/Ubuntu: `sudo apt install build-essential gcc binutils`
  - Fedora: `sudo dnf install gcc binutils`
  - openSUSE: `sudo zypper install gcc binutils`

After installing dependencies and cloning, run:

```sh
make setup
make -j check
```

End-user install options (release binary, `make install`, packages, Docker):
see [INSTALL.md](INSTALL.md).

Run `make` or `make help` for a full list of targets. `make setup` checks
system prerequisites (`python3`, `cargo`, `shellcheck`, `gitleaks`) and
bootstraps non-system developer tools (cargo-deny, cargo-about,
cargo-llvm-cov, cargo-afl, Python lint/test venvs). REUSE is auto-installed when
`check-headers` runs. Recommended: `make setup-hooks` for git hooks (REUSE
headers, DCO signoff, signature verification on push). Commit signing (GPG or
SSH) must be configured separately -- see
[Commit signing setup](#commit-signing-setup). For fuzz, AFL++ must be
installed separately. For coverage, use stable Rust with
`rustup component add llvm-tools` (CI installs this on stable).

### Quick reference

| Workflow              | Target                                             |
|-----------------------|----------------------------------------------------|
| List all targets      | `make` / `make help`                               |
| Bootstrap environment | `make setup`                                       |
| Full CI check         | `make check` (use `make -j check` for faster runs) |
| Quick build           | `make debug`                                       |
| Release build         | `make release` (stripped binary, NFR-023)          |
| Run tests             | `make unit-tests`                                  |
| Format Rust code      | `make fmt`                                         |
| Verify Rust format    | `make fmt-check`                                   |
| Run Clippy lints      | `make clippy`                                      |
| Dependency policy     | `make deny-check` (`cargo deny check`)             |
| Coverage (with fuzz)  | `make coverage`                                    |
| Coverage (skip fuzz)  | `make coverage-quick`                              |
| Fuzz smoke test       | `make fuzz`                                        |
| Fuzz changed only     | `make fuzz-changed`                                |
| Fuzz extended         | `make fuzz-extended`                               |
| Check DCO signoff     | `make check-dco`                                   |
| Check signatures      | `make check-signatures`                            |
| CLI contract (local)  | `make cli-contract` (`CLI_CONTRACT_MODE=smoke`; one lock-offline scan per default language). `CLI_CONTRACT_BINARY` optional. |

## Branching and merging

We use trunk-based development with short-lived feature branches and rebased
branches. `main` is always buildable, tested, and releasable.

**Workflow:**

1. Create a branch from `main`:
   `git checkout main && git pull && git checkout -b feature/xyz` (or
   `fix/description` for bug fixes).
2. Work and commit. Keep branches short-lived and focused.
3. Before opening or updating a PR, rebase onto `main`:
   `git fetch origin main && git rebase origin/main`
4. Push: `git push --force-with-lease` (required after rebase).
5. Merge via GitHub's "Create a merge commit" button. All PRs must be
   rebased onto `main` before merging so the merge commit introduces no
   divergence.

We use merge commits instead of rebase-merge or squash-merge because GitHub's
rebase-merge [strips GPG signatures](https://github.com/orgs/community/discussions/11639)
from commits (leaving them unsigned), and squash-merge replaces them with
GitHub's own signature. Merge commits preserve the original signed commits.
Use `git log --first-parent` for a linear view of `main`.

### Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/). Format:

- **Subject:** `<type>[optional scope]: <description>` (e.g.
  `fix(parser): handle empty manifest`, `docs: add commit conventions`).
- **Subject line length:** 50 characters or less.
- **Body:** Optional for trivial changes, but required for any non-trivial
  changes. When adding a body, wrap lines at 72 characters.
- **Itemized bodies:** When the body lists two or more distinct changes, use
  `-` bullets (one change per line). A single cohesive change may use one prose
  paragraph instead. Wrap each bullet at 72 characters; continuation lines
  indent two spaces (standard Git wrap). A short summary paragraph before the
  list is fine when it frames the bullets. Leave a blank line between the
  body or list and `Signed-off-by:`.

  Multi-item example:

  ```
  feat: include orphan lock files in scan

  - Instead of reporting 0 manifest files found, when a lock file exists
    on its own, scan the lock file
  - When multiple lock files exist in the same directory (edge case),
    scan all of them and print a warning for this unexpected use case

  Signed-off-by: ...
  ```

  Summary paragraph plus bullets:

  ```
  fix(ci): add native codespell gate

  Catch spelling issues locally before PR via check-super-linter-native.

  - Rename the typing_extensions import alias to typing_ext in tests
  - Add scripts/check_codespell.py with .codespellrc parity
  - Wire codespell into check-super-linter-native and dev deps

  Signed-off-by: ...
  ```

- **DCO signoff:** All commits must include a `Signed-off-by` line attesting
  to the [Developer Certificate of Origin](https://developercertificate.org/).
  Use `git commit -s` to add it automatically. CI will reject PRs whose commits
  lack a valid signoff.
- **Commit signing (required):** All commits must be cryptographically
  signed (GPG or SSH). Use `git config commit.gpgsign true` to enable
  automatic signing. This is why squash and rebase merges are disabled --
  both strip contributor signatures. See [Commit signing setup](#commit-signing-setup)
  below for step-by-step instructions.

**Branch protection (GitHub):** Configure branch protection for `main` to
require PR reviews, passing CI, require signed commits, and disallow
force-push to `main`. Under Settings > General > Pull Requests, enable only
"Allow merge commits" and disable "Allow squash merging" and "Allow rebase
merging" so that the only available merge method preserves signatures.

**Super-linter / commitlint:** [`.commitlintrc.json`](.commitlintrc.json) extends
`@commitlint/config-conventional` (bundled in the super-linter image). With
`defaultIgnores: true`, merge commits such as GitHub’s `Merge pull request …`
and `Merge branch …` are skipped so only normal commits are checked against
Conventional Commits. Subject length in commitlint follows the conventional
preset (stricter than the 50-character guideline above); the 50-character rule
remains the project convention for authors.

### Commit signing setup

All commits must be signed. Git supports two signing backends; both are
equally accepted by the project's checks (`make check-signatures`, the
pre-push hook, and CI). Choose whichever suits your workflow.

The checks differ in scope. CI's `check-signatures` job
(`scripts/check-signatures.sh --presence-only`) requires a signature on
every commit a pull request or merge queue entry adds, including commits
on branches merged into it; it needs no keys, so it checks presence only.
Local `make check-signatures` and the pre-push hook verify first-parent
commits with your own keys. On merge, the `default-renovate` ruleset on
`main` (`required_signatures`, no bypass) requires GitHub-verified
signatures on every commit, so upload your signing key to GitHub (see
[docs/FAQ.md](docs/FAQ.md)). To reproduce a CI failure locally, run
`./scripts/check-signatures.sh --presence-only origin/main HEAD`.

**Option A: GPG signing**

1. Generate a key (ed25519 recommended, or RSA 4096):

   ```sh
   gpg --full-generate-key
   ```

2. Find your key ID:

   ```sh
   gpg --list-secret-keys --keyid-format=long
   ```

   Look for the long hex ID after `sec ed25519/` (or `sec rsa4096/`).

3. Configure Git:

   ```sh
   git config user.signingkey <KEY_ID>
   git config commit.gpgsign true
   git config tag.gpgsign true
   ```

4. Upload your public key to GitHub:

   ```sh
   gpg --armor --export <KEY_ID>
   ```

   Paste the output at GitHub > Settings > SSH and GPG keys > New GPG key.

5. If you use SSH sessions or a headless environment, add to your shell
   profile (e.g. `~/.bashrc`):

   ```sh
   export GPG_TTY=$(tty)
   ```

**Option B: SSH signing (Git 2.34+)**

1. Use an existing SSH key or generate one:

   ```sh
   ssh-keygen -t ed25519
   ```

2. Configure Git:

   ```sh
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/id_ed25519.pub
   git config commit.gpgsign true
   git config tag.gpgsign true
   ```

3. Upload the public key to GitHub > Settings > SSH and GPG keys. Add it
   as a **Signing key** (not just Authentication key).

4. For local strict verification (`make check-signatures`) to validate
   your own signatures, create an allowed signers file:

   ```sh
   echo "$(git config user.email) $(cat ~/.ssh/id_ed25519.pub)" \
       >> ~/.ssh/allowed_signers
   git config gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
   ```

**Verify your setup:** After committing, run `make check-signatures` to
confirm your commits pass strict signature validation. The pre-push hook
(installed via `make setup-hooks`) also runs this check automatically before
each push.

For full details, see
[GitHub's guide to signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification).

## Versioning and releases

We use [Semantic Versioning](https://semver.org/) (SemVer). All crates
share a single workspace version defined in the root `Cargo.toml` under
`[workspace.package]` (see PRD MOD-007). Individual crates inherit it
with `version.workspace = true`.

**Pre-1.0 (0.x.y):** MINOR = new features (e.g. new plugin, new reporter);
PATCH = bug fixes, documentation.

**1.0.0 onward:** Standard SemVer (breaking = MAJOR, new feature = MINOR,
fix = PATCH).

**Release checklist:**

Release builds (`make release` or `cargo build --release` via the release
workflow) produce binaries stripped of symbols (NFR-023) for security and
smaller size. `make release` and the release/`build-matrix` CI jobs compile
with `RUSTFLAGS=-Dwarnings` so rustc warnings fail the build.

1. Update [CHANGELOG.md](CHANGELOG.md): add a curated `## [X.Y.Z]` section
   matching the new tag (without `v`) **before** creating the release tag.
   Keep version bullets only; do not add maintainer workflow text to the
   CHANGELOG header (release mechanics live here). Curate bullets for users
   of the **previous published tag** (see **Changelog audience** below). The
   Release workflow uses
   [scripts/extract-changelog-for-release.sh](scripts/extract-changelog-for-release.sh)
   to populate the GitHub Release body; it **fails** if that section is
   missing (OpenSSF Best Practices `release_notes`).
2. Bump `version` in the root `Cargo.toml` `[workspace.package]` section
   per SemVer, and update matching `version` fields in
   `[workspace.dependencies]` for internal `vlz-*` crates (or run
   `make generate-packaging`, which syncs both packaging specs and workspace
   dependency versions).
3. Run `make generate-packaging` to update APKBUILD and PKGBUILD with the
   new version.
4. Run `make sync-vlz-crate-assets` so `crates/core/vlz/assets/` and
   `build-metadata.toml` match `scripts/config-comments.toml`, `man/vlz.1`,
   and `pyproject.toml`.
5. Merge to `main` and run `make check`.
6. Run `make release-preflight` (CHANGELOG, OBS/packaging, crates.io manifest
   checks, and local publish layout round-trip via
   [scripts/release-verify-upload-roundtrip.sh](scripts/release-verify-upload-roundtrip.sh)).
   Re-run after the release PR merges if `release.yml` or `scripts/release-*.sh`
   changed.
7. Create and push the signed tag (tag only, never `main`):
   `make release-tag-push TAG=v0.1.0`
   (or `./scripts/release-signed-tag.sh push v0.1.0`).
8. Confirm `release.yml` follows this channel order on a tag push:
   build and attest artifacts, create a **draft** GitHub Release, run the
   three-OS **CLI contract smoke** and the Homebrew draft formula check,
   upload OBS sources and wait for those builds, publish workspace crates
   to crates.io (`publish-crates`), then publish the GitHub Release
   (`gh release edit --draft=false`). After that public release,
   `promote-ghcr-tags` retags the already signed GHCR digest as
   `:X.Y.Z` and, for a stable release, `:latest`. `publish-homebrew-tap`
   updates the tap from the published `vlz.rb`. A failed draft check
   leaves the release in draft. Recover with the rules in **Failed
   release before publish**. After any irreversible channel has
   published, cut the next patch instead of moving the tag.
  On a failed `release.yml` run, search `label:ai-learnings` and create or
  bump Learning issues via
  [scripts/ai-learnings-gh-post.sh](scripts/ai-learnings-gh-post.sh)
  before or in parallel with the fix (see release-prepare skill).
  Confirm OBS automation succeeds:
   - Ensure repository secrets `OBS_USER`, `OBS_PASSWORD`, and
     `OBS_TOKEN_REBUILD` are set for upload-driven OBS publishing
     (`osc` upload plus rebuild trigger):
     `osc token --create --operation rebuild <OBS_PROJECT> <OBS_PACKAGE>`.
   - Ensure `packaging/obs/obs-project.env` points at the intended OBS target.
   - When adding or removing OBS build targets, edit
     `packaging/obs/project/_meta` in git; the release workflow pushes it to
     OBS with `scripts/sync-obs-project-meta.sh --push` before source upload.
   - Run `make check-obs-packaging` and confirm OBS signing key metadata is
     present for the configured OBS project.
   - Run `make check-distro-rust` (and `VLZ_DISTRO_RUST_LIVE=1 make
     release-preflight` when Docker is available) so the MSRV is buildable on
     every enabled distro before the tag is pushed (see "Rust toolchain and
     MSRV policy").
   - OBS upload automation also renders `verilyze.changes` from the same
     `CHANGELOG.md` section as the GitHub Release body (no extra manual step
     beyond updating `CHANGELOG.md`).

**Publish constraints** (caught locally by `make release-preflight` and
`tests/scripts/test_release_workflow_supply_chain.py` when `release.yml`
changes):

- GitHub Releases require **unique asset basenames** across platforms. Publish
  versioned platform archives (`vlz-<version>-linux-x86_64.tar.gz`, and so on),
  not assets all named `vlz`. The published platforms are `linux-x86_64`,
  `linux-aarch64`, `linux-x86_64-musl`, `linux-aarch64-musl`,
  `macos-aarch64`, and `windows-x86_64`.
- `scripts/release_channel_manifests.py` renders the Homebrew, Scoop, and
  winget manifests (`vlz.rb`, `vlz.json`, `verilyze.vlz*.yaml`) from
  `SHA256SUMS` before those manifests are checksummed and signed.
- Before the GitHub Release is published, `homebrew-formula-draft` runs
  `scripts/release-check-homebrew-formula.sh` against the draft `vlz.rb` and
  archives on macOS and Linux.
- After the GitHub Release is published, `publish-homebrew-tap` calls
  `.github/workflows/homebrew-tap.yml`, which verifies `vlz.rb` against
  `SHA256SUMS` and its Sigstore bundle and writes it to `Formula/vlz.rb` in
  `verilyze/homebrew-tap` with GitHub GraphQL `createCommitOnBranch`, which
  produces a GitHub-signed commit. Prereleases are skipped, and a newer tap
  formula is never downgraded. Create that tap once from
  `packaging/homebrew/tap/`. Store the
  tap-only GitHub App credentials as `HOMEBREW_TAP_APP_CLIENT_ID` and
  `HOMEBREW_TAP_APP_PRIVATE_KEY` in the `homebrew-tap` environment (limited
  to `v*` tags). `HOMEBREW_TAP_TOKEN` is a fallback fine-grained token that
  can write only to the tap. A stable release fails the tap job when
  neither credential is set. Prereleases still skip the tap. If the tap
  job fails after GitHub publish, rerun `homebrew-tap.yml` with that
  published `tag`. Do not move the tag or cut a patch solely because the
  tap update failed.
- Build each archive **once** on its platform runner
  (`scripts/release-build-platform-archive.sh`). Do not re-archive in
  `create-draft` (that would invalidate SLSA subject digests).
- `softprops/action-gh-release` uploads basenames as-is; stage a flat
  `github-upload/` directory (`scripts/release-stage-github-upload.sh`). It
  does not support `path#name` rename syntax.
- `SHA256SUMS` uses the same flat basenames as the release page, so
  `gh release download` followed by `sha256sum -c SHA256SUMS` needs no
  layout restore.
- SLSA provenance subjects are the **archives** (archive-only); the executable
  inside is covered transitively by the archive digest (SEC-021).
- `slsa-verifier` builder regex must accept both the generator version tag
  and the Renovate-pinned workflow SHA (`SLSA_GENERATOR_PIN_SHA`).

**crates.io** (OP-001, DOC-009):

- **Auto-discovery (no manual allowlist):** [scripts/crates_publish.py](scripts/crates_publish.py)
  discovers every publishable crate under `crates/` (`publish = false` is
  skipped, e.g. fuzz helpers). Publish order is a topological sort of
  internal `vlz` / `vlz-*` dependencies. Do **not** maintain a hard-coded
  crate name list or regex allowlist; run `make check-crates-publish` instead.
- All production workspace crates publish on tagged releases in bottom-up
  dependency order via [scripts/cargo-publish-release.sh](scripts/cargo-publish-release.sh).
  That script retries HTTP 429 rate limits using the `try again after` timestamp
  in the cargo error body (and the matching `Retry-After` header when legacy
  cargo dumps response headers), up to five retries per crate, honoring waits
  up to one hour. Re-run the release job if a longer throttle applies; publish
  skips a crate already on the registry only when the crates.io checksum
  matches the crate that would be published now. A lookup error, checksum
  mismatch, or duplicate-upload response that cannot be matched to the
  local crate fails the job. First-time publish of many
  **new** crates can take several hours (burst of five, then ten minutes per
  additional new crate).
- Set repository secret `CARGO_REGISTRY_TOKEN`, or configure crates.io
  trusted publishing for this repository/workflow (`release.yml`). The
  `publish-crates` job prefers an OIDC token from
  `rust-lang/crates-io-auth-action` and falls back to the secret.
- When a GitHub Release is already published but crates.io publish was
  incomplete (for example HTTP 429 on first-time crate names), finish the
  same SemVer with **Actions → Publish crates** (`crates-publish.yml`,
  `workflow_dispatch`). Dispatch that workflow only with the published
  release tag. It refuses `main`, a SHA, or a draft release. The job
  retries rate limits with the same script as `publish-crates`, and it
  skips a published crate only when the checksum matches.
- Local preflight: `make check-crates-publish` (manifest, vlz assets, leaf
  `cargo package` checks). Full `cargo package -p vlz` succeeds only after
  dependencies exist on the registry.
- Once a version is on crates.io it is immutable; cut the next patch release
  instead of republishing the same SemVer.

**Adding a new production crate** (core, language, provider, or db-backend):

1. Create the crate under `crates/` with `package.description` mentioning
   **verilyze** and registry fields inherited from the workspace
   (`keywords`, `categories`, `readme`, `rust-version` via `*.workspace = true`).
2. Add the crate to workspace `members` (and `default-members` when it is part
   of the default build) in the root [Cargo.toml](Cargo.toml).
3. When other crates depend on it with `{ workspace = true }`, add a matching
   `[workspace.dependencies]` entry (`path` under `crates/`, `version` equal to
   `[workspace.package].version`).
4. Run `make check-crates-publish` (manifest validation, vlz assets, leaf
   `cargo package`). Optional crates linked only by direct `path =` (e.g.
   `vlz-lsp`) still publish when present under `crates/` without a workspace
   dependency key.

**Future work:** `workflow_dispatch` on `release.yml` still skips
`create-draft` / `publish-release` (`if: github.event_name == 'push'`).
It also skips OBS upload and GHCR user-tag promotion. Use
`make obs-upload-dry-run` for a local no-upload OBS exercise.
Local round-trip is the pre-tag substitute until a dispatchable publish
dry-run exists.

### Failed release before publish

If `release.yml` fails **before** the GitHub Release is published
(`gh release edit --draft=false` never ran), stabilize on **one** version and
**one** tag name. Do not bump the patch version for each CI fix attempt.

1. Fix on the release branch with ordinary commits (keep `Cargo.toml` at `X.Y.Z`).
2. Add bullets under the existing `## [X.Y.Z]` section in `CHANGELOG.md` per
   **Changelog audience** below (not every stabilization commit is **Fixed**).
3. Choose recovery by failure type:

| Situation | Action |
|-----------|--------|
| Transient (network, rate limit, secret fixed in GitHub UI) | Re-run failed jobs on the same tag/commit |
| Draft check failed and crates.io, OBS, and the GHCR version tag are still unpublished | Fix, then move the tag if the commit must change |
| Code or workflow script fix, and a tag move is still allowed | Move the tag to the fix commit and push again (see below) |
| Draft GitHub Release exists with broken assets, and a tag move is still allowed | `gh release delete vX.Y.Z --yes`, then move tag or re-run |
| crates.io, OBS sources or a published OBS build, or the GHCR version tag already published for this version | Do not move the tag. Rerun failed jobs on the same commit, or cut the next patch if the commit must change |
| A `release.yml` run for that tag is still in progress | Do not move the tag until that run finishes |
| Homebrew tap failed after GitHub publish | Rerun `homebrew-tap.yml` for the published tag |
| Stable release failed because tap credentials were missing | Set the credential and rerun the tap job |

**Move tag and retry** (same version; refuses if the GitHub Release is
already published, if crates.io / OBS / the GHCR version tag already has
that version, if crates.io cannot be queried, or if a `release.yml` run
for the tag is still in progress):

```sh
make release-tag-move TAG=vX.Y.Z
```

Matching crates.io checksums do **not** make a tag move safe. Those
checksums cover `.crate` archives only. A later commit can leave every
crate checksum unchanged and still change GitHub binaries, OBS sources, or
the GHCR digest.

`release-signed-tag.sh` treats the user-facing GHCR version tag as the
GHCR publish point. The staging `sha-<commit>` tag is pushed during the
build, before draft checks, so a failed draft check can still move the
tag.

OBS publishes RPMs when builds succeed. After `wait-obs-builds` succeeds,
RPMs can be installable before crates.io and the GitHub Release finish.
That residual window is accepted. If a later OBS or publish step fails
after those RPMs are already public, do not move the tag.

Re-pushing the tag triggers a new `release.yml` run on the updated commit.
The release workflow uses a concurrency group for the tag ref and does
not cancel an in-progress run.

**After publish:** If the GitHub Release was already published, do **not**
move the tag. Cut the next patch version (`X.Y.(Z+1)`) instead.

### Changelog audience

When drafting or stabilizing `## [X.Y.Z]` **before** `gh release edit
--draft=false`:

1. Compare against the **previous published tag** (`git describe --tags
   --abbrev=0` on the parent release), not against failed draft attempts of
   the current version.
2. **Fixed** -- only defects a user of that previous tag could observe.
3. **Added** -- new capabilities; include polish on features that never
   shipped in any earlier tag.
4. **Changed / Removed** -- packaging matrix, MSRV (`rust-version`) and its
   BuildRequires, OBS target enablement, or breaking behavior vs the previous
   tag.
5. **Omit** -- `release.yml`, CI, secrets, registry account, and other
   maintainer-only workflow changes. File or bump `ai-learnings` when systemic
   (see release-prepare skill).

**v0.10.0 lesson (case study, do not retroactively edit published sections):**
stabilization bullets such as OBS `rust1.98` BuildRequires, disabling OBS
targets, and tolerating crates.io publish failures were pipeline or packaging
changes vs v0.9.1, not **Fixed** defects users of v0.9.1 could have hit.
SBOM import hardening was new-feature polish, not a regression fix.

**After publish (frozen):** Once `gh release edit --draft=false` has run for
`vX.Y.Z`, do **not** retroactively edit that `## [X.Y.Z]` section in
CHANGELOG.md or the published GitHub Release body for that tag. Cut
`X.Y.(Z+1)` for further user-facing fixes.

**Optional:** Trigger `release.yml` via **workflow_dispatch** from a branch ref
to exercise the build jobs without pushing a tag. Dispatch does not upload
OBS sources and does not push GHCR user tags. Use `make obs-upload-dry-run`
to build OBS source artifacts locally. Tag push remains the canonical
publish for SemVer artifacts and GitHub Releases.

**Verify locally (optional):** `./scripts/extract-changelog-for-release.sh X.Y.Z > /tmp/notes.md`
   The argument must be **SemVer without a `v` prefix** (Cargo-style, aligned
   with `[workspace.package].version`); invalid strings exit **2** (PRD OP-019).

## Rust toolchain and MSRV policy

Two pins exist on purpose, and they have different jobs:

| Pin | File | Job | Who moves it |
|-----|------|-----|--------------|
| Dev/CI toolchain | [`rust-toolchain.toml`](rust-toolchain.toml) `channel` | Compiler for CI, release binaries, `.deb`, and local builds | Renovate (latest stable) |
| MSRV | root `Cargo.toml` `[workspace.package].rust-version` | Oldest Rust we promise to build with; source for RPM `BuildRequires`, crates.io metadata, and docs | A maintainer, deliberately |

**Rules**

1. The toolchain may lead the MSRV but must never trail it
   (`make check-crates-publish` enforces `toolchain >= rust-version`). A
   Renovate toolchain bump never edits `rust-version`.
2. The MSRV must be at most the Rust version shipped by every **enabled**
   distro target: the repositories in
   [`packaging/obs/project/_meta`](packaging/obs/project/_meta) minus the
   package-level disables in [`packaging/obs/rpm/_meta`](packaging/obs/rpm/_meta).
   The per-distro facts live in
   [`packaging/obs/distro-rust.toml`](packaging/obs/distro-rust.toml); run
   `make check-distro-rust` (part of `make check-fast`).
3. Raise `rust-version` only when code or a dependency needs a newer compiler,
   and only after `make check-distro-rust` (ideally with
   `PYTHONPATH=. python3 scripts/distro_rust.py --live`) shows every enabled
   target ships it. Do it in its own PR with a CHANGELOG **Changed** entry, and
   cut a minor release (Cargo treats an MSRV change as a minor incompatibility).
   Then run `make generate-packaging` so the OBS and local RPM specs follow.
4. If a stable distro cannot ship the Rust we need, drop that target in a PR
   (`<disable repository="..."/>` in `packaging/obs/rpm/_meta`, record
   `disabled_reason` in `distro-rust.toml`, add a CHANGELOG **Changed**
   note). Never discover this after the tag: published tags are immutable.
5. New dependency versions must not silently raise the floor. The workspace
   uses the MSRV-aware resolver (`resolver = "3"`), and the CI `msrv` job runs
   `cargo check --workspace --all-targets --locked` with exactly
   `rust-version`.

**Gates (shift left)**

| Stage | Gate |
|-------|------|
| Local / PR | `make check-distro-rust` and `make check-packaging` (specs match `rust-version`) in `make check-fast` |
| PR | `msrv` job in [`ci.yml`](.github/workflows/ci.yml); [`distro-build.yml`](.github/workflows/distro-build.yml) builds with distro `rust`/`cargo` in containers when `Cargo.*`, `rust-toolchain.toml`, or `packaging/**` change |
| Nightly | `distro-build.yml` schedule: live OBS/container probe (fails on overclaim), enabled-target builds, and non-blocking canaries for disabled OBS targets plus Alpine/Arch |
| Pre-tag | `make release-preflight` (set `VLZ_DISTRO_RUST_LIVE=1` to probe OBS/containers); `release.yml` `preflight-release` fails before any build or OBS upload |
| Post-tag | `wait-obs-builds` remains the backstop, not the first line of defense |

**Required checks (branch ruleset):** the `default` ruleset on `main`
requires the `msrv` check context. Keep `distro-build` / `build-*`
advisory: that workflow has no `merge_group` trigger and uses a path
filter, so requiring those contexts would pend on unrelated PRs. The
offline `make check-distro-rust` gate already runs inside the required
`check` job via `check-fast`.

**Adding or changing a distro target:** edit `packaging/obs/project/_meta`,
add a matching `[targets.<repository>]` table in `distro-rust.toml` (image,
probe command, build-deps command, `rust_available`, `verified_at`; for SUSE
set `probe_kind = "obs"` and `obs_project` when the `_meta` path project is
not where packages are built), then run
`make check-distro-rust check-obs-packaging`. Non-OBS advisory canaries go in
`[canaries.*]`. Update the supported-distro table in [INSTALL.md](INSTALL.md)
in the same PR.

**Rationale:** Cargo's
[Rust version guide](https://doc.rust-lang.org/cargo/reference/rust-version.html)
recommends a stated policy, CI verification with the MSRV compiler, and MSRV-aware
dependency resolution. Libraries such as Tokio keep a rolling MSRV and bump it
only in minor releases. Distro packagers build offline with distro Rust, so
that is the floor that matters for RPM targets. Debian/Ubuntu `.deb` files and
release binaries use rustup and are covered by the CI toolchain and the `msrv`
job.

## Adding a new language plugin

To add support for a new language (e.g., Java), you implement three traits
(`ManifestFinder`, `Parser`, `Resolver`), register them via a macro, and gate
the crate behind a Cargo feature. Before implementing a parser, check whether
the manifest format is compatible with an existing parser (e.g. TOML, JSON);
see PRD NFR-025 for parser selection guidance. Formal trait contracts (method signatures,
error types) are in [architecture/PRD.md](architecture/PRD.md) MOD-002 and
FR-020. The diagrams below illustrate the model.

**Registration flow** -- Plugins register at compile time; the binary discovers
them at startup:

```mermaid
sequenceDiagram
    participant Core as vlz "(core binary)"
    participant Registries as "per-trait OnceLock registries"
    participant Plugin as "language / provider crate"

    note over Registries: One Vec per trait: FINDERS, PARSERS,<br/>RESOLVERS, REACHABILITY_ANALYZERS,<br/>PROVIDERS, DB_BACKENDS, REPORTERS,<br/>INTEGRITY_CHECKERS, REMEDIATORS

    %% Plug‑in registration (compile-time, one-way)
    Plugin -) Registries: vlz_register!(Trait, Impl)  // pushes Box::new(Impl) to the matching registry

    %% Runtime start‑up (core reads the compiled registries)
    Core ->> Registries: ensure_default_*() / enumerate plug‑ins
    Registries -->> Core: ManifestFinder instances
    Registries -->> Core: Parser instances
    Registries -->> Core: Resolver instances
    Registries -->> Core: ReachabilityAnalyzer instances
    Registries -->> Core: CveProvider instances
    Registries -->> Core: DatabaseBackend instances
    Registries -->> Core: IntegrityChecker instances
    Registries -->> Core: Reporter instances
    Registries -->> Core: Remediator instances
```

**Data pipeline** -- Your `ManifestFinder`, `Parser`, and `Resolver`
implementations participate in this data pipeline. See
[execution-flow.mmd](architecture/execution-flow.mmd) for where this pipeline
fits in the full scan.

```mermaid
flowchart LR
    Root[Scan root] --> Finder[ManifestFinder::find]
    Finder --> Manifests[Manifest paths]
    Manifests --> Parser[Parser::parse]
    Parser --> DepGraph[DependencyGraph]
    DepGraph --> Resolver[Resolver::resolve]
    Resolver --> Packages[Vec Package]
    Packages --> CVE[CVE lookup]
```

### Reachability and remediator coverage (must)

Every language plugin except SBOM ships both a `ReachabilityAnalyzer` (Tier
B/C, plus a `<lang>-tier-d` feature) and a `Remediator` (`ApplyStrategy`
variant, `vlz fix` registration, `report.json` `apply_strategy` enum entry).
SBOM inventories are pre-resolved, so they are exempt. Update
[docs/capabilities.md](docs/capabilities.md) in the same change.

### Lock-first resolver contract (must)

Language plugins shall retain lock-graph roots and version-aware edges when
the lock or manifest records them (FR-052). Emit `scope` from declared
prod / dev / optional tables. Omit `dependency_paths` when a source has no
edges; never invent paths. Optional edge-parse failures keep the pin scan
and warn; required lock structure failures still exit 4.


Language plugins must not give a false sense of coverage. Follow this order
in `Resolver::resolve` (helpers in `vlz_manifest_parser`:
`skip_package_manager_reason`, `require_transitive_or_fallback`,
`direct_only_result_from_graph`). Requirements: PRD FR-022, FR-022a, FR-024,
SEC-023, FR-009, FR-010.

1. Parse a **usable** lock (adjacent or parent, language rules in Appendix A)
   **before** `skip_package_manager_reason`. `--offline` / `--benchmark` must
   still use committed pins.
2. A usable lock is readable and yields at least one pin (or the
   language-specific equivalent: `go.sum` checksum identities count; a Gradle
   lock that is only `empty=` does not).
3. Empty or unreadable lock plus **declared** direct dependencies is not
   Transitive. Empty lock plus an **empty** manifest (no declared deps) may
   be an empty project (exit 0).
4. After a usable lock: Transitive. After skip-PM without a usable lock:
   DirectOnly (FR-022a). Else, if Appendix A documents a non-executing PM on
   PATH (`cargo metadata`, `go list`), that tool may still run. Else gated
   package-manager execution (`allow_dependency_code_execution`). Else
   FR-022 exit **4**.
5. **New languages whose package manager executes project code** (npm, Gradle,
   Bundler, pip install, and similar) fail closed like JavaScript, Java, Ruby,
   and Python (default lock-less exit **4**). Do not copy Rust/Go: those still
   run `cargo metadata` / `go list` when the tools are on PATH (Appendix A).
6. Crate tests: offline plus usable lock is Transitive; empty lock is not
   Transitive; default lock-less is FR-022 or the documented cargo/go
   exception.

**CLI contract** (`tests/cli_contract/`, `make cli-contract`):

| Case | Modes | Expect |
|------|-------|--------|
| `fixtures/<lang>/lock` scan `--offline` | smoke | `[6, 86]`, default format (no `--format`) |
| Default lock-less | smoke or full | `[4]` except Rust/Go |
| Rust/Go lock-less `--offline` | smoke | `[6, 86]` (CI has `cargo`/`go`) |
| Empty lock plus a **non-empty** manifest dep | full | not Transitive / not unqualified "No vulnerabilities found." |
| CycloneDX pin (`*-lock-offline-pin`) | full | known package name in stdout |

Use a `.fixture` suffix for SCA-sensitive names. Add the language to
`scripts/cli_contract.py` `DEFAULT_LANGUAGES` and to both `runtime` and
`runtime-mem` in `crates/core/vlz/Cargo.toml`. `make test-scripts` checks
registry completeness against the `runtime` feature list.

**Docs with the language:** Appendix A row, FAQ subsection, CHANGELOG
`[Unreleased]`, and `vlz languages` output.

### Reachability tiers (maintainer reference)

Use the same tier names in code comments, docs, and tests:

- **Tier A** -- No source analysis. `reachable` is unknown.
- **Tier B** -- Consumer-project import/reference analysis against package identity.
  Emit `true` only for unambiguous positive evidence, `false` only for
  confident absence, otherwise unknown.
- **Tier C** -- Tier B plus advisory symbol/path metadata for CVE-specific matching.
- **Tier D** -- Tier C plus deeper first-party source inspection (AST or
  import-aware selectors). Not a dependency call graph.

Tier B must not imply Tier C or Tier D precision. When in doubt, prefer
unknown over false.

Runtime selection currently supports `off`, `tier-b`, and
`best-available` via config `reachability_mode`, env
`VLZ_REACHABILITY_MODE`, or CLI `--reachability-mode`.
Default is `best-available`: Tier B plus Tier C (advisory symbol/path
metadata) where the language analyzer supports it. Use `tier-b` for
package-level-only scans. `reachable: false` is heuristic and does not
suppress findings. GitHub, NVD, and Sonatype stay package-level when they
lack OSV-shaped symbol metadata.
Python, Go, and JavaScript Tier D are on in the default `vlz` feature set
(`python-tier-d`, `go-tier-d`, `javascript-tier-d`). Rust Tier D
(`rust-tier-d`) is opt-in because it links `syn`. JavaScript Tier D matches
import bindings to advisory trailing identifiers in first-party sources only
(no dependency source fetch). Tier D never emits `reachable: false` and never
downgrades a Tier C reachable decision.

Set `VLZ_REACHABILITY_PERSIST_CACHE=1` (or `true`/`yes`) to persist Tier B and
per-CVE Tier C **decisions** under `.vlz/reachability-cache.json` in the scan root.
Tier C persist is write-only: decisions are recomputed every scan; only the
written keys are updated for observability/debugging. Evidence locations
(first-party file and line for advisory symbol matches) are recomputed on every
scan so line numbers stay current; the persist cache stores reachability
decisions only, not evidence paths.

#### Symbol avoidance evidence (`best-available`)

When `reachability_mode` is `best-available` and the CVE provider lists advisory
symbols (OSV `ecosystem_specific`, etc.), JSON and plain/HTML reports may include:

- `advisory_symbols` -- symbol hints from the advisory (what to avoid if you must
  stay on a vulnerable version)
- `evidence` -- first-party source lines where those symbols appear (`path`,
  `start_line`, `symbol`)
- `symbol_usage` -- `used`, `not_found`, or `unknown` for first-party references

Tier B (the default mode) does not emit symbol-level evidence. Matches are
reference-site heuristics (imports, names), not proof that a vulnerable code path
executes. Many advisories lack symbol metadata; when symbols are absent, evidence
is omitted. Declaration-line spans (Tier 1, FR-036a) are separate from reachability
evidence: JSON `declarations[]` records where a dependency is declared in a
manifest or lockfile (`path`, `start_line`, `kind`). They are best-effort metadata,
not proof of vulnerable code execution.

SARIF: when reachability `evidence` exists, consumer source lines are primary
`locations` and declaration lines (when known) appear in `relatedLocations`.
When evidence is absent but declaration lines are known, declarations are primary
`locations`; otherwise manifest paths are file-level URIs only.

### Reachability analyzer plugin

Tier B language logic is pluginized. Language crates implement
`ReachabilityAnalyzer` from
`crates/core/vlz-reachability-trait/src/lib.rs` and register defaults in
core startup, similar to finder/parser/resolver registration.

1. Create a new crate under `crates/languages/` (e.g.
   `crates/languages/vlz-java/`) that implements:
   - `ManifestFinder` -- discover manifest files (e.g. `pom.xml`).
   - `Parser` -- parse manifest into `DependencyGraph`.
   - `Resolver` -- resolve to `Vec<Package>` (e.g. using lock file or package
     manager).
   - `ReachabilityAnalyzer` -- Tier B package reachability decision for this
     language.
2. Gate the crate behind a Cargo feature in the `vlz` binary: add your crate
   (e.g. `vlz-java`) as an optional dependency and define a feature (e.g.
   `java`) that enables it. When the feature is enabled, your crate is compiled
   and its `vlz_register!` calls run (see Registration flow above). For feature
   mechanics and examples, see **Feature gating** below.
3. In the binary’s startup path, when the feature is enabled, register your
   implementations via `vlz_register!` (or push to the registry directly).
4. **Add fuzz targets** for each manifest or lock format your parser supports
   (NFR-020, SEC-017). Parsers accept untrusted manifest files; fuzzing ensures
   no crash on malformed input (SEC-017). Keep **both** engines in sync (same
   basename, e.g. `fuzz_pyproject_toml`):
   - **AFL++ (NFR-020):** `tests/fuzz/fuzz_targets/<format>.rs`, seed corpus
     under `tests/fuzz/corpus/<format>/`, `[[bin]]` in `tests/fuzz/Cargo.toml`,
     and a line in `scripts/fuzz-targets.map`.
   - **cargo-fuzz / ClusterFuzzLite:** `fuzz/fuzz_targets/fuzz_<format>.rs`
     (no `catch_unwind`; libFuzzer must see panics), seed corpus under
     `fuzz/corpus/fuzz_<format>/` (copy from the AFL corpus), and `[[bin]]` in
     `fuzz/Cargo.toml`.
   - Run `make check-fuzz-target-parity` (also part of `make check-fast`).
5. **Parser fixtures:** Do not commit files under the canonical names that
   SCA tools auto-detect (`Gemfile.lock`, `package-lock.json`, `go.mod`,
   `poetry.lock`, `pom.xml`, `Cargo.lock`, `*.gemspec`, and similar). Use a
   `.fixture` suffix (for example `Gemfile.lock.fixture`). Tests that need
   discovery by basename should copy the bytes into a temp directory. This
   keeps OpenSSF Scorecard, the GitHub dependency graph, Dependabot alerts,
   default `vlz scan`, and similar scanners from treating fixtures as
   product dependencies. `cargo test -p vlz` includes
   `committed_test_trees_avoid_sca_sensitive_basenames`, which walks `tests/`
   and `crates/**/tests/**` using each finder's `is_sca_sensitive_basename`.
   The AFL package files `tests/fuzz/Cargo.toml` and `tests/fuzz/Cargo.lock`
   are exempt; fuzz corpus files are not.
6. **Capability matrix:** Update [architecture/PRD.md](architecture/PRD.md)
   Appendix A and [docs/capabilities.md](docs/capabilities.md) together so the
   readable matrix stays aligned with lock formats and remediator coverage.

See [architecture/PRD.md](architecture/PRD.md) MOD-002 and FR-020 for the
formal trait contracts.

### Adding a new CVE provider

Per MOD-001 and MOD-002, optional CVE providers live in **separate crates**
(e.g. `vlz-cve-provider-nvd`). The default OSV provider remains in
`vlz-cve-client`; additional providers use their own crates.

1. Create a new crate under `crates/providers/` (e.g.
   `crates/providers/vlz-cve-provider-nvd/`) that:
   - Depends on `vlz-cve-client` (trait `CveProvider`, types `FetchedCves`,
     `ProviderError`) and `vlz-db` (`Package`, `CveRecord`).
   - Implements `CveProvider` (including `name()` for provider selection).
   - Implements `RawVulnDecoder` (or provides a decoder) and registers it
     with `vlz_cve_client::register_decoder()` so the cache can decode your
     provider's raw JSON back to `CveRecord`s.
2. Gate the crate behind a Cargo feature in the `vlz` binary (e.g. `nvd`).
   When the feature is enabled, your crate is compiled and registers its
   provider and decoder at startup.
3. In the binary's startup path (e.g. `ensure_default_cve_provider`), when
   the feature is enabled, register your provider via `vlz_register!` or push
   to the PROVIDERS registry.

**Important:** Map retryable errors (connection timeout, connection refused,
rate limiting 429, server errors 5xx) to `ProviderError::Network` or
`ProviderError::Transient` so that `RetryingCveProvider` automatically
applies exponential backoff (NFR-005, SEC-007). Use
`Transient { retry_after_secs: Some(n), ... }` when the upstream API returns
a Retry-After value (e.g. HTTP 429 with header).

**Provider-specific notes:** NVD uses CPE for package lookup; map PyPI
packages to `cpe:2.3:a:{package}:{package}:{version}:*:*:*:*:python:*:*`
(package name as vendor; NVD's cpeName rejects wildcard vendor). NVD
unauthenticated rate limit is 5 req/30s. Opt-in multi-provider merge
(FR-019-EXT) is available via `--providers osv,nvd` (or `all`) /
`VLZ_PROVIDERS` / config `providers`; default remains a single provider
(`osv`). The cache keys entries per `(package, provider)`.

**Auth and credential redaction:** Providers that accept credentials (e.g.
GitHub via `GITHUB_TOKEN`/`VLZ_GITHUB_TOKEN`, Sonatype via
`VLZ_SONATYPE_EMAIL`+`VLZ_SONATYPE_TOKEN`) must read from environment
variables only; never store or log credentials. Error messages and
`ProviderError::Display` must never contain token values or email addresses
(SEC-020). Add tests that assert error output does not contain credential
strings (e.g. `assert!(!format!("{}", err).contains("secret"))`).

## Adding or updating configuration keys

Config docs are generated from a single source. When adding or changing a
config key:

**Source of truth:** `crates/core/vlz/src/config.rs` and
`crates/core/vlz-report/src/lib.rs` define defaults.
`vlz config --list` prints the canonical table.

**Workflow:**

1. Add the key to `config.rs` (and ensure `vlz config --list` includes it).
2. Add an entry to `scripts/config-comments.toml` with `description`, `type`,
   `env`, `cli`, and `default` (if not in `config --list`).
3. Run `make generate-config-example` to regenerate `verilyze.conf.example`,
   `docs/configuration.md`, `man/verilyze.conf.5`.
4. When changing the CLI (subcommands, options), run `make generate-completions`
   to regenerate shell completions (bash, zsh, fish) in `completions/`, then
   confirm `make check-completions` passes before commit.
5. When changing the CLI (subcommands, options), run `make generate-manpages`
   to regenerate `man/vlz.1` used by `vlz help`. The generated manpage SPDX
   header values come from `pyproject.toml` `[tool.vlz-headers]` (`default_*`).
6. Commit the generated files.

**Verification:** `make check-config-docs` (runs
`generate_config_example.py --check`) fails if outputs are out of sync.
CI runs this as part of `make check`.

**Files:** `scripts/config-comments.toml`, `docs/configuration.md.in`, and
`man/verilyze.conf.5.in` are templates; the script fills placeholders from
config data and `vlz config --list` output.

**Future migration:** If config keys grow significantly, consider extracting a
`vlz-config` crate to centralize schema, env vars, and CLI flags (see
architecture/PRD.md DOC-003 and design notes on single source of truth).

## Feature gating (MOD-003)

The `vlz` binary supports optional capabilities via Cargo features:

- **runtime** = `["redb", "python", "rust", "go", "javascript", "java", "ruby", "php", "dotnet", "dart", "sbom"]`
  -- desktop scan capabilities with on-disk RedB **CVE cache**. When adding a
  new language, add it here **and** to `runtime-mem` so Docker stays in sync.
- **runtime-mem** = `["mem", "python", "rust", "go", "javascript", "java", "ruby", "php", "dotnet", "dart", "sbom"]`
  -- same languages with an in-memory CVE cache (no `redb`; for ephemeral /
  Docker).
- **default** = `["runtime", "completions", "docs", "lsp", "python-tier-d", "go-tier-d", "javascript-tier-d", "java-tier-d", "ruby-tier-d", "php-tier-d", "dotnet-tier-d", "dart-tier-d"]` -- full build with
  runtime capabilities, shell completion generation, man page via `vlz help`,
  the Language Server (`vlz lsp`), and default Tier D reachability for Python,
  Go, JavaScript, Java, Ruby, PHP, .NET, and Dart. Release builds omit the `testing` feature for a smaller
  binary.
- **completions** -- `vlz generate-completions` subcommand (bash, zsh, fish);
  pulls in `clap_complete`. Omitted from Docker image to reduce binary size.
- **docs** -- Man page via **`vlz help`** (runs `man` on embedded `vlz.1`); optional
  `vlz help [SUBCOMMAND]` is accepted and currently shows the same manual (MOD-009,
  DOC-013). When omitted, `vlz help` exits 2 with a message to rebuild or find
  docs online. Omitted in minimal build for smaller binary.
- **docker** = `["runtime-mem"]` -- languages + mem cache, no completions/docs.
  Use for the Docker image (OP-013, FR-025). The Dockerfile uses
  `--no-default-features --features docker`.
- **redb** -- RedB **CVE cache** backend (`vlz-db-redb`). Prefer this for
  durable desktop/CI cache. Do not enable together with `mem` in release
  builds; if both are on (e.g. `cargo clippy --all-features`), RedB wins.
- **mem** -- In-memory CVE cache (`vlz-db-mem`). Process-local only; `--cache-db`
  is rejected (exit 2). Use via `runtime-mem` / `docker`, not alongside `redb`.
- **integrity-sha256** (default) -- SHA-256 seal per RedB cache entry
  (SEC-004), checked by `vlz db verify`.
- **integrity-fips204** -- ML-DSA-65 (FIPS 204) signature per RedB cache entry
  (SEC-005) with a keypair beside the cache DB. Cargo features cannot be
  exclusive, so this wins over `integrity-sha256` when both are on (including
  `--all-features` and `make coverage`). `make cargo-test-fips204` runs its
  tests. With neither feature, no seals are written and `vlz db verify` fails.
- **python** -- Python language plugin (`vlz-python` crate).
- **rust** -- Rust language plugin (`vlz-rust` crate).
- **go** -- Go language plugin (`vlz-go` crate).
- **javascript** -- JavaScript/TypeScript language plugin (`vlz-javascript`
  crate); covers both dialects via `package.json` and npm-ecosystem locks.
  YAML lock formats (`pnpm-lock.yaml`, Yarn Berry `yarn.lock`) use
  `serde_norway` (maintained MIT/Apache-2.0 Serde YAML fork; chosen over
  unmaintained/unsound `serde_yml` per NFR-025 / MOD-004 and `cargo deny`).
- **java** -- Java/Kotlin language plugin (`vlz-java` crate); Maven and Gradle
  manifests with Gradle lock-first transitive resolution; OSV ecosystem `Maven`;
  Tier B/C reachability on `.java` / `.kt` sources.
- **ruby** -- Ruby language plugin (`vlz-ruby` crate); Bundler Gemfile/gems.rb
  and gemspec manifests with Gemfile.lock / gems.locked (OSV `RubyGems`).
- **php** -- PHP language plugin (`vlz-php` crate); Composer `composer.json`
  with `composer.lock` (OSV `Packagist`).
- **dart** -- Dart / Flutter language plugin (`vlz-dart` crate); `pubspec.yaml`
  with `pubspec.lock` (OSV `Pub`; pub.dev hosted only). `dart-tier-d` enables
  Tier D reachability.
- **dotnet** -- .NET / NuGet language plugin (`vlz-dotnet` crate); `*.csproj` /
  `*.fsproj` / `*.vbproj` with `packages.lock.json` (OSV `NuGet`).
- **sbom** -- SBOM inventory plugin (`vlz-sbom` crate); CycloneDX 1.x and
  SPDX 2.2 / 2.3 / 3.0 JSON via allowlisted basenames and `--from-sbom` (FR-038).
- **nvd** -- NVD CVE provider (`vlz-cve-provider-nvd` crate); opt-in.
- **github** -- GitHub Advisory CVE provider (`vlz-cve-provider-github` crate);
  opt-in.
- **sonatype** -- Sonatype OSS Index CVE provider (`vlz-cve-provider-sonatype`
  crate); opt-in.
- **testing** -- Mocks and registry clear helpers for integration tests. Opt-in;
  use `--features vlz/testing` when running `cargo test` directly. `make
  unit-tests` and `make coverage` enable it automatically.
- **perf-instrumentation** -- Compile-time gate for performance counters and
  instrumentation logs (for example Tier-B reachability counters). Opt-in;
  not included in standard default or release builds.
- **sqlite** -- placeholder for a future SQLite cache backend.

False-positive markings always use a portable JSON `FileIgnoreDb`
(`vlz-ignore.json` by default), independent of the CVE cache backend. Legacy
`vlz-ignore.redb` is migrated automatically when opening the default JSON path
in builds that include `redb` (exclusive create: an existing JSON file is never
overwritten). Concurrent `vlz fp mark` processes take an advisory lock and
reload before write so distinct CVE ids are preserved; marking the same CVE
id from two processes is last-writer-wins.

Docker / local FP reuse example:

```sh
vlz fp mark CVE-2024-1234 --comment "vendor" --ignore-db ./vlz-ignore.json
docker run --rm -v "$PWD:/src:ro" -v "$PWD/vlz-ignore.json:/ignore.json:ro" \
  verilyze scan /src --ignore-db /ignore.json
```

NVD is opt-in because: (1) NVD enforces 5 requests per 30-second window for
unauthenticated use, whereas vlz defaults to 10 parallel queries, so a
cold-cache scan would immediately hit rate limits; (2) including NVD increases
binary size and dependencies (PRD Purpose & Scope, NFR-019, MOD-004); (3) PRD
MOD-003 specifies OSV-only as the default CVE provider.

Build a **minimal binary** (no Python, no Rust, no RedB) with:

```sh
cargo build --no-default-features
```

Build with only Rust (no Python):

```sh
cargo build --no-default-features --features rust
```

Build with only Java (when `vlz-java` exists) and no Python/Rust:

```sh
cargo build --no-default-features --features java
```

Build for **Docker** (runtime only, no completions; smaller image):

```sh
cargo build --release --no-default-features --features docker
```

`make docker` sends the repository root as the build context. The root
`.dockerignore` excludes `target/`, `.git/`, and other local artifacts so the
context stays small (large contexts can fail or slow the build). The scratch
image runs as UID 1000 and ships a writable `/home/verilyze` so default XDG-style
cache and data paths work without running as root.

Build with NVD CVE provider in addition to defaults:

```sh
cargo build --features nvd
```

Build with GitHub and Sonatype CVE providers:

```sh
cargo build --features github,sonatype
```

Build with performance instrumentation enabled:

```sh
cargo build --features perf-instrumentation
```

A minimal build omits language plugins, the RedB backend, and man page
documentation; `vlz languages` will output nothing, `vlz scan` will fail with "No
ManifestFinder plug‑in registered", and `vlz help` will exit 2 with a message
to rebuild with docs or find documentation online. See [architecture/PRD.md]
(architecture/PRD.md) MOD-003, MOD-009.

## Adding dependencies

Before adding a dependency, consider whether the functionality can be
implemented in-house. If the logic is simple (e.g., string splitting, basic
parsing, small helpers), implement it in the relevant crate. If a dependency
is necessary, document in the PR: (a) why in-house is not practical, (b)
GPL-3.0 compatibility, (c) impact on `cargo tree` / build time. See
[architecture/PRD.md](architecture/PRD.md) NFR-019, MOD-004, and the Minimal
Dependencies design principle.

- When using regex on untrusted patterns or input, satisfy SEC-022 (no
  catastrophic backtracking).

### Advisory triage (`cargo-deny` advisories)

CI gates Rust advisories with **`make deny-check`** (`cargo deny check`),
not a separate `cargo-audit` job. When advisories fail:

1. Prefer updating the lockfile: `cargo update -p <crate>` (or merge a
   Renovate Cargo / `lockFileMaintenance` / OSV PR).
2. Run the same follow-ups as Cargo Renovate hooks:
   **`make generate-third-party-licenses`**, **`make generate-sbom`**,
   **`make sync-deny-skips`**, then **`make deny-check`**.
3. Add an entry under **`deny.toml`** **`[advisories].ignore`** only when no
   patched release exists yet, and include a written **`reason`**.
4. Do not leave a transitive RUSTSEC open while waiting on an unrelated PR;
   land a dedicated lockfile fix on **`main`** so other branches stay green.

### Duplicate package triage (`cargo-deny` bans)

Use this workflow when `make deny-check` reports duplicate crates:

1. Run `make deny-check` and inspect duplicate warnings.
2. Run `cargo tree -d` to identify which dependency paths introduce each
   duplicate.
3. Prefer unifying versions through `[workspace.dependencies]` in the root
   `Cargo.toml`, then consume those versions with `*.workspace = true` in crate
   manifests.
4. If duplicates are target- or ecosystem-constrained and cannot be unified,
   add narrowly scoped `bans.skip` entries in `deny.toml` with a clear `reason`.
   Prefer crate+version entries over broad `skip-tree`.
5. Keep duplicate policy strict by default (`multiple-versions = "deny"`), and
   use justified, minimal exceptions only.
6. Re-audit existing `bans.skip` entries periodically by removing one skip at a
   time in a temporary deny config and running `cargo deny check bans`. Remove
   skip entries immediately when they no longer trigger duplicate failures.
7. When Renovate bumps a skipped crate's patch version in `Cargo.lock`, or
   drops a skipped crate/`major.minor` from the lockfile, run
   `make sync-deny-skips` (or rely on `renovate-post-upgrade-deny-skips.sh` on
   dependency PRs) so `deny.toml` pins stay aligned. Obsolete skips are
   removed automatically; new skips still require a manual edit with a
   documented `reason`.
8. For any dependency version or feature change made during convergence, run
   `cargo deny check licenses` (or `make deny-check`) and keep only
   GPL-3.0-or-later-compatible results.

Current audit outcome for verilyze:
- Skips in `deny.toml` are still required today. Removing any current skipped
  crate causes `cargo deny check bans` duplicate failures.
- Remaining skips are platform-conditional runtime transitive dependencies
  (macOS/Windows) or upstream major-version constraints in the rustls
  ecosystem. They are not primarily fuzz-only dependencies.
- The rustls crypto provider is **aws-lc-rs**. `ring` (the deprecated rustls
  provider) is listed under `[bans] deny`. `Cargo.lock` may still list `ring`
  because Cargo records weak `dep?/feature` optional dependencies, but it is
  never built: `cargo tree -i ring -e normal,build,dev` must print nothing.

## Copyright and licensing (REUSE)

The project uses the [REUSE](https://reuse.software/) toolchain for SPDX
copyright and license headers. Default license and copyright are defined in
`pyproject.toml` under `[tool.vlz-headers]`.

- **Third-party licenses:** See [docs/LICENSING.md](docs/LICENSING.md) for
  licenses vs components, sync workflow, and check targets. THIRD-PARTY-LICENSES
  is committed; run `make generate-third-party-licenses` when dependencies
  change (requires `cargo install cargo-about`). `make sync-license-config`
  copies deny.toml [licenses] allow to about.toml; it runs automatically
  before license generation. `make check-third-party-licenses` verifies the
  committed file is up to date.
- **Workspace SBOM (SEC-019):** Committed CycloneDX/SPDX files under `sbom/v1/`
  from `make generate-sbom` (dogfoods `vlz scan`). `make check-sbom` verifies
  they match a fresh scan. CI: `.github/workflows/supply-chain.yml`.
- **Python dogfood lock (SEC-015):** Committed root [`pylock.dev.toml`](pylock.dev.toml)
  (PEP 751) locks `pyproject.toml` `[project.optional-dependencies].dev` so
  `vlz scan` of this repo gets transitive Python coverage without
  `--allow-dependency-code-execution`.
  - Regenerate: `make generate-pylock-dev` (requires **pip >= 25.1**; runs
    `pip lock -e ".[dev]" -o pylock.dev.toml`). The lock reflects the host
    platform where it was generated (for example manylinux x86_64 wheels on
    Linux CI); regenerate on the same platform class as consumers expect.
  - Validate offline: `make check-pylock-dev` (structural/parity vs `.[dev]`
    names; does not re-resolve on the network).
  - Renovate: after `pyproject.toml` PEP 621 / `.[dev]` updates,
    [`scripts/renovate-post-upgrade-sbom.sh`](scripts/renovate-post-upgrade-sbom.sh)
    runs `make generate-pylock-dev` then `make generate-sbom`.
- **JSON report schema (DOC-005):** [schemas/v1/report.json](schemas/v1/report.json);
  `make check-report-schema` validates schema and live output.
- **CI scan example (NFR-014):** [examples/github-action-vlz-scan.yml](examples/github-action-vlz-scan.yml).
- **Check headers:** `make check-headers` (runs `check-header-duplicates` and
  `reuse lint`)
- **Add/update headers:** `make headers` (runs `scripts/update_headers.py`).
  Files matched by a `path` in `REUSE.toml` under `[[annotations]]` are not
  passed to `reuse annotate`, consistent with `reuse lint` (license for those
  paths is declared only in `REUSE.toml`).
- **Protected files:** The root `LICENSE` file must not be modified. The
  pre-commit hook rejects staged changes to `LICENSE`. Optional: `chmod 444
  LICENSE` blocks accidental shell edits; use `chmod 644` before a rare
  intentional update.
- **Install Git hooks:** Run `make setup-hooks` or `./scripts/install-hooks.sh`
  to add pre-commit (REUSE headers), commit-msg (DCO signoff), and pre-push
  (commit signature verification) hooks. The pre-commit hook inserts headers
  using the Git author as the copyright holder. The pre-push hook runs
  `check-signatures.sh` in strict mode before each push. Requires
  `git config user.name` and `user.email` to be set.
- **Manual SPDX headers:** If you add SPDX headers by hand (e.g. when creating
  a new file before running `make headers`), include a trailing blank line after
  the header block. Use an actual empty line, not a commented blank line. This
  ensures REUSE automation does not overwrite or merge incorrectly with
  existing header content when `reuse annotate` or `make headers` runs later.

REUSE is auto-installed when missing: `scripts/ensure-reuse.sh` tries (in
order) `reuse` in PATH, `.venv/bin/reuse` if present, then creates
`.venv-reuse` and runs `pip install --require-hashes -r scripts/requirements-reuse.txt`,
then `pipx run` with `--spec` taken from that lockfile. Your `.venv` is never
created or modified. The lockfile is maintained for hash pinning (OpenSSF
Scorecard) and Renovate (`pip_requirements`); regenerate locally with
`pip-compile --generate-hashes scripts/requirements-reuse.in -o scripts/requirements-reuse.txt`
(needs **pip-tools**). You can also install manually: `pipx install reuse` or
`python3 -m venv .venv && .venv/bin/pip install --require-hashes -r scripts/requirements-reuse.txt`.

The `update_headers.py` script derives copyright from git history and applies
the *nontrivial change* threshold (~15 lines per author per file). See
[docs/NONTRIVIAL-CHANGE.md](docs/NONTRIVIAL-CHANGE.md) for the definition.

Copyright years follow the same Git author dates (author timezone). Canonical
ranges use `YYYY-YYYY`. Mixed reuse year lists are rewritten to that span.
`make headers` refreshes years on covered files when a holder later
contributes in a new year, and it replaces a stored year outside the Git
span. Files with no later-year author history keep the old year. The
pre-commit hook stamps new files with the machine-local calendar year.
`REUSE.toml` annotation years are manual. DOC-012 does not require a New
Year bump. Generated `crates/core/vlz/build-metadata.toml` uses the
project default holder and the same Git year range as `make headers`.

**.mailmap:** Contributors who use multiple email addresses should add a
`.mailmap` entry at the repository root to map alternate identities to a
canonical form. Format:
`Canonical Name <canonical@email.com> Alternate Name <alt@email.com>`. The
`make headers` script uses `git log --use-mailmap`, so `.mailmap` affects
which copyright lines are generated. `make check-header-duplicates` verifies
no file lists the same copyright holder twice (per `.mailmap` canonicalization).

## Cursor agent configuration

Project-scoped Cursor rules, skills, and hooks live under [`.cursor/`](.cursor/).

- **Agent workflow:** [`.cursor/rules/agent-workflow.mdc`](.cursor/rules/agent-workflow.mdc)
  (Plan/Ask read-only phases; stop after plan delivery; validation only after edits)
- **Pre-merge / CI validation:** [`.cursor/skills/pre-merge-check/SKILL.md`](.cursor/skills/pre-merge-check/SKILL.md)
- **AI learnings:** [`.cursor/skills/pre-merge-check/ai-learnings.md`](.cursor/skills/pre-merge-check/ai-learnings.md)
  (GitHub label `ai-learnings`, Issue Type `Learning`; promote into durable gates)
- **Release preparation:** [`.cursor/skills/release-prepare/SKILL.md`](.cursor/skills/release-prepare/SKILL.md)
- **Ship PR pipeline:** [`.cursor/skills/verilyze-ship-pr/SKILL.md`](.cursor/skills/verilyze-ship-pr/SKILL.md)
  (commit, push, open PR, monitor CI, admin merge; explicit user request only)
- **CI gates reference:** [`.cursor/rules/ci-validation.mdc`](.cursor/rules/ci-validation.mdc)

**AI learnings (label `ai-learnings`, type `Learning`):** One GitHub issue
per distinct fingerprint. Title prefixes: `ci-gap: <gate> -- ...` for
CI/local parity; `agent: <area> -- ...` for process mistakes. Create on first
confirmed `missing local parity`, `local gate not invoked`, or `uncertain`
(so later agents can detect recurrence). Prefer links over log pastes; post
only via `scripts/ai-learnings-gh-post.sh` (gitleaks preflight; sets type
`Learning`). Search on demand (`--limit 5`); do not paste the backlog into
always-on rules. Close and prune when a gate lands.

Human backlog filters: `is:issue is:open -label:ai-learnings` (or
`-type:Learning`) to hide learnings; `label:ai-learnings` or `type:Learning`
to opt in. Issue form:
[`.github/ISSUE_TEMPLATE/ai-learnings.yml`](.github/ISSUE_TEMPLATE/ai-learnings.yml).

**Stop hook:** After each agent turn, the stop hook may auto-submit a follow-up
only when the agent edited files **this turn** (or when a scoped check failed on
the previous turn) and required targets have not succeeded yet. A new user
prompt clears per-turn paths (`beforeSubmitPrompt`) so leftover edits from an
interrupted turn do not trigger checks after a later read-only or ship turn.
Pending paths clear when shell history **since the current prompt** shows the
scoped targets or a documented superset (`make check-fast` covers
`fmt-check clippy`; `make check-pr` and `make check` also cover `cargo-test`;
`make cargo-test`, `unit-tests`, `coverage-quick`, and `coverage-quick-rust`
cover `cargo-test`). Make flags such as `-j` and `-C` are ignored when matching.
It does not suggest `make check-pr` or `make check-fast` on read-only turns.
The `sessionStart` hook clears edit tracking; `afterFileEdit` records
agent-edited paths in both pending and per-turn files.

Hooks opt-out: set `VLZ_CURSOR_HOOKS_DISABLE=1` to skip Cursor hook scripts locally.

**Agent-assisted releases:** AI agents may run the release workflow
(including signed commits, a `release/vX.Y.Z` pull request merged to `main`,
and signed tags via `make release-tag-push TAG=vX.Y.Z` /
`make release-tag-move TAG=vX.Y.Z`) when a human **explicitly requests** it
in chat. Agents must not inline `git tag` / `git push origin v*` in the
Shell command; those wrappers exist so Cursor Auto-run can allowlist one
stable command. On **Publish** (including **non-interactive**), after
required checks pass, merge with `gh pr merge --merge --admin`. A sole
contributor cannot satisfy the `main` ruleset's required review;
merge-queue without `--admin` stays blocked. Agents must **not** push
directly to `origin/main`. Agents must not start release work
proactively. See
[`.cursor/skills/release-prepare/SKILL.md`](.cursor/skills/release-prepare/SKILL.md).
On `release.yml` failure, agents must file or bump `ai-learnings` issues
via `scripts/ai-learnings-gh-post.sh` (do not skip intake because a
stabilization fix is in progress).
Human maintainers may still cut releases manually per [Versioning and
releases](#versioning-and-releases) below.

**Agent-assisted ship PRs:** AI agents may run the ship-PR pipeline (local
validation, signed commits, super-linter, push, open or reuse PR, monitor CI,
admin merge, sync `main`) when a human **explicitly requests** it in chat.
Agents must not inline `git push`, `git push --force-with-lease`, `gh pr create`,
or `gh pr merge --admin` in the Shell command; resolve
`SHIP_PR_SH="$(git rev-parse --show-toplevel)/.cursor/skills/verilyze-ship-pr/scripts/ship-pr.sh"`
and invoke only `"${SHIP_PR_SH}" <mode>` so Cursor Auto-run can allowlist one
stable path (pattern:
`*/verilyze-ship-pr/scripts/ship-pr.sh*`). Agents must not start ship work
proactively. See
[`.cursor/skills/verilyze-ship-pr/SKILL.md`](.cursor/skills/verilyze-ship-pr/SKILL.md).

**Cursor Cloud Agent prerequisites (ship-pr and release):** Cloud VMs use
[`.cursor/environment.json`](.cursor/environment.json) (`install.sh`,
`sign-setup.sh`). Non-interactive push, PR create, and admin merge also need:

- **`GH_TOKEN` secret:** fine-grained or classic PAT with repo access and
  permission to bypass branch rulesets (for `gh pr merge --admin`).
- **Commit signing secrets:** `ssh_key` and `ssh_key_pass` (plus
  `git_signing_name` / `git_signing_email`) so `sign-setup.sh` can SSH-sign
  commits. Re-run `.cursor/sign-setup.sh` if Cursor overwrote global
  `user.signingkey` after boot.
- **Auto-run allowlist:** approve `ship-pr.sh` and `make release-tag-*`
  patterns in Cursor Settings so Auto-review does not block each remote write.

Git operations use the Cursor GitHub App integration; `gh` API calls (merge,
PR create, issue intake) use `GH_TOKEN` when set.

## Code style and checks

- If the existing code keeps variables, constants, and imports alphabetized,
  continue with that pattern. Ensure new files use alphabetized variables,
  constants, and imports.
- Run `make check-pr` before opening a PR when production behavior changed
  (`crates/**`, `scripts/**/*.py` logic). It runs `check-fast` then
  `coverage-quick` sequentially (cache-dependent cost). For docs/config-only
  work, `make check-fast` is enough.
- Run `make check` for full local CI parity (headers, build, tests,
  `coverage-quick`, fuzz-changed when relevant, dependency policy
  (`deny-check`, `cargo deny check`), and linters). Use `make -j check` for
  faster runs (parallel execution).
- Follow the [Rust Style Guide](https://doc.rust-lang.org/beta/style-guide/index.html).
- The codebase uses `#![deny(unsafe_code)]`.
- Run `make fmt` to auto-format Rust code; run `make clippy` to verify lints.
  Both are included in `make check`; fix any failures before submitting.
  `make clippy` uses `RUSTFLAGS=-Dwarnings` on the host OS. Platform-specific
  code must be `cfg`-gated so unused helpers do not warn on other targets.
  Multi-OS CI (`build-matrix` in `.github/workflows/ci.yml`), `make release`,
  release workflow binary builds, and the packaging Docker image build also
  set `RUSTFLAGS=-Dwarnings` so rustc warnings fail before merge and before
  published archives are produced. Alpine `APKBUILD` and OBS RPM specs still
  invoke bare `cargo build --release` (no `-Dwarnings`); prefer `make release`
  / the GitHub release workflow when warning-free builds are required.
- Python scripts in `scripts/` follow PEP 8, use line length 79, and pass
  `make lint-python` (modern-style checker, black, pylint, mypy, bandit).
  The Makefile auto-creates `.venv-lint` and installs the linters if they are
  not found. Python 3.11+ style is required for `scripts/` and
  `tests/scripts/`: do not use `from __future__ import annotations`; use
  built-in generics (`list[str]`) and PEP 604 unions (`str | None`) instead of
  legacy `typing` aliases (`List`, `Optional`, `Union`, etc.); import names
  that are in stdlib `typing` on 3.11+ from `typing`, not `typing_extensions`.
  Policy is enforced by [`scripts/python_modern_style.py`](scripts/python_modern_style.py).
- Shell scripts in `scripts/` follow
  [Google's Shell Style Guide](https://google.github.io/styleguide/shellguide.html)
  (PRD NFR-022). Run `make lint-shell` (ShellCheck) before submitting.
  That target ShellChecks `scripts/*.sh`, `scripts/lib/*.sh` (from the
  `scripts/` directory with `-x` so sourced files resolve), and the committed
  bash completion
  `completions/vlz.bash` (generated by clap; SC2207 is suppressed for
  `completions/` via `completions/.shellcheckrc`). Install ShellCheck via your
  package manager (e.g. `apt install shellcheck`).
  Key rules: use `#!/usr/bin/env bash` or `#!/bin/bash`; 2-space indentation;
  max 80-character lines; prefer `$(command)` over backticks and `[[ ]]` over
  `[ ]`; quote variables (`"${var}"`); use `local` in functions; send error
  messages to stderr (`>&2`). The style guide is authoritative; this is a
  concise summary.
- **GitHub Actions (`ci.yml`):** Job `check` runs [`./scripts/run-check.sh`](scripts/run-check.sh)
  (full Makefile gate via `make check` with `--output-sync=target` and `-k` so
  independent targets keep running after a failure; batched failure summary at
  the end of the log and in the GitHub Actions step summary, including bounded
  excerpts from failed commands). Default output is brief: each gate prints
  `[RUN]` / `[PASS]` / `[FAIL]` via [`scripts/run-check-command.sh`](scripts/run-check-command.sh).
  Same gates as local
  `make -j check` (headers, `cargo deny`, third-party license file check, fmt,
  Clippy, Python and shell lint, fuzz-changed, coverage-quick). For a single
  failing target during local iteration, run that target directly (e.g.
  `make clippy`) instead of the full check. PRs also run DCO and commit
  signature jobs before `check`.
  **Merge queue (OP-019):** On `merge_group`, `scripts/check-dco.sh` and
  `scripts/check-signatures.sh` require two **full 40-character lowercase hex**
  SHA-1 values for their positional base/head arguments (after trim and
  lower-case). With two positional arguments in any **other** environment
  (local dev, `pull_request` CI, etc.), those scripts still accept any ref
  `git rev-parse` accepts (branches, tags, short SHAs). To reproduce merge-queue
  validation locally, set `GITHUB_EVENT_NAME=merge_group` and pass two full
  SHAs. Shared rules: [scripts/lib/ci-input-validate.sh](scripts/lib/ci-input-validate.sh).
  The workflow caches apt `.deb` archives for `shellcheck` and `afl++` (see
  comments in `ci.yml`), installs a pinned **gitleaks** binary via
  [`scripts/ci-install-gitleaks.sh`](scripts/ci-install-gitleaks.sh) (required
  by `setup-system-deps` / `check-fast`), and installs `cargo-llvm-cov`,
  `cargo-deny`,
  `cargo-afl`, and `cargo-about` with [taiki-e/install-action](https://github.com/taiki-e/install-action)
  at a pinned action SHA and tool versions from
  [`.github/ci-tool-versions.env`](.github/ci-tool-versions.env)
  (`cargo-deny` matches the Quick setup pin below). Rust for `check` is pinned in
  [`rust-toolchain.toml`](rust-toolchain.toml) (dev/CI toolchain; the MSRV is
  `rust-version` in `Cargo.toml`, see "Rust toolchain and MSRV policy"); CI and
  release workflows use the
  host `rustup` (no `dtolnay/rust-toolchain` action) so the first `rustc` / `cargo`
  in the repo root provisions that channel and its components. Cargo
  cache keys stay stable. [Swatinem/rust-cache](https://github.com/Swatinem/rust-cache) restores
  registry, git, `target/`, and `~/.cargo/bin` (`cache-bin: true`). **Cache scope:**
  a re-run of the same workflow on the same ref can hit a cache saved by the prior
  attempt; a new PR branch restores from the default branch (`main`) and its own
  ref only (not other open PR branches). After a PR merges, its cache becomes
  available on `main`. The `check` job runs on `push` to `main` (not only on PRs)
  so merges seed the default-branch cache for later PRs. **Fork PRs** and brand-new
  branches may miss an exact rust-cache key until `main` or that ref has saved one;
  changing `Cargo.lock` always changes the key (prefix restores can still speed up
  compiles). **Why `push` to `main` is kept:** an optional merge queue on `main`
  can re-run CI via `merge_group` before merge, but in practice many merges use
  an admin bypass (unsatisfiable review rules for a sole contributor) and never
  trigger `merge_group`; for those merges, `push`-triggered CI is the only run
  against the exact commit on `main`. `merge_group` runs also execute on an
  ephemeral `gh-readonly-queue/*` ref, not `main`, so they do not seed the
  `main`-scoped cache that new PR branches restore from; only `push` to `main`
  and the nightly [`coverage-nightly.yml`](.github/workflows/coverage-nightly.yml)
  schedule (07:00 UTC) write to that scope. Nightly coverage uses the same
  `shared-key: check` and `CC` / `RUSTFLAGS` as the `check` job so exact-key
  rust-cache hits align across PR CI, push CI, and nightly. `cargo-deny` is installed only when missing from the restored
  `~/.cargo/bin` (pinned `CARGO_DENY_VERSION` in
  [`.github/ci-tool-versions.env`](.github/ci-tool-versions.env); install-action
  provides a prebuilt binary for cold starts). The workflow logs `Rust cache exact key hit`
  and `cargo-deny present (skip install)` after restore.
- **OpenSSF Scorecard (`scorecards.yml`):** Nightly and
  **workflow_dispatch**; runs [OSSF Scorecard](https://github.com/ossf/scorecard-action)
  with SARIF uploaded to GitHub Code Scanning and **publish_results** for the
  README badge on [api.scorecard.dev](https://api.scorecard.dev). Uses the
  default **GITHUB_TOKEN** only (no PAT). See
  [`.github/workflows/scorecards.yml`](.github/workflows/scorecards.yml).
  The **Fuzzing** check recognizes [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/)
  via [`.clusterfuzzlite/Dockerfile`](.clusterfuzzlite/Dockerfile) (and Rust
  `libfuzzer_sys` harnesses under `fuzz/`). In-repo AFL++ satisfies NFR-020 but
  is not detected by Scorecard. The **Vulnerabilities** check scans committed
  lockfiles via OSV-Scanner; keep parser fixtures off canonical lockfile and
  manifest names (see **Parser fixtures** under Adding a new language plugin)
  so Scorecard does not score test data as product CVEs. Enforced by
  `committed_test_trees_avoid_sca_sensitive_basenames` (`cargo test -p vlz`).
- **Super-linter:** CI runs the [super-linter](https://github.com/super-linter/super-linter)
  **slim** image in two modes: **incremental** (push/PR to `main`,
  `VALIDATE_ALL_CODEBASE=false`, job `super-linter` in workflow `ci.yml`) and
  **nightly full scan** (`VALIDATE_ALL_CODEBASE=true`, workflow
  `super-linter-nightly.yml`).
  When [`scripts/super-linter.sh`](scripts/super-linter.sh) differs from
  `origin/main`, that script upgrades an incremental run to a full-tree
  scan so a digest bump cannot merge after linting only the changed files.
  The README badge reflects the **nightly** workflow (last full-tree run).
  Locally: `make super-linter` (incremental, or full tree when
  `scripts/super-linter.sh` differs from `origin/main`) or
  `make super-linter-full` (full tree); both call
  [`scripts/super-linter.sh`](scripts/super-linter.sh) and
  require Docker. `make check-fast` (and `make check-pr`) run
  `make check-super-linter-native` (no Docker): OBS env key order, release
  workflow Checkov skip parity, **codespell** from `.venv-test/bin`
  using [`.codespellrc`](.codespellrc) (same gate as super-linter
  SPELL_CODESPELL), and host **gitleaks** via
  [`scripts/gitleaks_native.py`](scripts/gitleaks_native.py) using
  [`.gitleaks.toml`](.gitleaks.toml) (`gitleaks directory --redact`, same
  worktree scan shape as super-linter Gitleaks; host binary version may
  differ from the pinned super-linter image). Workflows pass `GITHUB_TOKEN` and set
  `SAVE_SUPER_LINTER_OUTPUT` / `SAVE_SUPER_LINTER_SUMMARY` so logs upload on
  failure. The script sets `IGNORE_GITIGNORED_FILES=true` and
  `FILTER_REGEX_EXCLUDE` so `target/`, `.git/`, `completions/` (ShellCheck is
  already `make lint-shell` with `completions/.shellcheckrc`), Python venvs
  (`.venv*/`), `.mypy_cache/`, `.vlz/` (reachability cache), `site-packages/`,
  and `super-linter-output/`
  (artifact tree when `SAVE_SUPER_LINTER_*` is on) are skipped. It sets
  `LINTER_RULES_PATH` to `.` so configs at the repository root apply (the
  default would be `.github/linters`; the workspace mount is `/tmp/lint`). It
  sets `YAML_CONFIG_FILE=.yamllint` so yamllint uses the repo
  [`.yamllint`](.yamllint) (GitHub Actions-friendly `truthy`/`comments` and
  longer lines for pinned `uses:` plus Zizmor ignore comments). It sets
  `BASH_EXEC_IGNORE_LIBRARIES=true`. **Canonical policy:** every
  `VALIDATE_*=false` toggle lives in
  [`scripts/super-linter.sh`](scripts/super-linter.sh); other linters follow
  super-linter defaults unless that script disables them.
  Summary: validators duplicated by `make -j check` are off (Rust editions and
  Clippy; Python black, pylint, mypy, and related super-linter Python tools
  including Ruff, Flake8, and isort, since `lint-python` uses black, pylint,
  mypy, and bandit only; shell shfmt and BASH; Markdown and Markdown Prettier;
  natural language). ESLint, TypeScript/JavaScript/Vue/JSX linters, and
  Prettier-family formatters (including JSON, JSONC, YAML, GraphQL, and HTML
  Prettier) are off; [`biome.json`](biome.json) covers **JSON, JSONC, CSS,
  JavaScript, TypeScript, JSX, TSX, and GraphQL** (via `files.includes`).
  **CSS Stylelint** (`VALIDATE_CSS`) and **CSS Prettier** stay off so Biome is the
  only tool on those paths. **YAML** is not handled by Biome; YAML in CI follows
  super-linter defaults with [`.yamllint`](.yamllint) at the repo root (YAML
  Prettier remains off). **Gitleaks** and **Zizmor** run with super-linter
  defaults ([`.gitleaks.toml`](.gitleaks.toml) is honored with
  `LINTER_RULES_PATH=.`). Local `check-super-linter-native` runs
  `gitleaks directory --redact --verbose` with that config (worktree scan,
  including uncommitted files; not a full git-history scan). A few workflow
  lines use `# zizmor: ignore[...]` where maintainers chose pinned actions
  over script-only equivalents (see Zizmor docs). **JSCPD** stays off. The
  script defaults to a
  **pinned** slim image digest (linux/amd64, not `:slim-latest`, so linter
  versions stay stable until maintainers bump the digest). Override with
  `SUPER_LINTER_IMAGE` if needed. **Renovate** ([`renovate.json`](renovate.json))
  runs **twice weekly** (Monday and Thursday, **05:00 UTC**) per
  [`.github/workflows/renovate.yml`](.github/workflows/renovate.yml). It uses
  a **regex** custom manager to open PRs when the digest for
  `ghcr.io/super-linter/super-linter:slim-latest` changes. Another set of
  **regex** rules tracks **crates.io** versions for
  `cargo-llvm-cov`, `cargo-afl`, `cargo-about`, and `cargo-deny` in
  [`.github/ci-tool-versions.env`](.github/ci-tool-versions.env). CI workflows
  load that file before `taiki-e/install-action`, and local `make setup`
  reads the same keys (**minor** and **patch** cargo-tool bumps are grouped
  into one PR). **`cargo-deny`** uses the same pin file
  (`cargo-deny-workflow-pins`). AFL++ uses `AFL_PLUSPLUS_TAG` in that file;
  Renovate can open tag bumps, and those PRs do not automerge. A **regex** rule tracks the stable
  **channel** in [`rust-toolchain.toml`](rust-toolchain.toml) using the
  **github-tags** datasource for `rust-lang/rust` (**minor** and **patch**
  bumps are grouped into one PR; **major** upgrades stay separate). That bump
  moves the dev/CI toolchain only; it never edits `rust-version` (MSRV), which
  is gated by `make check-distro-rust` (see "Rust toolchain and MSRV policy"). It also manages
  **GitHub Actions** under `.github/workflows/`: `uses:` lines are pinned to
  immutable commit SHAs with the **exact** release tag in a trailing YAML
  comment (`helpers:pinGitHubActionDigests`), for example `# v2.9.2` -- not a
  major-only tag such as `# v2`. Major-only comments are moving refs for
  Zizmor `ref-version-mismatch` and can break nightly
  `make super-linter-full` when a newer tag appears without a workflow change.
  **`make check-github-action-pin-comments`** (in **`make check-fast`**) fails
  when any digest pin under `.github/workflows/` or `examples/` lacks a full
  `vX.Y.Z` comment. Actions that publish **only** a moving major tag
  (**`google/clusterfuzzlite/`**) must instead carry that real tag (`# v1`), so
  Renovate can resolve a digest; an invented `# v1.0.0` breaks digest lookups.
  **Minor** and **patch** action updates are grouped into
  **one** PR; **major** upgrades stay in **separate** PRs.
  After **any** GitHub Actions update (any update type), **`postUpgradeTasks`**
  run **`bash scripts/renovate-post-upgrade-upload-sarif.sh`**
  to copy the pin from **`.github/workflows/supply-chain.yml`** into
  **`examples/github-action-vlz-scan.yml`** (same logic as
  **`make sync-upload-sarif-example`**). The hook matches the
  **`github-actions`** manager, not a subdirectory package name: Renovate
  reports **`uses: github/codeql-action/upload-sarif@...`** as package
  **`github/codeql-action`**. **`make check-upload-sarif-example`**
  is in **`make check-fast`** so pin drift fails before coverage.
  Dockerfile base images still follow the `dockerfile` rules in
  [`renovate.json`](renovate.json).
  The **`pep621`** manager updates [`pyproject.toml`](pyproject.toml) (PEP 621
  `[project.optional-dependencies].dev` version floors for pytest, pytest-cov,
  black, pylint, mypy, and bandit). **`rangeStrategy: bump`** raises floors on
  new PyPI releases even when the old floor was still satisfied. **`minor`** and
  **patch** bumps are grouped into **`pyproject-dev-minor-patch`**.
  **`osvVulnerabilityAlerts`** is enabled for security-driven floor tightening;
  wide floors may still need a manual bump when OSV alerts do not fire.
  The **`cargo`** manager updates **workspace** Rust dependencies in
  `Cargo.toml` / `Cargo.lock` (**minor** and **patch** are grouped into
  **`rust-workspace-minor-patch`**).
  **`lockFileMaintenance`** is **enabled** for **Cargo** (weekly Monday
  schedule) so transitive-only lock refreshes can land without a direct
  `Cargo.toml` bump; **pep621** and **pip_requirements** lock maintenance
  stay **disabled**. Cargo lock-maintenance PRs use **`automerge: false`**.
  **Cargo**-related PRs use **`automerge: false`** (overrides the general
  non-major automerge rule) until maintainers re-enable after the rollout is
  verified.
  After Cargo updates, **`postUpgradeTasks`** run
  **`bash scripts/renovate-post-upgrade-licenses.sh`** once per branch
  (**`executionMode: branch`**). That wrapper installs **`cargo-about`** if
  needed, then runs **`scripts/generate-third-party-licenses.sh`**, the same
  script invoked by **`make generate-third-party-licenses`**, and
  **`make generate-sbom`** (commits **`sbom/**`** with **`THIRD-PARTY-LICENSES`**).
  The same Cargo hook then runs **`bash scripts/renovate-post-upgrade-deny-skips.sh`**
  to sync existing **`deny.toml`** **`[bans.skip]`** version pins with
  **`Cargo.lock`** (via **`scripts/sync_deny_skips.py`**, same logic as
  **`make sync-deny-skips`**), then runs **`cargo deny check bans licenses
  sources`**. Advisories are left to CI **`make deny-check`** so an open
  advisory fixed by another PR does not fail this branch's artifact update
  (otherwise single-crate security PRs block each other). Existing skip pins are
  patch-bumped when the same **`major.minor`** remains in the lockfile, and
  obsolete skips are removed when the crate or **`major.minor`** leaves the
  lockfile; new duplicate versions still require a manual skip entry with a
  **`reason`**.
  After **`pyproject.toml`** PEP 621 / `.[dev]` dep updates, **`postUpgradeTasks`**
  run **`bash scripts/renovate-post-upgrade-sbom.sh`** to refresh
  **`pylock.dev.toml`** (`make generate-pylock-dev`) and **`sbom/**`**. Containerbase
  **`installTools`** (**`rust`**, **`python`**) supplies the toolchain; the
  **`cargo-about`** pin matches
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
  Generation of **`pylock.dev.toml`** requires **pip >= 25.1**.
  The workflow sets **`RENOVATE_ALLOWED_COMMANDS`** (Renovate global
  **`allowedCommands`**) so that script is permitted; without it,
  **`postUpgradeTasks`** do not run.
  Keep **`constraints.rust`** in [`renovate.json`](renovate.json) aligned with
  the **`channel`** in [`rust-toolchain.toml`](rust-toolchain.toml).
  **`make check-renovate-rust-constraint`** fails on drift; Renovate
  rust-toolchain channel bumps run
  **`scripts/renovate-post-upgrade-rust-constraint.sh`** so the pin updates in
  the same PR. Cargo **`lockFileMaintenance`** uses a higher **`prPriority`**
  than Docker digest updates so security lock refreshes are not starved under
  **`prConcurrentLimit`**.
  If regeneration fails because a new license needs an allowlist change, edit
  **`deny.toml`**, run **`make generate-third-party-licenses`**, and push to the
  Renovate branch.
  The workflow **job** uses **ubuntu-latest**; the **Renovate** process runs
  inside the **Renovate** Docker image on that runner, not on a bare Ubuntu
  shell.
  The config extends **`:gitSignOff`** so
  each Renovate commit includes **`Signed-off-by:`** in the message body, which
  satisfies [`scripts/check-dco.sh`](scripts/check-dco.sh) and the **check-dco**
  CI job (same expectation as `git commit -s` for humans).
  **`rebaseWhen`** is **`behind-base-branch`** so Renovate rebases open PR
  branches when **`main`** moves, reducing stale branches. **`platformAutomerge`**
  is **enabled** with **`automerge`** for **non-major** update types only
  (**minor**, **patch**, **digest**, **pin**); **major** PRs need a manual merge.
  For GitHub to merge automatically after CI, turn on **Allow auto-merge** in
  **Settings → General → Pull requests**, and use **branch protection** (or
  rulesets) on **`main`** so **required status checks** must pass before merge.
  **`prConcurrentLimit`** caps how many Renovate PRs may be open at once.
  Optional **merge queue** on **`main`** can serialize merges; configure it in
  GitHub alongside required checks.
  **GitHub App (not a PAT):** Create a
  [GitHub App](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps),
  install it on this repository (or org with repo access), and add secrets
  **`RENOVATE_APP_CLIENT_ID`** (GitHub App Client ID, `Iv1...`, from the app’s
  **About** page) and **`RENOVATE_APP_PRIVATE_KEY`**
  (full PEM from *Generate a private key*). Grant at least **Contents**,
  **Issues**, and **Pull requests** (read and write). For parity with
  [Renovate's GitHub App guidance](https://docs.renovatebot.com/modules/platform/github/#running-as-a-github-app),
  also enable **Checks**, **Commit statuses**, **Workflows** (read and write),
  **Dependabot alerts** (read), **Members** (read), **Metadata** (read), and
  **Administration** (read) on the app. The workflow uses
  [actions/create-github-app-token](https://github.com/actions/create-github-app-token)
  to mint a **short-lived installation token** for
  [renovatebot/github-action](https://github.com/renovatebot/github-action),
  which avoids a long-lived personal access token tied to a user account.
  The job sets **`RENOVATE_REPOSITORIES`** to **`${{ github.repository }}`**
  so Renovate targets the current repo; without it, the run logs *No
  repositories found* and does nothing.
  It also sets **`RENOVATE_ALLOWED_COMMANDS`** for **`postUpgradeTasks`** (see
  above).
  A digest PR changes `scripts/super-linter.sh`, so CI full-scans that
  change against `origin/main`. After merging, run `make super-linter-full`
  and fix any new findings. **Manual upgrade:** resolve a new digest from
  `ghcr.io/super-linter/super-linter:slim-latest` (see comment in
  `super-linter.sh`), update `SL_SHA` / `DEFAULT_SUPER_LINTER_IMAGE`, run
  `make super-linter-full`, fix any new findings, then merge.
  [`biome.json`](biome.json) intentionally has **no** `$schema` URL so the Biome
  CLI in super-linter does not fail on schema-version mismatch when the image is
  bumped; use the Biome editor extension for IDE validation. Related repo files:
  [`biome.json`](biome.json), [`trivy.yaml`](trivy.yaml) (Trivy `db.no-progress`
  for quieter vulnerability DB downloads in the container),
  [`.codespellrc`](.codespellrc), [`.jscpd.json`](.jscpd.json) (local or future use;
  super-linter JSCPD is off), [`.gitleaks.toml`](.gitleaks.toml),
  [`.hadolint.yaml`](.hadolint.yaml), [`.yamllint`](.yamllint),
  [`.commitlintrc.json`](.commitlintrc.json).
- **Verilyze self-scan (SEC-015):** PR/push path-filtered scans run in the
  **verilyze** job in [`.github/workflows/supply-chain.yml`](.github/workflows/supply-chain.yml)
  (build `vlz` from source, set `VLZ_BIN` to `target/release/vlz`;
  [`scripts/ci-verilyze-scan.sh`](scripts/ci-verilyze-scan.sh) uses the binary
  default unless `VLZ_REACHABILITY_MODE` is set).
  Same-repo `pull_request` events may upload SARIF to Code Scanning (`category:
  verilyze-sca`); fork PRs and `push` to `main` stay artifact-only. The nightly
  schedule and README badge use
  [`.github/workflows/verilyze-nightly.yml`](.github/workflows/verilyze-nightly.yml)
  (`name: verilyze`): [`scripts/ci-install-vlz-release.sh`](scripts/ci-install-vlz-release.sh)
  downloads and verifies the latest published Linux release (minimum v0.5.0 for
  Tier 1+2 SARIF via [`scripts/ci-verify-vlz-release-version.sh`](scripts/ci-verify-vlz-release-version.sh)),
  scans with `VLZ_REACHABILITY_MODE=best-available`, and is the sole main-branch
  `verilyze-sca` producer. Scan steps use `continue-on-error` so exit **86**
  (FR-010) still uploads JSON/SARIF artifacts and nightly SARIF; a final step
  re-applies the scan exit code. Downstream consumers: see
  [examples/github-action-vlz-scan.yml](examples/github-action-vlz-scan.yml)
  (`security-events: write`; private/internal repos may also need `actions: read`).
- **Mermaid diagrams:** To view them in Cursor/VS Code, install the
  **Markdown Preview Mermaid Support** extension (or accept the workspace
  recommendation). Follow Mermaid diagram guidelines: no explicit colors or
  styling; use quoted labels for special characters (see project conventions).
- We **encourage** a **test-driven development (TDD)** approach (see below).
  Add unit tests in the crate that owns the logic; integration tests where
  appropriate. We may ask for tests to be added or updated before merging.
- Keep line lengths to less than 100 characters. Give a best effort at keeping
  line lengths below 80 characters (i.e., 79 characters or less) so that users
  with 80-character terminals can view the entire line, even when viewing
  patch files/diffs. Some lines can extend past this guideline when it improves
  readability (e.g., long URLs that can't be reasonably broken apart). This
  applies to source code and other text such as Markdown files, but does not
  apply to auto-generated files.
- In code comments and documentation, do not use em dashes or en dashes.
  Use `--` instead of em dashes, and `-` instead of en dashes.

### DRY (Don't Repeat Yourself)

Values reused across production and test code shall be defined in a single
central location (PRD NFR-024):

- **Configuration:** User-overridable values (parallel queries, TTL, paths,
  etc.) belong in `config.rs` and the config system. Add new keys per
  [Adding or updating configuration keys](#adding-or-updating-configuration-keys).
- **Constants:** Fixed values shared by production and tests (defaults, limits,
  filenames like `vlz-cache.redb`) should be `pub const` in the crate that owns
  them. Example: `config.rs` defines `DEFAULT_PARALLEL_QUERIES`,
  `DEFAULT_CACHE_TTL_SECS`; tests import these.
- **Derivation:** When a value can be computed (e.g. `5 * 24 * 60 * 60` for
  5 days), prefer deriving it or using a named constant over repeating the
  literal.
- **Per-crate constants:** Crate-specific values (e.g. `OSV_QUERY_URL` in
  vlz-cve-client, `NVD_BASE_URL` in vlz-cve-provider-nvd) stay in that crate.
  Cross-crate shared values live in the lowest common dependency (e.g. `vlz-db`
  or `vlz` config).

#### Shared tool and CI pins

A version, digest, or tag needed by more than one of workflow, Makefile,
script, docs, or Renovate lives in one machine-readable file. Search for an
existing source before adding a pin: `rust-toolchain.toml`, `rust-version`,
config keys, and [`.github/ci-tool-versions.env`](.github/ci-tool-versions.env).

- Consumers read that file or a generated companion. Workflows interpolate
  env after `scripts/ci-load-tool-versions.sh`. Scripts source
  `scripts/lib/ci-tool-versions.sh`.
- Point Renovate `customManagers` at the source file only.
- Docs name the file and key. `CHANGELOG.md` may mention a version as
  history.
- Tests read the pin or invoke the loader. Do not freeze the current
  version string in a test.
- If a committed copy is required, generate it and add a drift check, as
  with `make sync-upload-sarif-example` and `make generate-packaging`.
- A new shared pin needs its own source file, consumer reads, Renovate
  targeting, and a drift check.
- A new key in the CI pin file must be added to `VLZ_CI_TOOL_VERSION_KEYS`
  and to `make check-ci-tool-pins`.
- Do not copy a nearby duplicated pin, and do not treat a workflow file as
  the version database.
- Do not keep copies aligned with tests that assert the same literal in
  two files.

### CLI output (stdout)

In `vlz/src/main.rs`, use the `write_stdout()` helper for all user-facing
stdout (e.g. anything that would otherwise be `println!`). Do not use
`println!` for that. This ensures every command exits with code 0 when stdout
is a broken pipe (e.g. `vlz db show | less` then `q`), instead of panicking.
Stderr can stay as `eprintln!` or `log::error!`.

## Editor latency (`vlz lsp`, NFR-026)

`vlz lsp` save-to-diagnostic latency budget is **2000 ms** for a typical
mid-size project on reference hardware (PRD NFR-026).

**What is measured today:** On `textDocument/didSave`, the server republishes
diagnostics for the workspace root. Saves of non-dependency files (for example
`README.md` or `*.rs` sources) skip the scan adapter and reuse the last result
(NFR-026 incremental filter). Saves of manifests and lock files still run a
full workspace scan republish. Timing is wall-clock from save notification
handling start through the `textDocument/publishDiagnostics` responses for that
republish.

**Reference measurement (this repository as fixture):** With a warm CVE cache
and `vlz lsp` attached to this workspace, saving `Cargo.toml` completed
save-to-diagnostic republish in under **2000 ms** on a typical 8-core
development host (local agent measurement, wall-clock). Re-measure before
release if scan or remediator paths change substantially.

**How to measure locally:**

1. Open a mid-size fixture workspace (or this repository) in an editor using
   `vlz lsp`.
2. Touch and save a tracked manifest (for example `Cargo.toml` or
   `package.json`).
3. Record elapsed time from save to diagnostics refresh (editor LSP logs,
   `RUST_LOG=info` on the server process, or an LSP client trace).
4. Confirm the observed save-to-diagnostic time is <= 2000 ms. Investigate
   regressions before release.
5. Optionally save a non-manifest file and confirm the server does not start a
   new scan (scan counter / logs stay quiet).

## Running tests and coverage

- **Run tests:** `make unit-tests` runs both `cargo test` and
  `make test-scripts`. To test only Rust: `cargo test --features vlz/testing`.
  The `vlz/testing` feature enables mocks and registry helpers for integration
  tests; release builds omit it for a smaller binary. To test a single crate
  (see MOD-005): `cargo test -p <crate>` (e.g. `cargo test -p vlz-cve-client`).
- **Exit-code matrix (DOC-004, FR-010):** Each standard exit code (0, 1, 2, 3,
  4, 5, 6, 86) has a named integration test in
  [`crates/core/vlz/tests/exit_code_matrix.rs`](crates/core/vlz/tests/exit_code_matrix.rs).
  Subprocess smoke tests live in
  [`tests/scripts/test_exit_codes.py`](tests/scripts/test_exit_codes.py).
  Run `cargo test -p vlz --features vlz/testing exit_code_matrix` or
  `make test-scripts` (pytest includes exit-code tests).
- **Generate coverage (cargo-llvm-cov, XML for CI):** Use `cargo-llvm-cov` on
  the stable toolchain (default `rustup` toolchain) so instrumentation matches CI.
  1. Install cargo-llvm-cov: `cargo install cargo-llvm-cov --locked`
  2. Add LLVM tools to stable: `rustup component add llvm-tools`
  3. Run coverage from the repo root:
     - **Full run (CI):** `make coverage` -- runs fuzz first (cargo-llvm-cov +
       AFL improves metrics; NFR-012, NFR-020), then coverage. Slower (~90s+
       for fuzz).
     - **Quick run (dev):** `make coverage-quick` -- skips fuzz, runs coverage
       only. Use when you have not changed fuzz-relevant code.
     - Direct script: `./scripts/coverage.sh` (same as `make coverage-quick`).
     - The script uses the
       [external tests](https://docs.rs/crate/cargo-llvm-cov/latest#get-coverage-of-external-tests)
       workflow: `cargo llvm-cov show-env`, then `cargo build` and direct
       binary invocation, so the xtask binary is covered without depending on
       `cargo llvm-cov run`.
     - Reports: `reports/rust/html/index.html` (Rust HTML),
       `reports/cobertura-rust.xml` (Rust Cobertura), `reports/python/index.html`
       (Python HTML), `reports/cobertura-python.xml` (Python Cobertura).
     - Thresholds (NFR-012, NFR-017): Rust >= 85% line, >= 80% function, >= 85%
       region; scripts >= 95% line (aggregate and per `scripts/*.py` module).
       The coverage run **exits 1** when below these thresholds.
- **CI:** The Cobertura XML files (`reports/cobertura-rust.xml`,
  `reports/cobertura-python.xml`) are uploaded from GitHub Actions and used for
  PR coverage summaries (job `coverage-pr-comment` in
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
  **README coverage badges** come from SVGs published to the repository **wiki**
  by workflow
  [`.github/workflows/coverage-nightly.yml`](.github/workflows/coverage-nightly.yml),
  which runs `make -j coverage` (full fuzz and coverage) on a schedule and on
  `workflow_dispatch`. When that job fails before Cobertura is produced, the
  workflow still publishes grey **unknown** badges so README percentages do not
  stay stale. **One-time:** enable the GitHub wiki for the repo and create an
  initial wiki page so the wiki git remote exists; then trigger the workflow
  once (Actions tab) or wait for the nightly cron.
  GitHub Actions uses
  [taiki-e/install-action](https://github.com/taiki-e/install-action)
  for these Rust CLI tools in `.github/workflows/ci.yml`; see also
  [taiki-e/cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov).
- **PR coverage comments:** On pull requests where the head branch lives in
  the **same** repository (not from a fork), job `coverage-pr-comment` in
  `ci.yml` posts a sticky comment with Rust and Python line-coverage summaries
  (Cobertura). Fork PRs skip that job because the head repo is not the base
  repo.
- **CI check debug output:** [`scripts/run-check.sh`](scripts/run-check.sh) uses
  brief command-level output by default (`[RUN]` / `[PASS]` / `[FAIL]` per make
  target via [`scripts/run-check-command.sh`](scripts/run-check-command.sh)),
  plus quiet log defaults (`RUST_LOG=off`, `RUST_LOG_STYLE=never`,
  `cargo test --quiet`). Successful tool output is suppressed; failures replay
  full diagnostics and append bounded excerpts to the failure summary. With
  Make `--output-sync=target`, each recipe's `[RUN]` and `[PASS]`/`[FAIL]`
  lines appear together after that target finishes (no mid-run progress for long
  gates such as `clippy`, `coverage-quick`, or cargo builds). For CI-like local
  runs, use `./scripts/run-check.sh`. New Makefile leaf gates that emit tool
  chatter should call `MAKE_RUN_LEAF` (see the Makefile comment near that
  variable), including cargo build prereqs labeled `debug-cargo`,
  `release-cargo`, and `vlz-debug`; do not wrap `lint-python` at the Make level
  (per-scanner status is inside
  [`scripts/lint-python.sh`](scripts/lint-python.sh)). Check-reachable targets
  (`make check`, `check-fast`, `check-pr`, including prerequisites and nested
  `$(MAKE)` helpers) must prefix every recipe line with `@` and route tool
  commands through `MAKE_RUN_LEAF`; see
  [`tests/scripts/makefile_graph.py`](tests/scripts/makefile_graph.py). **Verbose check mode**
  (`VLZ_CHECK_VERBOSE=1`): streams full tool output (including cargo
  `Compiling` lines), sets `RUST_LOG=info`, coverage phase markers, pytest `-v`,
  and full `cargo test` / probe output.
  Locally: `VLZ_CHECK_VERBOSE=1 ./scripts/run-check.sh`. On GitHub Actions,
  re-run the workflow with **Enable debug logging**; the `check` job sets
  `VLZ_CHECK_VERBOSE=1` when `runner.debug` is `1`. Coverage-only verbose:
  `VLZ_COVERAGE_VERBOSE=1 make coverage-quick`. AFL verbose:
  `VLZ_AFL_VERBOSE=1 ./scripts/fuzz.sh` (or `make fuzz`). The NFR-001
  `benchmark-gate` leaf uses `MAKE_RUN_LEAF` and
  [`scripts/benchmark-gate.sh`](scripts/benchmark-gate.sh): by default it
  suppresses fixture status lines and `vlz` stderr (including the FR-022a
  direct-only path dump from `eprintln!`; `RUST_LOG=off` alone does not
  silence those). With `VLZ_CHECK_VERBOSE=1` (including the
  `benchmark-nightly` workflow when debug logging is enabled) it streams
  that chatter. Keep one-line `duration_ms` / pass status for direct
  `make benchmark-gate` runs. The W5-4 public-repo proof harness is
  `make public-repo-benchmark` (nightly or manual, not default CI). Offline
  pin-file shape is `make check-public-repo-pins` and is part of
  `check-fast`. The live target clones SHA-pinned public repos from
  [`tests/benchmark/public-repos.toml`](tests/benchmark/public-repos.toml)
  and records findings, coverage honesty, and scan time. It refuses to run
  as root or when `/etc/verilyze.conf` is present. Debugging a specific
  test: `RUST_LOG=info cargo test -p vlz --features vlz/testing -- --show-output`.
  Comments show **current** coverage for the PR head, not a diff versus
  `main`.

**[!NOTE]** Branch coverage is currently **disabled** in the default coverage
run (line, function, and region coverage only). Enabling `--branch` can
trigger an LLVM llvm-cov crash (SIGSEGV) when the report includes the
proc-macro crate. Until that toolchain bug is resolved, coverage reports show
line, function, and region metrics; branch threshold (70%) remains the target
when branch coverage is re-enabled.

**Linker:** `./scripts/coverage.sh` uses the default Rust linker (usually LLD).
If the coverage link step fails with LLD (e.g. invalid symbol index with
`instrument-coverage`), set **`VLZ_COVERAGE_USE_BFD=1`** to append
`-fuse-ld=bfd` on Linux when `ld.bfd` is available. Do not enable this if GNU
`ld.bfd` crashes (e.g. bus error); in that case stay on the default linker.

### Script testing (NFR-021)

- **Run script tests:** `make test-scripts` runs `pytest tests/scripts/ -v`.
- **Python dev dependencies:** [`pyproject.toml`](pyproject.toml)
  `[project.optional-dependencies].dev` is the single source of truth for
  version floors. `make setup` bootstraps `.venv-test` and `.venv-lint` via
  `pip install ".[dev]"` from the repo root. The `pytest>=9.0.3` floor
  remediates CVE-2025-71176 (insecure temp-dir handling in pytest through
  9.0.2).
- **Prerequisites:** Run `make setup` first, or `make test-scripts` will
  bootstrap `.venv-test` on demand.
- **Placement:** Script tests live in `tests/scripts/`; the `scripts/` package
  is imported via conftest path setup.
- **Coverage:** `make coverage` or `make coverage-quick` runs script tests
  with pytest-cov
  (`--cov=scripts --cov-fail-under=95`). Reports: `reports/python/index.html`,
  `reports/cobertura-python.xml`. Per-file modules under `scripts/*.py` must
  meet >= 95% line coverage; run `term-missing` locally to find gaps.

### Fuzz testing (NFR-020 and ClusterFuzzLite)

The project runs **two** fuzz engines. Keep them complementary; do not replace
AFL++ with ClusterFuzzLite.

#### AFL++ (NFR-020, local / `make check`)

- **Three tiers:**
  - **Smoke (default):** `make fuzz` or `./scripts/fuzz.sh` runs all targets
    (~30 s each). Use for on-demand verification.
  - **Changed code only:** `make fuzz-changed` or `./scripts/fuzz.sh --changed`
    runs only targets whose mapped files changed. **Skipped** when
    none of the mapped files have changed (exit 0). Lockfile and companion-only
    diffs (`Cargo.lock`, `**/Cargo.toml` outside `tests/fuzz/` and outside
    shared crates, `THIRD-PARTY-LICENSES`, `sbom/**`) do not run the full AFL
    matrix. Shared crates (`vlz-db`, `vlz-db-redb`, `vlz-plugin-macro`, including
    their `Cargo.toml`) and `tests/fuzz/**` still run all targets. Parser `.rs`
    changes run the mapped subset. `make check` still runs `coverage-quick`
    after fuzz-changed.
  - **Extended:** `make fuzz-extended` or `./scripts/fuzz.sh --extended` runs
    all targets with 30 min timeout each. Use for nightly or deep verification.
- **Mapping:** `scripts/fuzz-targets.map` maps each target to source paths.
  Add one mapping entry when adding a new fuzz target.
- **FUZZ_TIMEOUT:** Overrides per-target timeout (seconds). When unset: 30
  (smoke) or 1800 (extended).
- **Exit codes (FR-009):** The script exits 0 when no crashes (or when skipped);
  exits 1 when crashes are found. Crash paths written to
  `reports/fuzz-crashes.txt`.
- **Prerequisites:** [cargo-afl](https://github.com/rust-fuzz/afl.rs) and
  [AFL++](https://github.com/AFLplusplus/AFLplusplus). The first fuzz run clones
  and builds AFL++ under the XDG data dir via cargo-afl (`cargo afl config
  --build --update --tag`); the default tag is `AFL_PLUSPLUS_TAG` in
  [`.github/ci-tool-versions.env`](.github/ci-tool-versions.env) (override with
  `VLZ_AFL_TAG`) so CI does not track AFLplusplus `origin/stable` tip. An
  `afl-tag-stamp` next to the clone records the pin; changing `VLZ_AFL_TAG`
  (or a missing stamp) re-runs `--update --tag` so existing clones heal.
  On Debian/Ubuntu you typically need **build-essential**, **llvm-dev**,
  **clang**, and **git** so `make clean install` in that tree succeeds. When
  you change the default `rustc` (e.g. `rustup update`), `./scripts/fuzz.sh`
  reruns `cargo afl config --build` as needed and stores `rustc -vV` in
  `rustc-stamp-for-afl` next to the AFL++ clone under `$XDG_DATA_HOME/afl.rs`
  (or `~/.local/share/afl.rs`). For unusual failures you can still run
  `cargo afl config --build` or `--build --force` by hand; if a clone is still
  stuck, remove that AFLplusplus directory and re-run fuzz.
- **Targets:** AFL `[[bin]]` names in `tests/fuzz/Cargo.toml` (e.g.
  `fuzz_config_toml`, `fuzz_requirements_txt`, `fuzz_parse_config_set_arg`,
  Python/Rust/Go/JavaScript manifest parsers). Seed corpus in
  `tests/fuzz/corpus/`. Run `make check-fuzz-target-parity` to ensure names
  match cargo-fuzz.
- **Coverage:** `./scripts/fuzz.sh --coverage` integrates with cargo-llvm-cov
  (see
  [cargo-llvm-cov AFL docs](https://github.com/taiki-e/cargo-llvm-cov#get-coverage-of-afl-fuzzers)).

#### ClusterFuzzLite / cargo-fuzz (Scorecard + PR CI)

- **Layout:** Independent workspace under `fuzz/` (not a root workspace member).
  Build integration in `.clusterfuzzlite/` (`Dockerfile`, `build.sh`,
  `project.yaml`). Workflows: `cflite_pr.yml` (code-change on PRs),
  `cflite_batch.yml` (scheduled batch), `cflite_cron.yml` (prune + coverage).
  `cflite_pr.yml` path filters are `crates/**/*.rs`, the shared-crate trees
  (`vlz-db`, `vlz-db-redb`, `vlz-plugin-macro`), `fuzz/**`,
  `.clusterfuzzlite/**`, and the workflow file. Language-crate `Cargo.toml`-only
  bumps do not rebuild libFuzzer; shared-crate manifest changes still do.
- **Local run:** Install [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
  and a nightly toolchain (`fuzz/rust-toolchain.toml`). Run from `fuzz/` so
  rustup picks that nightly (the root `rust-toolchain.toml` pins stable):
  `cd fuzz && cargo fuzz build -O` then
  `cargo fuzz run fuzz_config_toml -- -max_total_time=10`. ClusterFuzzLite's
  `build.sh` sets `RUSTUP_TOOLCHAIN=nightly` for the same reason. To replay a
  crash artifact from CI: `cargo fuzz run <target> <path-to-crash>`. Prefer a
  disposable corpus directory for long local runs so discoveries are not
  written into the curated seeds under `fuzz/corpus/`.
- **Do not use `catch_unwind`** in cargo-fuzz targets; libFuzzer must observe
  panics. Treat CFL findings as bugs to fix in parsers (SEC-017), not as noise.
- **Parity:** `make check-fuzz-target-parity` asserts AFL `[[bin]]` names match
  `fuzz/fuzz_targets/*.rs` basenames.
- **Dependency policy:** `fuzz/` is outside the root workspace (same idea as
  excluding AFL `vlz-fuzz` from `deny.toml`). Root `make deny-check`,
  third-party license, and SBOM gates do not cover `fuzz/Cargo.lock`; Trivy in
  Super-Linter still scans that lockfile. Workspace dogfood and
  `generate-sbom` exclude basename `fuzz` (and `sbom`) via
  `scripts/lib/workspace-scan-excludes.sh` so fuzz/dev harness locks cannot
  re-enter the committed product SBOM or sticky-exit the SEC-015 self-scan.
- **Action pins:** ClusterFuzzLite upstream publishes a moving `v1` tag only.
  Workflows pin the action by commit SHA with a `# v1` label and
  `# zizmor: ignore[ref-version-mismatch]` (digest is the source of truth).
  `make check-github-action-pin-comments` requires that real tag here rather
  than full semver: Renovate looks the tag up to compute new digests, so an
  invented `# v1.0.0` produces "Could not determine new digest for update".

## Test scope and layering

Not every change needs a new pytest or Rust test. Place each assertion where
it earns its cost: **behavioral tests** for production logic, **make/lint/CI
gates** for config and wiring.

### Production code (strict TDD)

**In scope:** all Rust in `crates/**`; Python modules under `scripts/` with
branching, parsing, transformation, or I/O logic.

**AI agents:** follow the TDD workflow below (tests first, confirm fail,
implement). When editing `scripts/**/*.py`, keep each touched module at
**>= 95% line coverage** (target 100% where practical). See
[Script testing (NFR-021)](#script-testing-nfr-021) and
[Per-file Python coverage](#per-file-python-coverage).

**Human contributors:** TDD preferred; automated tests required before merge for
substantive behavior changes.

### Selective tests (reasonable value)

Add tests when they exercise **executable behavior** that existing gates do not
cover:

| Change type | Preferred verification |
| ----------- | ---------------------- |
| Shell release/OBS scripts | Subprocess with fixtures or dry-run |
| CI input contracts | Run validator scripts (`scripts/ci-input-validate.sh`) |
| Parallel-make hazards | Focused contract test or `make` invocation |
| Supply-chain pins | Hash/pin invariants with clear SEC/NFR tie |

### Do not add tests (use other gates)

**Discouraged:** `Path(...).read_text()` plus `assert "some string" in text` on
non-production files when any of these already apply:

- `make check`, `make check-fast`, `make check-pr`, `make check-packaging`,
  `make lint-shell`,
  `make super-linter`
- Dedicated check scripts (`scripts/check-obs-packaging.sh`, etc.)
- Schema/linters (ShellCheck, super-linter, Renovate schema)

Do not add tests for Makefile target lists, workflow step titles, Renovate
policy knobs, or file-exists checks for scripts already invoked by behavioral
tests unless documenting a non-obvious invariant (e.g. parallel-make ordering).

### Decision checklist

Before adding a test:

1. **Does this test execute code paths?** If no, prefer a make/lint gate.
2. **Would `make check` already fail on regression?** If yes, skip the test.
3. **Is the assertion about judgment (logic) or wiring (text)?** Judgment:
   unit test. Wiring: gate script or one subprocess smoke test.
4. **Would a rename/refactor break the test without breaking behavior?** If
   yes, the test is likely low value.

### Per-file Python coverage

Production Python lives in `scripts/*.py`. Aggregate coverage must meet NFR-012
(>= 95% line). Each production module should reach **>= 95% line coverage**;
aim for 100% where practical.

Before opening a PR that touches `scripts/**/*.py`, review gaps:

```sh
PYTHONPATH=. .venv-test/bin/python -m pytest tests/scripts/ \
  --cov=scripts --cov-report=term-missing:skip-covered -q
```

**Documented exceptions** (must be explicit, not silent):

- Thin `if __name__ == "__main__":` blocks that only parse args and call
  `main()` -- cover via subprocess test or `# pragma: no cover` after
  `main()` is tested directly
- Platform-only branches where the other branch is tested and documented
- Defensive I/O `except` blocks with a one-line comment and `# pragma: no cover`

Do not use "CI already checks it" to excuse untested `scripts/` logic. Do not
add `# pragma: no cover` without a one-line justification.

## Test-driven development (TDD)

We use **test-driven development** for **production logic** (Rust and Python
scripts): write tests that define the desired behavior first, then implement
code until those tests pass. TDD keeps requirements explicit, avoids
over-implementation, and gives a clear target for each change. Tests belong in
the crate that owns the logic (unit tests) or in the appropriate integration
test layout.

For Makefile-only, workflow-only, packaging-only, or documentation-only changes,
run the relevant `make check-*` targets instead of adding static text-assertion
tests. See [Test scope and layering](#test-scope-and-layering).

**Placement (Rust convention):** Unit tests live in the same file as the code
under test (or same crate) in a `#[cfg(test)] mod tests` block; integration
tests live in a top-level `tests/` directory or, for the binary, in tests that
run the built executable. **Documenting expected behavior:** Each test should
make the behavior it verifies clear--e.g. descriptive test names, a short `///`
doc comment tying the test to a requirement (e.g. FR-006, SEC-006), or
assertions that make the expected outcome obvious.

### TDD workflow

1. **Write tests** -- Define tests from expected inputs and outputs (or
   behavior) based on PRD requirements. When using an AI agent, be explicit
   that you are doing TDD so that agents do not create mock implementations for
   functionality that does not exist yet.
2. **Run tests and confirm they fail** -- Run the test suite and ensure the new
   tests fail for the right reason. Do not write implementation code at this
   stage.
3. **Commit the tests** -- Once the tests are satisfactory, commit them.
4. **Implement to pass** -- Write the minimal code that makes the tests pass.
   Do not change the tests to match the implementation; iterate on the code
   until all tests pass.
5. **Code coverage** -- Ensure code coverage meets or exceeds minimum
   thresholds. Add mocking if necessary, and iterate until coverage targets are
   satisfied.
6. **Commit the implementation** -- When all tests pass and you are satisfied,
   commit the implementation.

### Instructions for AI users

AI agents that read [AGENTS.md](AGENTS.md) are expected to follow TDD
automatically when adding or changing behavior. If you use an AI assistant to
contribute, you may instruct your agent explicitly using the steps below, or
rely on it reading AGENTS.md. If your agent is not following TDD, ensure it has
read AGENTS.md or include one of the prompts below in your request.

**Explicit prompts:**

- **Step 1:** "Write tests based on expected input/output pairs. We are doing
  TDD--do not create mock implementations for functionality that does not yet
  exist."
- **Step 2:** "Run the tests and confirm they fail. Do not write implementation
  code at this stage."
- **Step 3:** Commit the tests when satisfied.
- **Step 4:** "Write code that passes the tests. Do not modify the tests. Keep
  iterating until all tests pass."
- **Step 5:**: At this point, if mocking is required, implement it now and
  confirm code coverage thresholds are met.
- **Step 6:** Commit the implementation when satisfied.

### OpenSSF Best Practices (`test_policy` / `tests_are_added`)

The **test policy** for new behavior is the TDD workflow above plus
[Test scope and layering](#test-scope-and-layering). Production logic changes
need behavioral tests; wiring-only changes rely on make/lint gates. Merge
requests that add or change substantive behavior should include **automated
tests** when practical. When filing the OpenSSF Best Practices (passing)
questionnaire, use recent merged pull requests as evidence that tests
accompanied major changes.
Project entry: [bestpractices.dev](https://www.bestpractices.dev/en/projects/12361).

## Requirements

Full requirements (functional, non-functional, security, configuration) are in
[architecture/PRD.md](architecture/PRD.md). When adding features, align with
the relevant IDs (e.g. FR-*, NFR-*, SEC-*, CFG-*).
