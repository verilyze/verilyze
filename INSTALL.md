<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Installing verilyze (vlz)

Choose an install path, then follow the linked section. For development setup
(venvs, `make check`, fuzz, coverage), see [CONTRIBUTING.md](CONTRIBUTING.md).

| Method | When to use | Details |
|--------|-------------|---------|
| **`cargo install vlz`** | Install the CLI from [crates.io](https://crates.io/crates/vlz) | [Cargo install](#cargo-install-from-cratesio) |
| **Homebrew** | macOS and Linux package manager | [Homebrew](#homebrew) |
| **Scoop / winget** | Windows package managers | [Scoop and winget](#scoop-and-winget) |
| **`cargo binstall vlz`** | Prebuilt release archive through cargo-binstall | [cargo-binstall](#cargo-binstall) |
| **Platform archive** | Manual install of a tagged release (`vlz` / `vlz.exe`) | [docs/install-archive.md](docs/install-archive.md) |
| **`.deb` / RPM** | Debian/Ubuntu or Fedora/RHEL-style package installs | [Packaging](#packaging-from-this-tree-op-013) |
| **Container (GHCR)** | Run without installing a host binary | [Container image](#container-image) |
| **`make install`** | Build from a clone into `PREFIX` (default `/usr/local`) | [`make install`](#make-install-prefix-layout) |
| **Cargo / source** | Development builds from a clone | [Cargo install from a clone](#cargo-install-from-a-clone) |

## Cargo install from crates.io

Install the published `vlz` binary (default features: all language plugins,
RedB cache, shell completions, embedded man page help):

```bash
cargo install vlz --locked
```

Ensure `~/.cargo/bin` is on your `PATH`. Use `--features nvd` (and optional
`github`, `sonatype`) when you need providers beyond the default OSV client.
Minimal builds:

```bash
cargo install vlz --locked --no-default-features --features runtime,integrity-sha256,completions,docs
```

Builds without `integrity-sha256` or `integrity-fips204` write no cache seals,
so `vlz db verify` fails. For ML-DSA-65 (FIPS 204) cache signatures instead
of SHA-256 seals (SEC-005), add `--features integrity-fips204`; it takes
precedence over `integrity-sha256` when both are enabled.

Requires a [Rust toolchain](https://rustup.rs/) at least as new as the
workspace minimum supported Rust version (`rust-version` in the root
`Cargo.toml`; Cargo stops with a clear error on older compilers). The MSRV is
kept at or below the Rust shipped by the enabled distro build targets, not at
the latest stable release; see
[CONTRIBUTING.md](CONTRIBUTING.md#rust-toolchain-and-msrv-policy). Tagged releases publish all workspace crates to crates.io in dependency
order via `.github/workflows/release.yml`.

## Homebrew

```bash
brew install verilyze/tap/vlz
```

This installs the `vlz` formula from the `verilyze/homebrew-tap` tap. The
fully qualified name trusts only that formula. The formula installs the
prebuilt macOS aarch64 archive or the static Linux musl archive. The tap
formula exists from the first release after 0.15.0.

The release asset `vlz.rb` is a fallback. Homebrew does not install a formula
from a URL or a loose local `.rb` path, so copy it into a local tap:

```bash
VERSION=0.16.0
curl -fsSL -o vlz.rb \
  "https://github.com/verilyze/verilyze/releases/download/v${VERSION}/vlz.rb"
brew tap-new --no-git local/verilyze
cp vlz.rb "$(brew --repository local/verilyze)/Formula/vlz.rb"
brew install local/verilyze/vlz
```

Intel macOS has no Homebrew archive. Build from source with
`cargo install vlz --locked`.

## Scoop and winget

Scoop:

```powershell
scoop install https://github.com/verilyze/verilyze/releases/latest/download/vlz.json
```

winget local manifests must be enabled once from an elevated shell:

```powershell
winget settings --enable LocalManifestFiles
mkdir vlz-manifest
cd vlz-manifest
gh release download --repo verilyze/verilyze --pattern "verilyze.vlz*.yaml"
winget install --manifest .
```

## cargo-binstall

```bash
cargo binstall vlz --locked
```

cargo-binstall downloads the matching GitHub Release archive. cargo-binstall
1.30 or newer also verifies the archive Sigstore bundle. Older cargo-binstall
releases ignore that signing metadata and install the archive without
Sigstore verification.

## pre-commit

```yaml
repos:
  - repo: https://github.com/verilyze/verilyze
    rev: v0.16.0
    hooks:
      - id: vlz
```

The hook downloads the release archive for the pinned version, verifies
`SHA256SUMS`, and runs `vlz scan .`. When `cosign` is on `PATH`, it also
verifies the archive Sigstore bundle. Without `cosign`, the checksum only
detects corruption. Set `VLZ_BIN` to use an existing binary. The
linux-aarch64 and musl archives exist only from the first release after
0.15.0.

## GitHub Release assets

Tagged releases publish **unique flat basenames** (GitHub Releases cannot host
three files all named `vlz`):

- `vlz-<version>-linux-x86_64.tar.gz` -- extracts `bin/vlz` (and man/completions)
- `vlz-<version>-linux-aarch64.tar.gz` -- extracts `bin/vlz` (and man/completions)
- `vlz-<version>-linux-x86_64-musl.tar.gz` -- static musl `bin/vlz`
- `vlz-<version>-linux-aarch64-musl.tar.gz` -- static musl `bin/vlz`
- `vlz-<version>-macos-aarch64.tar.gz` -- extracts `bin/vlz` (and man/completions)
- `vlz-<version>-windows-x86_64.zip` -- extracts `vlz.exe`
- `vlz.rb`, `vlz.json`, and `verilyze.vlz*.yaml` -- Homebrew, Scoop, and
  winget manifests
- `.deb`, `.rpm`, `SHA256SUMS`, and per-asset Sigstore bundles
  (`*.sigstore.json`, `*.intoto.jsonl`)
- Public GHCR container images

The linux-aarch64 and musl archives are published from the first release after
0.15.0. Use a musl archive on musl systems such as Alpine.

Versioned archive names require resolving the release tag (or pinning
`VERSION`) before download; the
`/releases/latest/download/<asset>` shortcut alone is not enough when the
asset name embeds the version.

## Verify published release assets

Download the archive (or package), `SHA256SUMS`, and matching Sigstore
bundles from the same GitHub Release. Verify **before** extraction:

```bash
# Example: Linux x86_64 archive for version 0.8.0
VERSION=0.8.0
ARCHIVE="vlz-${VERSION}-linux-x86_64.tar.gz"
grep -F "${ARCHIVE}" SHA256SUMS | sha256sum -c
cosign verify-blob \
  --bundle "${ARCHIVE}.sigstore.json" \
  --certificate-identity-regexp 'https://github.com/.*/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${ARCHIVE}"
cosign verify-blob-attestation \
  --bundle "${ARCHIVE}.intoto.jsonl" \
  --new-bundle-format \
  --type slsaprovenance \
  --certificate-identity-regexp 'https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${ARCHIVE}"
```

`SHA256SUMS` lists **flat basenames** (the same names shown on the release
page), so `sha256sum -c` works immediately after `gh release download` with
no layout restore step. Use matching `*.sigstore.json` and `*.intoto.jsonl`
bundles for each asset (archive, `.deb`, `.rpm`, or `SHA256SUMS`).

For GHCR images, verify the keyless signature and SLSA provenance
attestation (produced by `generator_container_slsa3.yml`) against the
pushed digest:

```bash
VERSION=0.8.0
IMAGE="ghcr.io/verilyze/verilyze"
DIGEST="$(crane digest "${IMAGE}:${VERSION}")"
cosign verify \
  --certificate-identity-regexp 'https://github.com/.*/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${IMAGE}@${DIGEST}"
cosign verify-attestation \
  --type slsaprovenance \
  --certificate-identity-regexp 'https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${IMAGE}@${DIGEST}"
```

After verification, extract and install the archive as described in
[docs/install-archive.md](docs/install-archive.md).

## Recommended: `make release`

From a clone of the repository root, with [Rust](https://rustup.rs/) and
**GNU Make 4+** available:

```bash
make release
```

This runs `check-headers` then `cargo build --release`. The binary is
`target/release/vlz` (or under your `CARGO_TARGET_DIR` if set). Run it by path
or add the directory to `PATH`:

```bash
./target/release/vlz --version
```

The release profile uses a stripped binary (PRD NFR-023).

### Build troubleshooting: missing linker on first compile

If the first `make debug`, `make release`, or `cargo build` warns that a linker
is missing, install a system C toolchain and linker. Preferred for this project:
**`gcc` + GNU `ld` (`ld.bfd`)**.

Typical installs:

```bash
# Debian/Ubuntu
sudo apt install build-essential gcc binutils

# Fedora
sudo dnf install gcc binutils

# openSUSE
sudo zypper install gcc binutils
```

Local linker defaults are overridable per command, for example:
`CC=clang RUSTFLAGS="-Clink-arg=-fuse-ld=lld" make debug`.

For contributor-oriented setup details and coverage fallback guidance, see
[CONTRIBUTING.md](CONTRIBUTING.md#quick-setup).

### TLS crypto library (AWS-LC)

CVE provider TLS uses rustls with the **aws-lc-rs** provider, which compiles
the bundled **AWS-LC** C sources with the same C compiler as above (no CMake
or Go needed). Builds from this tree always use the bundled sources, because
`.cargo/config.toml` sets `AWS_LC_SYS_USE_SYSTEM=0`; that keeps release,
Docker, and reproducible builds from linking a system copy by accident.

- **Distro packagers** who ship a system AWS-LC library can opt in with
  `AWS_LC_SYS_USE_SYSTEM=1` in the build environment (an already-set
  environment variable takes precedence over `.cargo/config.toml`).
- **`cargo install vlz`** from crates.io does not read this repository's
  `.cargo/config.toml`, so `aws-lc-sys` may detect a system AWS-LC through
  `OPENSSL_DIR` or `pkg-config`. Set `AWS_LC_SYS_USE_SYSTEM=0` to force the
  bundled sources.
- **Windows (x86_64):** install [NASM](https://www.nasm.us/) on `PATH` to
  assemble AWS-LC from source. Without NASM, `aws-lc-sys` links prebuilt
  assembly objects; release builds set `AWS_LC_SYS_PREBUILT_NASM=0` to forbid
  that.

## `make install` (prefix layout)

Installs the release binary, `verilyze.conf.example`, man pages, and shell
completions under `PREFIX` (default `/usr/local`). Use `DESTDIR` for staged or
packaging installs.

```bash
sudo make install
# or: make install PREFIX=$HOME/.local DESTDIR=
```

See the [`install` target in the Makefile](Makefile) for exact paths (bash,
zsh, fish completions; `man/vlz.1`, `man/verilyze.conf.5`). If `/etc/verilyze.conf`
does not exist, a direct install (no `DESTDIR`) may copy the example there when
run as root.

## Cargo install from a clone

Installs `vlz` into Cargo’s global binary directory (e.g. `~/.cargo/bin`):

```bash
cargo install --path crates/core/vlz --locked
```

Use `--features nvd` (and optional provider features) if you need providers
beyond the default OSV client. See [docs/FAQ.md](docs/FAQ.md) for NVD rate
limits and binary size.

## Cargo build without the Makefile

If you do not use `make release`:

```bash
cargo build --release -p vlz
```

This skips the Makefile’s `check-headers` step. Prefer `make release` for a
normal clone workflow.

## Portability (NFR-007)

CI builds and tests `vlz` on **Linux**, **macOS**, and **Windows**. Release
assets include per-OS binaries (see tagged GitHub Releases). Python manifest
resolution (`pip lock`, virtualenv) requires a working **Python 3** and **pip**
on `PATH` when scanning Python projects; Windows and macOS CI runners provide
these, but minimal containers may not. Use `--offline` with a populated cache or
`--benchmark` for parse/resolve timing without network CVE lookup.

## HTTP proxy for CVE providers (OP-018)

Online CVE provider traffic uses the same industry-standard variables as many
other tools (curl-style rules via the bundled HTTP stack):

- **ALL_PROXY** / **all_proxy** -- default proxy when a scheme-specific
  variable is unset.
- **HTTP_PROXY** / **http_proxy** -- proxy for `http:` URLs.
- **HTTPS_PROXY** / **https_proxy** -- proxy for `https:` URLs (CVE providers
  use HTTPS).
- **NO_PROXY** / **no_proxy** -- comma-separated hosts, domains, or CIDRs that
  bypass the proxy. Suffix matching applies (for example, `example.com` matches
  `api.example.com`).

When **both** the uppercase and lowercase form of a pair are set and the values
differ (after trimming spaces and tabs at each end), `vlz` prints **one**
warning per run to **stderr**, names the pair, and states that the **uppercase**
value wins for this program. Values are never printed (they may contain proxy
credentials). Keep both forms identical if your environment defines both, so
other tools agree with `vlz`.

On **macOS** and **Windows**, **system** HTTP proxy settings are used when the
variables above leave a scheme without a proxy. On **Linux**, only these
environment variables apply for this mechanism. **SOCKS** URLs in these
variables are not supported in this release.

TLS verification for HTTPS stays on (SEC-002). Corporate TLS inspection may
require trusting your organization’s CA in the OS store; see
[SECURITY.md](SECURITY.md).

## Optional CVE providers (NVD)

The default build includes OSV. For NVD:

```bash
cargo build --release -p vlz --features nvd
# or: cargo install --path crates/core/vlz --locked --features nvd
./target/release/vlz scan --provider nvd
```

## Packaging from this tree (OP-013)

All commands below assume the repository root as the current working directory.

### Debian (`.deb`)

Requires [cargo-deb](https://github.com/kornelski/cargo-deb) (`cargo install cargo-deb`).

```bash
make deb
```

Produces a `.deb` under `target/debian/` (filename includes version and
architecture). Install with `sudo apt install ./target/debian/vlz_*.deb` or
equivalent.

### RPM (`.rpm`)

Requires `rpmbuild` (e.g. `rpm-build` on Fedora/openSUSE). **Commit all
changes** before building; the spec uses `git archive`.

```bash
make rpm
```

Packages appear under `packaging/rpm/RPMS/<arch>/` (for example
`verilyze-<version>-1.<dist>.<arch>.rpm`). Install examples:

```bash
sudo zypper in packaging/rpm/RPMS/*/verilyze-*.rpm
# or: sudo dnf install packaging/rpm/RPMS/*/verilyze-*.rpm
```

Use `ls packaging/rpm/RPMS/*/` to pick the exact file name.

### OBS packaging (RPM)

Canonical OBS packaging metadata lives under `packaging/obs/rpm` for RPM
builds (Fedora, openSUSE, SLE). Public OBS does not build Debian or Ubuntu
packages; release `.deb` files come from the GitHub Actions `build-deb` job
(see `.github/workflows/release.yml`).

The OBS project/package coordinates are defined in one file:
`packaging/obs/obs-project.env`.

Release tags (`v*`) trigger GitHub release automation, which uploads prepared
sources to OBS and triggers a rebuild for the configured project/package.
Set repository secrets `OBS_USER`, `OBS_PASSWORD`, and `OBS_TOKEN_REBUILD`.
See `packaging/obs/README.md` for details.

Which distributions get RPMs is defined in git: enabled targets are the
repositories in `packaging/obs/project/_meta` minus the package-level disables
in `packaging/obs/rpm/_meta`. `packaging/obs/distro-rust.toml` records the Rust
version each target ships, and `make check-distro-rust` fails if the workspace
MSRV is newer than any enabled target, so a release is not tagged for a distro
that cannot build it. Cargo, Fedora, and openSUSE package names for Rust are
derived from `rust-version` (`make generate-packaging`).

`cargo-deb` (`make deb`) remains available as a local build path and is what
release automation uses for `.deb` artifacts.

### Arch Linux (AUR artifacts)

Requires **cargo-aur** (`cargo install cargo-aur`; see [crates.io/crates/cargo-aur](https://crates.io/crates/cargo-aur)).

```bash
make aur
```

`cargo aur` writes the PKGBUILD and source tarball under `target/` (see its
output). There is also a reference [packaging/arch/PKGBUILD](packaging/arch/PKGBUILD)
in the tree.

### Alpine APK

Requires an Alpine build environment (`abuild`, `alpine-sdk`). Regenerates
packaging metadata, then builds in `packaging/alpine`:

```bash
make apk
```

Run inside Alpine (container or chroot) as documented for your distro.

### Container image

You can pull the published GHCR image after the GitHub Release is public.
The release workflow pushes the version tag, and `:latest` for a stable
release, only after that publish. You can also build locally:

```bash
make docker
```

This tags `verilyze:<version>` and `verilyze:latest` (see root `Cargo.toml`
version). Equivalent:

```bash
docker build -f packaging/docker/Dockerfile -t verilyze .
```

Scan a project by mounting it:

```bash
docker run --rm -v "$(pwd)":/scan verilyze:latest scan /scan
```

On SELinux systems (Fedora, RHEL, CentOS), add `:z` to the volume so the
container can read the mounted files:

```bash
docker run --rm -v "$(pwd)":/scan:z verilyze:latest scan /scan
```

The image runs as UID **1000** with a writable home at **`/home/verilyze`**
(see [`packaging/docker/Dockerfile`](packaging/docker/Dockerfile)). Default
cache and ignore DB paths live under that tree and are **ephemeral** unless you
persist them with a volume or `--cache-db` / `VLZ_CACHE_DB`.

To reuse the CVE cache on the host, mount your cache directory over the default
location:

```bash
mkdir -p ~/.cache/verilyze
docker run --rm \
  -v "$(pwd)":/scan:z \
  -v "$HOME/.cache/verilyze":/home/verilyze/.cache/verilyze:z \
  verilyze:latest scan /scan
```

Or mount a host directory and set the cache file explicitly:

```bash
mkdir -p ~/.cache/verilyze
docker run --rm \
  -v "$(pwd)":/scan:z \
  -v "$HOME/.cache/verilyze":/cache:z \
  verilyze:latest scan /scan --cache-db /cache/vlz-cache.redb
```

Use `--user "$(id -u):$(id -g)"` when the process UID/GID must match the host
(for example, writing to a bind-mounted path where host ownership matters).

## Shell completion

After **`make install`**, completions are installed under `PREFIX` for Bash,
Zsh, and Fish (see the Makefile `install` target).

After upgrading vlz, reinstall or re-source completions so TAB matches the
current CLI. Stale completion scripts can look like missing subcommands or
flags even when the binary is up to date. Prefer regenerating with
`make generate-completions` (or the `vlz generate-completions` one-liners
below) and replacing the installed scripts.

If you use a binary without `make install`, generate scripts with
`vlz generate-completions` and install them in the appropriate directory for
your shell:

**Bash:**
```bash
vlz generate-completions bash | sudo tee /usr/share/bash-completion/completions/vlz > /dev/null
# or for current user:
vlz generate-completions bash > ~/.local/share/bash-completion/completions/vlz
```

**Zsh:**
```bash
vlz generate-completions zsh > "${fpath[1]}/_vlz"
# or: vlz generate-completions zsh > ~/.zsh/site-functions/_vlz
```

**Fish:**
```bash
vlz generate-completions fish > ~/.config/fish/completions/vlz.fish
```

On **Windows**, GitHub archives ship `vlz.exe` plus completion scripts in the
zip layout. Native TAB completion is for Bash, Zsh, and Fish (Git Bash or
WSL). PowerShell completion is not provided. `vlz generate-completions`
still works and is what CI checks on windows-latest.
