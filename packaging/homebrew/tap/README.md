<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Homebrew tap for verilyze

[verilyze](https://github.com/verilyze/verilyze) (`vlz`) is a fast, modular
Software Composition Analysis CLI.

## Install

```bash
brew install verilyze/tap/vlz
```

Installing the fully qualified formula trusts only this formula.

Supported platforms:

- macOS on Apple Silicon
- Linux on x86_64 and ARM64, using the static musl release archives

Intel macOS has no Homebrew archive. Build from source with
`cargo install vlz --locked`.

## Updates

The verilyze release workflow writes `Formula/vlz.rb` after each stable
GitHub Release is published. The formula is the same `vlz.rb` asset attached
to that release. Run `brew update && brew upgrade verilyze/tap/vlz` to
upgrade.

## Verify

Homebrew checks the archive SHA-256 recorded in the formula. To also verify
the release signature, download the archive, `SHA256SUMS`, and the matching
`*.sigstore.json` bundles from the same GitHub Release, then:

```bash
VERSION=1.2.3
ARCHIVE="vlz-${VERSION}-linux-x86_64-musl.tar.gz"
grep -F "${ARCHIVE}" SHA256SUMS | sha256sum -c
cosign verify-blob \
  --bundle "${ARCHIVE}.sigstore.json" \
  --certificate-identity-regexp 'https://github.com/verilyze/verilyze/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${ARCHIVE}"
```

## Maintainers

This repository is seeded from `packaging/homebrew/tap/` in
[verilyze/verilyze](https://github.com/verilyze/verilyze). Do not edit
`Formula/vlz.rb` by hand; change `packaging/homebrew/vlz.rb.in` in the
verilyze repository instead.
