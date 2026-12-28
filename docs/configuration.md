<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# verilyze Configuration Reference (DOC-003)

This document describes every configuration key, its default value, accepted
types, corresponding environment variable, and CLI flag. See also
[verilyze.conf.example](../verilyze.conf.example) for a commented example
file, and `man verilyze.conf` for the man page. Run `vlz config --example` to
output a personalized example with effective values for your environment.

## Configuration precedence

Options are resolved in precedence order; each source overrides the ones below:

```mermaid
flowchart TD
    CLI[CLI flags]
    Env[Environment VLZ_*]
    User[User config -c or XDG]
    Sys[System /etc/verilyze.conf]
    CLI --> Env --> User --> Sys
```

1. **CLI flags** (e.g. `--parallel 20`, `--cache-ttl-secs 86400`) -- highest
2. **Environment variables** `VLZ_*` (e.g. `VLZ_PARALLEL_QUERIES=20`)
3. **User config** (`-c/--config <path>` or `$XDG_CONFIG_HOME/verilyze/verilyze.conf`)
4. **System config** (`/etc/verilyze.conf`) -- lowest

## Scalar options

| Key | Type | Default | Env var | CLI flag |
|-----|------|---------|---------|----------|
| cache_db | string |  | `VLZ_CACHE_DB` | `--cache-db` |
| ignore_db | string |  | `VLZ_IGNORE_DB` | `--ignore-db` |
| parallel_queries | integer | 10 | `VLZ_PARALLEL_QUERIES` | `--parallel` |
| parallel_resolutions | integer | 4 | `VLZ_PARALLEL_RESOLUTIONS` | `--parallel-resolutions` |
| scan_exclude_dirs | string | .git,.venv,venv,node_modules,target,__pycache__,.tox,.eggs,dist,build,site-packages,vendor,.bundle,.dart_tool | `VLZ_SCAN_EXCLUDE_DIRS` | `--scan-exclude-dir (repeatable)` |
| providers | string | osv | `VLZ_PROVIDERS` | `--providers` |
| reachability_mode | string | best-available | `VLZ_REACHABILITY_MODE` | `--reachability-mode` |
| exit_on_reachable | boolean | false | `VLZ_EXIT_ON_REACHABLE` | `--exit-on-reachable` |
| scope_gate | string | all | `VLZ_SCOPE_GATE` | `--scope-gate` |
| cyclonedx_spec | string | 1.7 | `VLZ_CYCLONEDX_SPEC` | `--cyclonedx-spec` |
| baseline | string |  | `VLZ_BASELINE` | `--baseline` |
| cache_ttl_secs | integer | 432000 | `VLZ_CACHE_TTL_SECS` | `--cache-ttl-secs` |
| min_score | float | 0 | `VLZ_MIN_SCORE` | `--min-score` |
| min_count | integer | 0 | `VLZ_MIN_COUNT` | `--min-count` |
| exit_code_on_cve | integer | 86 | `VLZ_EXIT_CODE_ON_CVE` | `--exit-code` |
| fp_exit_code | integer | 0 | `VLZ_FP_EXIT_CODE` | `--fp-exit-code` |
| project_id | string |  | `VLZ_PROJECT_ID` | `--project-id` |
| backoff_base_ms | integer | 100 | `VLZ_BACKOFF_BASE_MS` | `--backoff-base` |
| backoff_max_ms | integer | 30000 | `VLZ_BACKOFF_MAX_MS` | `--backoff-max` |
| max_retries | integer | 5 | `VLZ_MAX_RETRIES` | `--max-retries` |
| provider_http_connect_timeout_secs | integer | 15 | `VLZ_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS` | `--provider-http-connect-timeout-secs` |
| provider_http_request_timeout_secs | integer | 120 | `VLZ_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS` | `--provider-http-request-timeout-secs` |
| tls_crl_bundle | string |  | `VLZ_TLS_CRL_BUNDLE` | `--tls-crl-bundle` |
| keep_ephemeral_venv | boolean | false | `VLZ_KEEP_EPHEMERAL_VENV` | `--keep-ephemeral-venv` |
| allow_dependency_code_execution | boolean | false | `VLZ_ALLOW_DEPENDENCY_CODE_EXECUTION` | `--allow-dependency-code-execution` |
| allow_direct_only_fallback | boolean | false | `VLZ_ALLOW_DIRECT_ONLY_FALLBACK` | `--allow-direct-only-fallback` |
| fail_fast | boolean | false | `VLZ_FAIL_FAST` | `--fail-fast` |
| lsp_folder_trust | boolean | false | `VLZ_LSP_FOLDER_TRUST` | `vlz lsp --folder-trust` |
| vex_product_id | string |  | `VLZ_VEX_PRODUCT_ID` | `--vex-product-id` |
| vex_author_name | string | verilyze | `VLZ_VEX_AUTHOR_NAME` | `--vex-author-name` |
| vex_author_namespace | string |  | `VLZ_VEX_AUTHOR_NAMESPACE` | `--vex-author-namespace` |
| vex_reachability_not_affected | boolean | false | `VLZ_VEX_REACHABILITY_NOT_AFFECTED` | `--vex-reachability-not-affected` |
| vex_from_vex | string |  | `VLZ_FROM_VEX` | `--from-vex` |
| vex_allow_unsigned_vex | boolean | true | `VLZ_ALLOW_UNSIGNED_VEX` | `--allow-unsigned-vex` |
| exploitability_enabled | boolean | true | `VLZ_EXPLOITABILITY_ENABLED` | `--exploitability` |
| exploitability_min_epss | string |  | `VLZ_EXPLOITABILITY_MIN_EPSS` | `--exploitability-min-epss` |
| exploitability_exit_on_kev | boolean | false | `VLZ_EXPLOITABILITY_EXIT_ON_KEV` | `--exploitability-exit-on-kev` |
| exploitability_kev_file | string |  | `VLZ_EXPLOITABILITY_KEV_FILE` | `--exploitability-kev-file` |
| exploitability_epss_file | string |  | `VLZ_EXPLOITABILITY_EPSS_FILE` | `--exploitability-epss-file` |
| exploitability_ttl_secs | integer | 86400 | `VLZ_EXPLOITABILITY_TTL_SECS` | `--exploitability-ttl-secs` |

## Severity thresholds (FR-013)

CVSS score thresholds for mapping to severity labels (CRITICAL, HIGH, MEDIUM,
LOW, UNKNOWN). Configurable per CVSS version (v2, v3, v4) via
`[severity.v2]`, `[severity.v3]`, `[severity.v4]` sections.

| Version | critical_min | high_min | medium_min | low_min |
|---------|--------------|----------|------------|--------|
| v2 | 9 | 7 | 4 | 0.1 |
| v3 | 9 | 7 | 4 | 0.1 |
| v4 | 9 | 7 | 4 | 0.1 |

## Per-language manifest regex (FR-006)

Override which files are treated as manifests per language. Use
`[python]`, `[rust]`, `[go]`, `[javascript]`, etc. with a `regex` key:

```toml
[python]
regex = "^requirements\\.txt$"

[rust]
regex = "^Cargo\\.toml$"

[go]
regex = "^go\\.mod$"

[javascript]
regex = "^package\\.json$"
```

Use `vlz config --set python.regex="^requirements\\.txt$"` to set via CLI.
First match wins when multiple patterns could match. The `javascript` language
covers both JavaScript and TypeScript projects via `package.json` (OSV
ecosystem `npm`).

## Reachability (FR-032)

`reachability_mode` accepts `off`, `tier-b`, or `best-available`. The default
is `best-available` (Tier B plus Tier C advisory symbol matching where the
language analyzer supports it). Use `tier-b` for cheaper package-level
scans. `reachable: false` is heuristic -- findings remain listed.

`exit_on_reachable` (default false) is an opt-in CI gate. When true, only
CVEs with `reachable: true` count toward exit 86 (`min_score` / `min_count`,
and `exit_on_kev` / `min_epss` composition) and SARIF report results.
Plain, JSON, and other non-SARIF formats keep the full finding list.
Set via config, `VLZ_EXIT_ON_REACHABLE` (`1`/`true`/`yes`/`on` or
`0`/`false`/`no`/`off`), or `--exit-on-reachable`.

Environment-only: set `VLZ_REACHABILITY_PERSIST_CACHE=1` (or `true`/`yes`) to
persist Tier B and per-CVE Tier C decisions under `.vlz/reachability-cache.json`
in the scan root. Tier C entries are write-only (decisions are always
recomputed; evidence is never cached). See `man vlz` ENVIRONMENT and
CONTRIBUTING.md.

## VEX (FR-044, FR-046, FR-049)

VEX statement generation for CycloneDX `vulnerabilities[].analysis` and
standalone OpenVEX (`--format openvex`). File config uses a `[vex]` table
(keys map to `vex_*` rows in the scalar table above):

```toml
[vex]
product_id = "pkg:generic/my-app@1.0.0"
author_name = "verilyze"
# author_namespace = "https://example.com"
reachability_not_affected = false
# from_vex = ["triage.openvex.json"]
allow_unsigned_vex = true
```

`product_id` defaults to `--project-id` when unset. OpenVEX requires a product
identifier. `--no-vex` omits analysis / VEX statements. When
`reachability_not_affected` is false (default), `reachable: false` maps to
`in_triage` rather than asserting `not_affected`.

`from_vex` / `--from-vex` / `VLZ_FROM_VEX` ingest OpenVEX or CycloneDX analysis
as ephemeral suppress input at scan time (FR-049; does not rewrite
`vlz-ignore.json`). `allow_unsigned_vex` / `--allow-unsigned-vex` /
`VLZ_ALLOW_UNSIGNED_VEX` defaults to true.

## Exploitability (FR-048)

CISA KEV and FIRST EPSS ranking for scan output and exit policy. File config
uses an `[exploitability]` table (keys map to `exploitability_*` rows in the
scalar table above):

```toml
[exploitability]
enabled = true
# min_epss = 0.7
exit_on_kev = false
# kev_file = "/path/to/kev.json"
# epss_file = "/path/to/epss.csv"
ttl_secs = 86400
```

`min_epss` unions with CVSS `min_score` for `min_count` exit policy.
`exit_on_kev` is independent. Use `--refresh-exploitability` to force online
reload of KEV/EPSS snapshots. Ranking is report and exit-policy signal;
VEX generate maps `in_kev` to OpenVEX `exploited` (FP marks still win).
Network fetch uses the canonical CISA KEV catalog URL (no mirror fallback).

## Resolution policy (FR-022, SEC-023)

`allow_dependency_code_execution` (default false) and
`allow_direct_only_fallback` (default false) apply across languages. For
**Python** project manifests (`requirements.txt`, `pyproject.toml`, `Pipfile`,
`setup.cfg`, `setup.py`), lock-less projects fail closed (exit 4) unless an
adjacent lock is present (PEP 751 `pylock.toml` / `pylock.<name>.toml`
preferred), safe `pip lock -r` succeeds for requirements.txt (pip >= 25.1),
executable resolution is opted in, or direct-only fallback is opted in. There
is no soft direct-only default for pyproject/setup/Pipfile.

For **JavaScript/TypeScript** (`package.json`, language `javascript`), prefer
an adjacent or parent lock (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
or `bun.lock`). Without a usable lock, the scan exits 4 by default; npm/yarn/
pnpm/bun run only with `allow_dependency_code_execution` (ephemeral directory).

For **Ruby** (`Gemfile` / `gems.rb` / `*.gemspec`, language `ruby`), prefer a
pair-matched lock (`Gemfile.lock` / `gems.locked`). Without a usable lock, the
scan exits 4 by default; `bundle lock` runs only with
`allow_dependency_code_execution` (ephemeral directory; Gemfile evaluation is
project code under SEC-023).

For **PHP** (`composer.json`, language `php`), prefer an adjacent or parent
`composer.lock`. Without a usable lock, the scan exits 4 by default; Composer
runs only with `allow_dependency_code_execution` (ephemeral directory; Composer
executes PHP under SEC-023).
See [docs/FAQ.md](FAQ.md) and `man vlz`.

## See also

- [verilyze.conf.example](../verilyze.conf.example) -- commented example (or run `vlz config --example` for a personalized copy)
- `man verilyze.conf` -- man page
- [README.md](../README.md) -- quick start and CLI reference
- [architecture/PRD.md](../architecture/PRD.md) -- CFG-001 through CFG-008
