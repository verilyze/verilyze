# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_vlz_global_optspecs
    string join \n v/verbose c/config= env-overrides= h/help V/version
end

function __fish_vlz_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_vlz_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_vlz_using_subcommand
    set -l cmd (__fish_vlz_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c vlz -n "__fish_vlz_needs_command" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_needs_command" -l env-overrides -d 'Set environment variable overrides (VLZ_*)' -r
complete -c vlz -n "__fish_vlz_needs_command" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_needs_command" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_needs_command" -s V -l version -d 'Print version'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "scan" -d 'Scan project dependencies for known vulnerabilities'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "fix" -d 'Apply remediations (updates lock/manifest files by default)'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "lsp" -d 'Run the Language Server Protocol server over standard I/O (FR-042)'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "languages" -d 'List supported manifest languages'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "config" -d 'Show or set configuration values'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "db" -d 'Inspect and maintain the vulnerability cache'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "fp" -d 'Manage false-positive vulnerability markings'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "preload" -d 'Resolve dependencies and warm the vulnerability cache (FR-021)'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "export-sbom" -d 'Export inventory SBOM without CVE matching (MOD-008). Emits the known dependency graph when roots or lock edges exist'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "help" -d 'Open the full manual page'
complete -c vlz -n "__fish_vlz_needs_command" -f -a "generate-completions" -d 'Generate shell completion scripts'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -s f -l format -d 'Output format (plain, json, sarif, cyclonedx, spdx, openvex, markdown, gitlab)' -r -f -a "plain\t''
json\t''
sarif\t''
cyclonedx\t''
spdx\t''
openvex\t''
markdown\t''
gitlab\t''"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -s o -l output -d 'Write primary report to file instead of stdout' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -s s -l report -d 'Write additional report files: e.g. html:/tmp/out.html,cyclonedx:/tmp/sbom.json' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l cyclonedx-spec -d 'CycloneDX specVersion for scan and --report output (`1.6` or `1.7`)' -r -f -a "1.6\t''
1.7\t''"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l provider -d 'Force a particular vulnerability provider' -r -f -a "osv\t''"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l providers -d 'Comma-separated CVE providers, or `all` (FR-019-EXT)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -s j -l parallel -d 'Parallel query limit (default 10, max 50)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l parallel-resolutions -d 'Parallel dependency resolution limit (default: CPU count, max 32)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l cache-db -d 'Override cache database path' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l ignore-db -d 'Override ignore (false-positive) database path' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l scan-exclude-dir -d 'Exclude directory name from manifest discovery (repeatable)' -r -f -a "(__fish_complete_directories)"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l lock-file -d 'Only discover/merge listed Python lock file basenames (repeatable)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l from-sbom -d 'Scan SBOM inventory file (CycloneDX 1.x / SPDX 2.x or 3.0 JSON; repeatable). Recovers graph and vlz:scope when present' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l from-vex -d 'Ingest OpenVEX / CycloneDX analysis as scan suppress input (FR-049; repeatable)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l cache-ttl-secs -d 'Default TTL in seconds for new cache entries (default: 432000 = 5 days). Does not change existing entries; use `vlz db set-ttl` to update those' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l min-score -d 'Minimum CVSS score to count toward exit code' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l min-count -d 'Minimum count of CVEs meeting min-score to trigger CVE exit code (0 = any)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l exit-code -d 'Exit code when vulnerabilities meet threshold (default 86)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l baseline -d 'Prior `--format json` report; only CVEs absent from it count toward the CVSS/EPSS CVE exit (FR-050). Matching ignores version and path' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l fp-exit-code -d 'Exit code when only false-positives are present (default 0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l project-id -d 'Project ID for false-positive scoping (FR-015); only FPs for this project or global apply' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l backoff-base -d 'Base delay in ms for retry backoff (default 100)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l backoff-max -d 'Maximum delay in ms for retry backoff (default 30000)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l max-retries -d 'Maximum retries for transient errors (default 5)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l provider-http-connect-timeout-secs -d 'CVE provider HTTPS connect timeout in seconds (default 15)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l provider-http-request-timeout-secs -d 'CVE provider HTTPS total request timeout in seconds (default 120)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l tls-crl-bundle -d 'PEM file of CRLs for optional Linux TLS certificate revocation (SEC-024)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l reachability-mode -d 'Reachability analysis mode (`off`, `tier-b`, or `best-available`; default `best-available`)' -r -f -a "off\t''
tier-b\t''
best-available\t''"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l scope-gate -d 'Count production, optional, and unknown findings toward exit 86 (`all` or `production`; default `all`). Development-only findings stay listed (W6-1)' -r -f -a "all\t''
production\t''"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v2-critical-min -d 'CVSS v2 critical severity minimum score (default 9.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v2-high-min -d 'CVSS v2 high severity minimum score (default 7.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v2-medium-min -d 'CVSS v2 medium severity minimum score (default 4.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v2-low-min -d 'CVSS v2 low severity minimum score (default 0.1)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v3-critical-min -d 'CVSS v3 critical severity minimum score (default 9.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v3-high-min -d 'CVSS v3 high severity minimum score (default 7.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v3-medium-min -d 'CVSS v3 medium severity minimum score (default 4.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v3-low-min -d 'CVSS v3 low severity minimum score (default 0.1)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v4-critical-min -d 'CVSS v4 critical severity minimum score (default 9.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v4-high-min -d 'CVSS v4 high severity minimum score (default 7.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v4-medium-min -d 'CVSS v4 medium severity minimum score (default 4.0)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l severity-v4-low-min -d 'CVSS v4 low severity minimum score (default 0.1)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l vex-product-id -d 'Product identifier for OpenVEX statements (defaults to --project-id)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l vex-author-name -d 'Author name for OpenVEX documents (default: verilyze)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l vex-author-namespace -d 'Author namespace / role for OpenVEX documents' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l vex-reachability-not-affected -d 'Map reachability false to VEX not_affected (default: in_triage). Omit to leave config/env unchanged; pass `true`/`false` to override. A bare flag (no value) means true' -r -f -a "true\t''
false\t''"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l allow-unsigned-vex -d 'Allow unsigned VEX ingest documents to suppress findings (FR-049). Omit to leave config/env unchanged; pass `true`/`false` to override. A bare flag (no value) means true. Default is true until signing is mandatory' -r -f -a "true\t''
false\t''"
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l vex-cosign-bundle -d 'Cosign Sigstore bundle for `--from-vex` documents (W4-4 / FR-049). When `allow_unsigned_vex` is false, verification must succeed (explicit path or sibling `{vex}.sigstore.json`)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l min-epss -d 'Minimum EPSS score (0.0-1.0) to trigger the CVE exit code (FR-048)' -r
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l kev-file -d 'KEV snapshot file (JSON or CSV) instead of cache/network (FR-048)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l epss-file -d 'EPSS snapshot file (uncompressed JSON or CSV) (FR-048)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l offline -d 'Disable network access'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l benchmark -d 'Benchmark mode (no cache, no network, parallel=1)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l package-manager-required -d 'Require package manager on PATH per language when manifests need it (lock files may satisfy resolution); exit 3 with per-language hint'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l keep-ephemeral-venv -d 'Do not remove ephemeral Python venv after scan (FR-023 debug)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l allow-dependency-code-execution -d 'Allow package managers to execute dependency build/lifecycle code (SEC-023)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l allow-direct-only-fallback -d 'Fall back to direct-only scan with warning when transitive resolution fails (FR-022a). Applies to all Python project manifests (requirements.txt, pyproject.toml, Pipfile, setup.cfg, setup.py), Rust Cargo.toml without Cargo.lock, Go go.mod when go list or cargo metadata cannot run, JavaScript/TypeScript package.json without a usable adjacent or parent lock when package-manager execution is disabled, and Ruby Gemfile/gems.rb/*.gemspec without a usable Gemfile.lock/gems.locked when Bundler execution is disabled'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l fail-fast -d 'Stop on first manifest parse/resolution failure; skip CVE lookup (FR-037)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l exit-on-reachable -d 'Only reachable-true CVEs count toward exit 86 and SARIF (FR-032)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l no-vex -d 'Omit VEX analysis from CycloneDX / OpenVEX output'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l no-exploitability -d 'Skip CISA KEV / FIRST EPSS ranking entirely (FR-048)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l exit-on-kev -d 'Any KEV-listed CVE triggers the CVE exit code (FR-048)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -l refresh-exploitability -d 'Force refresh of KEV/EPSS snapshots even when cache is fresh (FR-048)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand scan" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand fix" -s f -l format -d 'Output format for dry-run (plain, json, or diff)' -r -f -a "plain\t''
json\t''
diff\t''"
complete -c vlz -n "__fish_vlz_using_subcommand fix" -s o -l output -d 'Write dry-run output to file instead of stdout' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand fix" -l provider -d 'Force a particular vulnerability provider' -r -f -a "osv\t''"
complete -c vlz -n "__fish_vlz_using_subcommand fix" -l providers -d 'Comma-separated CVE providers, or `all` (FR-019-EXT)' -r
complete -c vlz -n "__fish_vlz_using_subcommand fix" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand fix" -l dry-run -d 'Preview the upgrade plan and intended file/argv changes; do not write'
complete -c vlz -n "__fish_vlz_using_subcommand fix" -l offline -d 'Disable network access (offline apply exits 6 when network is needed)'
complete -c vlz -n "__fish_vlz_using_subcommand fix" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand fix" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand lsp" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand lsp" -l folder-trust -d 'Trust the workspace folder for writing Apply upgrade Code Actions (FR-043)'
complete -c vlz -n "__fish_vlz_using_subcommand lsp" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand lsp" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c vlz -n "__fish_vlz_using_subcommand languages" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand languages" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand languages" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand config" -l set -d 'Set a key (e.g. python.regex="^requirements\\\\.txt$")' -r
complete -c vlz -n "__fish_vlz_using_subcommand config" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand config" -l list -d 'List effective configuration values'
complete -c vlz -n "__fish_vlz_using_subcommand config" -l example -d 'Output verilyze.conf.example with effective values for this environment'
complete -c vlz -n "__fish_vlz_using_subcommand config" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand config" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -l cache-ttl-secs -d 'Default TTL in seconds when opening the cache (default: 432000 = 5 days). Does not change existing entries; use `vlz db set-ttl` to update those' -r
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -f -a "stats" -d 'Cache statistics'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -f -a "verify" -d 'Check every cache entry against its seal (exit 1 on mismatch)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -f -a "migrate" -d 'Seal cache entries written before sealing was enabled'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -f -a "list-providers" -d 'List supported CVE providers'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -f -a "show" -d 'Display cache entries with TTL and added timestamp'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -f -a "import" -d 'Import an airgap CVE corpus snapshot into the local cache (FR-021a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and not __fish_seen_subcommand_from stats verify migrate list-providers show import set-ttl" -f -a "set-ttl" -d 'Update TTL for existing cache entries'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from stats" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from stats" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from stats" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from verify" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from verify" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from verify" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from migrate" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from migrate" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from migrate" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from list-providers" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from list-providers" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from list-providers" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from show" -s f -l format -d 'Output format (e.g. json for full payload)' -r -f -a "json\t''"
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from show" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from show" -l full -d 'Include full CVE payload for each entry'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from show" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from import" -l sha256 -d 'Optional lowercase hex SHA-256 of the corpus file (SEC-016)' -r
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from import" -l cosign-bundle -l signature -d 'Optional cosign sigstore bundle; runs `cosign verify-blob` (W4-3). Alias: `--signature`. Fail closed (exit 2) when verify fails or cosign is missing' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from import" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from import" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from import" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from set-ttl" -l entry -d 'Update a single entry by key (e.g. "name::version")' -r
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from set-ttl" -l pattern -d 'Update entries matching pattern' -r
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from set-ttl" -l entries -d 'Update multiple entries (comma-separated keys)' -r
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from set-ttl" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from set-ttl" -l all -d 'Update all entries'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from set-ttl" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand db; and __fish_seen_subcommand_from set-ttl" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and not __fish_seen_subcommand_from mark unmark" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand fp; and not __fish_seen_subcommand_from mark unmark" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and not __fish_seen_subcommand_from mark unmark" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and not __fish_seen_subcommand_from mark unmark" -f -a "mark" -d 'Mark a CVE as false positive'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and not __fish_seen_subcommand_from mark unmark" -f -a "unmark" -d 'Remove false-positive marking for a CVE'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -l comment -d 'Optional comment' -r
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -l project-id -d 'Optional project scope' -r
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -l justification -d 'CISA VEX justification for not_affected' -r -f -a "component_not_present\t''
vulnerable_code_not_present\t''
vulnerable_code_not_in_execute_path\t''
vulnerable_code_cannot_be_controlled_by_adversary\t''
inline_mitigations_already_exist\t''"
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -l status -d 'VEX status (default not_affected when justification is set)' -r -f -a "not_affected\t''"
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -l expires-at -d 'Unix timestamp (seconds) when this mark expires (W3-2)' -r
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -l path -d 'Manifest path this mark applies to (repeatable; W3-2)' -r
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from mark" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from unmark" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from unmark" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand fp; and __fish_seen_subcommand_from unmark" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l provider -d 'Force a particular vulnerability provider' -r -f -a "osv\t''"
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l providers -d 'Comma-separated CVE providers, or `all` (FR-019-EXT)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -s j -l parallel -d 'Parallel query limit (default 10, max 50)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l parallel-resolutions -d 'Parallel dependency resolution limit (default: CPU count, max 32)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l cache-db -d 'Override cache database path' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l scan-exclude-dir -d 'Exclude directory name from manifest discovery (repeatable)' -r -f -a "(__fish_complete_directories)"
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l lock-file -d 'Only discover/merge listed Python lock file basenames (repeatable)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l from-sbom -d 'Scan SBOM inventory file (CycloneDX 1.x / SPDX 2.x or 3.0 JSON; repeatable). Recovers graph and vlz:scope when present' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l cache-ttl-secs -d 'Default TTL in seconds for new cache entries (default: 432000 = 5 days)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l backoff-base -d 'Base delay in ms for retry backoff (default 100)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l backoff-max -d 'Maximum delay in ms for retry backoff (default 30000)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l max-retries -d 'Maximum retries for transient errors (default 5)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l provider-http-connect-timeout-secs -d 'Vulnerability provider HTTPS connect timeout in seconds (default 15)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l provider-http-request-timeout-secs -d 'Vulnerability provider HTTPS total request timeout in seconds (default 120)' -r
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l tls-crl-bundle -d 'PEM file of CRLs for optional Linux TLS certificate revocation (SEC-024)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand preload" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l offline -d 'Disable network access'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l package-manager-required -d 'Require package manager on PATH per language when manifests need it (lock files may satisfy resolution); exit 3 with per-language hint'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l keep-ephemeral-venv -d 'Do not remove ephemeral Python venv after resolution (FR-023 debug)'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l allow-dependency-code-execution -d 'Allow package managers to execute dependency build/lifecycle code (SEC-023)'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l allow-direct-only-fallback -d 'Fall back to direct-only resolution with warning when transitive resolution fails (FR-022a). Applies to all Python project manifests (requirements.txt, pyproject.toml, Pipfile, setup.cfg, setup.py), Rust Cargo.toml without Cargo.lock, Go go.mod when go list or cargo metadata cannot run, JavaScript/TypeScript package.json without a usable adjacent or parent lock when package-manager execution is disabled, and Ruby Gemfile/gems.rb/*.gemspec without a usable Gemfile.lock/gems.locked when Bundler execution is disabled'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -l fail-fast -d 'Stop on first manifest parse/resolution failure (FR-037)'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand preload" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -s f -l format -d 'SBOM format (cyclonedx or spdx)' -r -f -a "cyclonedx\t''
spdx\t''"
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -s o -l output -d 'Write SBOM to file instead of stdout' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l cyclonedx-spec -d 'CycloneDX specVersion for inventory export (`1.6` or `1.7`)' -r -f -a "1.6\t''
1.7\t''"
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l parallel-resolutions -d 'Parallel dependency resolution limit (default: CPU count, max 32)' -r
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l scan-exclude-dir -d 'Exclude directory name from manifest discovery (repeatable)' -r -f -a "(__fish_complete_directories)"
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l lock-file -d 'Only discover/merge listed Python lock file basenames (repeatable)' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l from-sbom -d 'Scan SBOM inventory file (CycloneDX 1.x / SPDX 2.x or 3.0 JSON; repeatable). Recovers graph and vlz:scope when present' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l project-id -d 'Project ID for report metadata (FR-015a)' -r
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l offline -d 'Disable network access (fail closed without usable locks)'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l package-manager-required -d 'Require package manager on PATH per language when manifests need it'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l keep-ephemeral-venv -d 'Do not remove ephemeral Python venv after resolution (FR-023 debug)'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l allow-dependency-code-execution -d 'Allow package managers to execute dependency build/lifecycle code (SEC-023)'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l allow-direct-only-fallback -d 'Fall back to direct-only resolution with warning when transitive resolution fails'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -l fail-fast -d 'Stop on first manifest parse/resolution failure (FR-037)'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand export-sbom" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand help" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand help" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand help" -s h -l help -d 'Print help'
complete -c vlz -n "__fish_vlz_using_subcommand generate-completions" -s c -l config -d 'Override configuration file location' -r -F
complete -c vlz -n "__fish_vlz_using_subcommand generate-completions" -s v -l verbose -d 'Increase verbosity (multiple times = more detail). After the scan report, also emit per-manifest direct-only warnings and manifest failure detail (FR-022a)'
complete -c vlz -n "__fish_vlz_using_subcommand generate-completions" -s h -l help -d 'Print help'
