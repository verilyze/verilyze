#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Emit SEC-015 scan metrics to workflow logs and optional GITHUB_OUTPUT.
#
# shellcheck shell=bash

# Must match crates/core/vlz/src/exit_code.rs::DEFAULT_CVE_EXIT_CODE.
: "${VLZ_DEFAULT_CVE_EXIT_CODE:=86}"
# Must match vlz_report::BASELINE_STATE_KNOWN (FR-050). Known CVEs do not
# drive the CVSS / EPSS exit, so annotations skip them unless KEV-listed
# (the KEV exit ignores the baseline).
: "${VLZ_BASELINE_STATE_KNOWN:=known}"

ci_verilyze_cve_threshold_exit_code() {
  # Override with VLZ_CVE_EXIT_CODE when CI configures a non-default
  # exit_code_on_cve so annotations track the process exit that actually fires.
  printf '%s\n' "${VLZ_CVE_EXIT_CODE:-${VLZ_DEFAULT_CVE_EXIT_CODE}}"
}

ci_verilyze_count_json_findings() {
  local report_json="$1"
  python3 - "${report_json}" "${VLZ_BASELINE_STATE_KNOWN}" <<'PY'
import json
import sys

path, known = sys.argv[1], sys.argv[2]


def skipped(cve: object) -> bool:
    return (
        isinstance(cve, dict)
        and cve.get("baseline") == known
        and cve.get("in_kev") is not True
    )


def all_skipped(finding: object) -> bool:
    cves = finding.get("cves") if isinstance(finding, dict) else None
    return isinstance(cves, list) and bool(cves) and all(map(skipped, cves))


try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, json.JSONDecodeError):
    print(0)
else:
    findings = data.get("findings")
    if isinstance(findings, list):
        print(sum(1 for finding in findings if not all_skipped(finding)))
    else:
        print(0)
PY
}

ci_verilyze_count_sarif_results() {
  local report_sarif="$1"
  python3 - "${report_sarif}" <<'PY'
import json
import sys

path = sys.argv[1]
try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, json.JSONDecodeError):
    print(0)
else:
  total = 0
  for run in data.get("runs", []):
      results = run.get("results")
      if isinstance(results, list):
          total += len(results)
  print(total)
PY
}

ci_verilyze_list_cve_ids() {
  local report_json="$1"
  python3 - "${report_json}" "${VLZ_BASELINE_STATE_KNOWN}" <<'PY'
import json
import sys

path, known = sys.argv[1], sys.argv[2]
ids: list[str] = []
try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, json.JSONDecodeError):
    print("")
    raise SystemExit(0)
findings = data.get("findings")
if isinstance(findings, list):
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        cves = finding.get("cves")
        if not isinstance(cves, list):
            continue
        for cve in cves:
            if not isinstance(cve, dict):
                continue
            if cve.get("baseline") == known and cve.get("in_kev") is not True:
                continue
            cve_id = cve.get("id")
            if isinstance(cve_id, str) and cve_id and cve_id not in ids:
                ids.append(cve_id)
print(",".join(ids))
PY
}

ci_verilyze_emit_cve_threshold_error() {
  local scan_exit="$1"
  local report_json="${2:-}"
  local finding_count="${3:-0}"
  local stream="${4:-stdout}"
  local expected
  expected="$(ci_verilyze_cve_threshold_exit_code)"
  if [[ "${scan_exit}" != "${expected}" ]]; then
    return 0
  fi

  local cve_ids=""
  if [[ -n "${report_json}" && -f "${report_json}" ]]; then
    cve_ids="$(ci_verilyze_list_cve_ids "${report_json}")"
  fi

  local detail="CVEs met the configured threshold (FR-010/FR-014)"
  if [[ -n "${cve_ids}" ]]; then
    detail="${detail}: ${cve_ids}"
  elif (( finding_count > 0 )); then
    detail="${detail}: ${finding_count} package finding(s)"
  fi

  local line="::error::verilyze scan exit ${scan_exit} -- ${detail}"
  if [[ "${stream}" == "stderr" ]]; then
    echo "${line}" >&2
  else
    echo "${line}"
  fi
}

ci_verilyze_emit_scan_metrics() {
  local report_json="$1"
  local report_sarif="$2"
  local duration_seconds="$3"
  local scan_exit="$4"

  local finding_count=0
  local sarif_result_count=0

  if [[ -f "${report_json}" ]]; then
    finding_count="$(ci_verilyze_count_json_findings "${report_json}")"
  fi
  if [[ -f "${report_sarif}" ]]; then
    sarif_result_count="$(ci_verilyze_count_sarif_results "${report_sarif}")"
  fi

  echo "::notice::verilyze scan duration=${duration_seconds}s findings=${finding_count} sarif_results=${sarif_result_count} exit=${scan_exit}"

  ci_verilyze_emit_cve_threshold_error \
    "${scan_exit}" "${report_json}" "${finding_count}" stdout

  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
      echo "scan_duration_seconds=${duration_seconds}"
      echo "finding_count=${finding_count}"
      echo "sarif_result_count=${sarif_result_count}"
      echo "scan_exit=${scan_exit}"
    } >> "${GITHUB_OUTPUT}"
  fi
}
