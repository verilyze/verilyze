<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# JSON schemas

Versioned JSON Schema definitions for machine-readable `vlz` outputs (DOC-005).

| Path | Description |
|------|-------------|
| [v1/report.json](v1/report.json) | `vlz scan --format json` report contract (NFR-014) |

**Versioning:** Breaking changes to a schema require a new path (for example
`schemas/v2/report.json`). Optional fields that a report emits only behind
an explicit opt-in flag (for example `baseline` with `--baseline`, FR-050)
or that describe data already implied by v1 (for example `match`, W3-1) are
added to the current version. Every other addition requires a new path.
Objects use `additionalProperties: false`, so a validator pinned to an older
copy of v1 rejects reports that carry a newer optional field; validate
against the published schema at the release you run. Unknown `reachable`,
`cvss_score`, and `cvss_version` values are omitted; a missing field means
unknown.

Validate locally:

```sh
make check-report-schema
```
