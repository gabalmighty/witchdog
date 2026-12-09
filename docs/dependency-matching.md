# Offline dependency matching

Witch Dog compares resolved versions from supported lockfiles with a reviewed local advisory snapshot.
This check covers the source portion of controls B02 and B08.
Each match is `SOURCE_DECLARED`. The running artifact, backports, and vulnerability prerequisites remain unverified.

For reviewed GitHub npm ranges, use the separate [npm advisory matcher](npm-advisories.md).
The instructions below apply to the original exact-version snapshot format.

When you supply `--dependency-db`, the scan also correlates findings with CISA KEV.
Correlation uses the signed intel bundle by default.
It writes `kev-correlation.json` beside `dependencies.json`.
Matches stay `POTENTIAL`. Verify prerequisites separately under B03.
The signed bundle also carries the reviewed npm snapshot from CI.
Endpoints receive that snapshot through `tools/intel_update.py`.

## Run the matcher

Supply a reviewed local snapshot with `--dependency-db`.
Keep the output in an approved private folder.

```bash
python3 tools/witchdog.py scan --root /approved/workspace --output .witchdog/runs --dependency-db /approved/package-advisories.json
```

On Windows, use `py -3` and local Windows paths.
The matcher uses only the standard library and requires Python 3.11 or later.
It does not start a package manager or resolve dependencies.
It does not fetch a database, read remote references, or execute lockfile content.

It reads working copies of recognized files named in the Git index.
Untracked files, staged blob contents, other branches, and Git history are outside this check.
Use a stable local checkout and a local database path.
The check skips linked files and linked directories inside the target repository.

## Coverage

| File | Supported records | Limits |
| --- | --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | npm lockfile versions 2 and 3 with registry package records | Uses root and package edges, including dev, optional, and peer declarations. Keeps one shortest chain per reachable installation location. Reports unreachable instances by lock record. Skips workspace links, aliases, other source types, and version 1. |
| `pnpm-lock.yaml` | Version 9 simple `packages` entries with an inline integrity-only resolution | Keeps package lines. Does not trace imports or peer-specific snapshots. Other versions, YAML syntax outside this subset, and alternate source records are unsupported. |
| `yarn.lock` | Classic v1 selectors with exact versions and recognized public npm or Yarn tarball references | Keeps package lines. Does not trace the graph. Berry and alternate sources are unsupported. |
| `requirements.txt` | Standalone `name==version` pins | Does not infer the package index or graph. Other filenames, unpinned requirements, extras, markers, hash arguments, includes, options, and continuations are unsupported. |
| `poetry.lock`, `uv.lock` | Poetry 2.0 and 2.1 lock formats with implicit PyPI sources; uv version 1 with explicit PyPI registry records | Keeps package record numbers. Does not select a root or resolve markers or edges. Alternate sources are unsupported. |
| `go.sum` | Exact module versions with module archive checksums | Keeps checksum lines. Ignores `/go.mod`-only hashes. The file can include historical versions; the selected build list and graph are unknown. |

The matcher does not evaluate affected-version ranges.
It compares exact version strings, including pre-release and build suffixes.
It normalizes Python package names by replacing runs of `-`, `_`, and `.` with `-`, then lowercasing them.
It does not normalize Python version spellings and skips local Python versions.
Package provenance and file hashes are not verified by the matcher.
Container images and other lockfile ecosystems are outside this check.

Limits are 2 MiB per input, 10,000 records per lockfile or affected versions per snapshot, and 16 dependency hops.
A scan reads up to 16 lockfiles per repository and 128 total. It emits up to 1,000 findings.
The report records input and output limits when they reduce coverage.

## Snapshot format

The current `data/intel/latest.json` feed does not contain ecosystem package identifiers and affected version lists.
Supply a separate snapshot with reviewed package data in this format:

```json
{
  "schema_version": 1,
  "database_version": "synthetic-test-1",
  "published": "2026-11-20",
  "advisories": [
    {
      "advisory_id": "WDG-TEST-NPM",
      "aliases": ["CVE-2099-9999999"],
      "ecosystem": "npm",
      "package": "witchdog-test-npm",
      "affected_versions": ["1.2.3"],
      "fixed_version": "1.2.4"
    }
  ]
}
```

Use ecosystem `npm`, `PyPI`, or `Go`. Give each record at least one explicit affected version.
The optional `aliases` list contains only Common Vulnerabilities and Exposures (CVE) IDs.
The optional `fixed_version` records the snapshot's listed fix. It does not define a range.
The exact-version fixtures are synthetic. The npm workflow publishes a separate range-based artifact.

The report records the matcher version, database version, publication date, age in UTC days, and snapshot SHA-256.
Dates in the future and malformed snapshots yield `UNKNOWN`. A database more than 30 days old is `STALE`.

## Report contract

Each scan writes `dependencies.json` beside `scan.json`.
Read `schema_version` (`1`), `status`, and `findings` at the report root.
The scan exit code retains its baseline meaning. Read the dependency report to determine matching coverage.

Each finding includes `advisory_id`, optional CVE `aliases`, `package`, `version`, `ecosystem`, and `dependency_path`.
It also includes `evidence_class` (`SOURCE_DECLARED`), `repo`, `lockfile`, `lockfile_locator`, `path_kind`, and nullable `fixed_version`.
`dependency_path` is an array of strings starting with the repository-relative lockfile path.
For `dependency_chain`, the remaining strings give the chain from the root to the matched package.
For `lock_record`, the remaining string locates the record. It gives no direct or transitive classification.

| Status | Meaning |
| --- | --- |
| `UNKNOWN` | No supported comparison ran. Check the snapshot, matcher, index, and lockfile coverage. |
| `STALE` | At least one comparison ran with an old snapshot. Matches and limitations remain in the report. |
| `PARTIAL` | A comparison ran, but coverage is incomplete. |
| `MATCHES` | One or more examined records matched the supplied current snapshot within the supported scope. |
| `NO_MATCHES` | No examined records matched the supplied current snapshot within the supported scope. |

Per-file `coverage_gaps` record unsupported data and missing graph evidence.
No status verifies a running artifact.

## Test data

The regression tests use a bundled synthetic snapshot.
They cover direct, nested, and hoisted matches, plus patched, pre-release, missing, and malformed inputs.
They also check scope and report limits.
The existing Windows and Ubuntu quality jobs discover these tests automatically.
