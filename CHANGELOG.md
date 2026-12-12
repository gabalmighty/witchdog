# Witch Dog changelog

## Unreleased

### Added

- Investigation modes: BASELINE, INVESTIGATE, DEEP_AUDIT, VERIFIED_RETEST.
- Assessment schema v1 and validator in `tools/assessment.py`.
- Synthetic investigator fixtures for auth, workflow, and privacy checks.
- Assessment schema v2 with severity, verification levels, and regression criteria.
- Scanner candidate binding and required coverage profiles in each record.
- Separate operator receipt for attested qualification of complete records.
- Executed synthetic test receipts replace hand-written test notes.
- Environment-aware entry in `tools/environment.py`.
  It classifies machine type and workload role separately.
  It selects capabilities from a compact registry.
- Explicit host inventory opt-in and deferred runtime evidence
  recommendations for deployment and production roles.
- Per-collector finding budgets replace the shared finding limit.
  Omitted and truncated findings are counted explicitly.
- Feature-path scoping resolves paths to parent Git repositories.
- Assessment coverage profiles, manifest derivation, and receipt drafts.

### Fixed

- Environment routing separates minimal preview from approved collection.
  Repository targets never substitute a host scan.
- Evidence reading now uses the scan boundary with ancestor link checks.
- EPSS errors now name the URL error reason type.
- Auto-merge pushes now trigger follow-up workflows.

## 0.5.0 — 2026-12-10

Signed intel freshness release.
Code stays pinned by reviewers.
Intel data updates automatically after verification.

### Added

- Signed intel bundle with a pinned Ed25519 public key.
- Endpoint updater for workstations and VM guests.
- Intel status and age in every scan report.
- Automatic KEV correlation for dependency scans.
- EPSS enrichment for KEV entries.
- Freshness alert for stale schedules and waiting data PRs.
- OSV malicious-package candidate collection for human review.
- Fleet heartbeat receipts and checks.
- Scheduler examples for intel updates and heartbeats.

### Changed

- Data PRs merge only after signature and quality gates pass.
- The npm advisory snapshot travels inside the signed bundle.
- Agent prompts now enrol endpoints for intel updates.

### Fixed

- Bundle verification works on CRLF working trees.
- EPSS failures no longer block bundle publication.
- Auto-merges use the PAT so follow-up workflows still run.

Older releases predate this changelog.
Use Git history for exact commits before 0.5.0.
