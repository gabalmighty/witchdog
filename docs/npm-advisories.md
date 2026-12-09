# Reviewed npm advisories

The reviewed npm lane is separate from CISA KEV and Cloudflare Zero Wire.
A GitHub-reviewed advisory does not indicate known exploitation or client exposure.

## Look up a disclosure

```bash
python3 tools/npm_advisories.py lookup CVE-2026-140009
```

This sends the public CVE ID to the official CVE List and GitHub Advisory Database.
The result separates the CVE publication state from reviewed GitHub links.
Follow the primary vendor guidance before advising a client.
A failed lookup is `HOLD`, not proof that the record does not exist.

## Get a current watchlist snapshot

**Witch Dog | Reviewed npm Advisories** runs at 08:41, 12:41, and 20:41 Manila time.
It also supports manual dispatch on `main`.
Use the `reviewed-npm-advisories` artifact from a successful trusted run.
The summary links to advisory records. The logs record collection time and SHA-256.
The snapshot keeps advisory revisions and withdrawals separate from active matches.
A source failure fails the run. It does not publish an empty replacement artifact.

The public watchlist starts with `ws`. Add other public packages through review.
Do not put a client's package list or lockfile in this repository.
By default, all requests are unauthenticated and subject to GitHub API limits.
The collector has a page limit and fails if more pages remain.

You can collect a new snapshot locally without using Actions:

```bash
python3 tools/npm_advisories.py collect --watchlist data/intel/npm-watchlist.json --output /approved/npm-advisories.json
```

The output path must be new. The command does not overwrite existing snapshots.
Choose a watchlist of public packages that you approve for disclosure to GitHub.

## Check one approved lockfile offline

```bash
python3 tools/npm_advisories.py check-lock --snapshot /approved/npm-advisories.json --lockfile /approved/client/package-lock.json
```

On Windows, use `py -3` and local paths.
Keep the output private. It can contain client package names and dependency paths.
This mode does not contact a service, run a package manager, or inspect a deployment.

- It supports npm lockfile versions 2 and 3 within the [existing parser limits](dependency-matching.md).
- It compares stable versions to exact versions or comma-separated `<`, `<=`, `>`, and `>=` sets.
- Unsupported ranges or prereleases produce `PARTIAL`, not clearance.
- A snapshot older than 36 hours produces `STALE`. Its matches remain visible.
- Each match is `SOURCE_DECLARED`. A known chain indicates direct or transitive dependency.
- `NO_MATCHES_IN_WATCHLIST` covers only the supported records and this advisory snapshot.

For [CVE-2026-140009](https://github.com/advisories/GHSA-37g9-w4hg-h9qr), the regression checks all four listed release branches.
For example, it matches `ws` 8.22.2 and excludes 8.23.0 for this advisory.
Verify the installed or running version separately before making a deployment claim.

This workflow does not update `data/intel/latest.json`, open PRs, or send Telegram messages.
Confirm collection and local matching before adding separate watchlist notifications.

The feed collection workflow also collects this snapshot.
It commits the snapshot inside the signed intel bundle.
Endpoints receive it with `tools/intel_update.py`.
Scans report the snapshot range count in the intel section.
This separate workflow remains as a fast visibility artifact.
Neither path sends client package data anywhere.
Only the public watchlist names leave your machine.
