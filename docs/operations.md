# Witch Dog operations

## Local scans

Clone Witch Dog beside the target repositories.

Linux:

    python3 tools/witchdog.py scan --root .. --output .witchdog/runs

Windows:

    py -3 tools/witchdog.py scan --root .. --output .witchdog/runs

Run as an unprivileged user. Keep the scan output in private storage.

The baseline scanner does not change source files or scan remote hosts.

Dockerfile F06 checks each declared base image. A pinned digest is only source evidence.

The baseline E01 check examines Git filenames only. It does not check secret values or commit contents.

## Optional offline E01 scan

Approve one standalone Git copy for content inspection. Keep the copy on local storage without concurrent writers or nested mounts.
Disconnect the scan environment from the network.
Choose a new JSON output file in an existing private directory outside the copy.

Linux:

    python3 -I tools/secret_scan.py --repo /private/fixture --output /private/reports/e01.json

Windows:

    py -3 -I tools/secret_scan.py --repo C:\Private\fixture --output C:\Private\reports\e01.json

The built-in scanner starts no external process. It ignores Git config, hooks, filters, alternates and repository rules.
It reads candidate values in process memory. It writes no raw values, excerpts, path names, branch names or Git diagnostics.
Keep the report private. Do not send the copy, the report or scanner memory dumps to a model.

### Coverage and limits

| Scope | Local evidence |
|---|---|
| `worktree` | Regular files at portable tracked paths from a SHA-1 Git index, version 2. |
| `index` | Staged regular-file blobs from that index, including readable conflict stages. |
| `branch_heads` | Regular-file snapshots at local branch heads from loose refs and `packed-refs`. |
| `history` | Regular-file snapshots at commits reachable from those heads, including merge parents. |
| `dangling_objects`, `ci_artifacts` | `NOT_INSPECTED`. |

The scan supports loose SHA-1 objects. Packed objects, missing loose objects and shallow history cause coverage gaps.
The scanner does not support reftable refs.
Linked Git worktrees, nonlocal Windows drives, symbolic links, reparse points and hardlinked files are unsupported.
Untracked files, nonlocal refs, tags, detached heads, reflogs, submodules and Git LFS payloads are outside the scan.
The engine checks a small set of literal credential patterns. It does not validate credentials or inspect deployed systems.

One run has a 15-second deadline checked between operations, a 64 MiB input budget and a 40,000-entry budget.
The input budget includes compressed and expanded object data. Each file or expanded object has a 1 MiB limit.
The report contains at most 100 findings. A limit that stops coverage produces `PARTIAL`.
The deadline cannot interrupt a blocked file operation.

### Private report

The JSON report identifies control `E01`, evidence class `SOURCE_SECRET_SCAN`, engine version and limits.
Each scope has a status, file count, findings and coverage gaps.
A finding contains `rule_id`, opaque `path_id`, `commit`, one-based `line` and `fingerprint`.
The commit is null for worktree and index evidence. Line numbers count LF line breaks.
The path ID and match fingerprint use a temporary keyed hash. IDs can correlate findings within one run only.
The scanner creates the output exclusively and prints only a summary status.

`NO_MATCHES` means the built-in rules did not match in that scope. It is not an E01 pass.
`PARTIAL` marks skipped inputs or limits. `UNKNOWN` marks unavailable evidence.
The overall status is `FAIL` for matches with complete coverage of the four supported scopes.
Matches are candidates. They do not prove that a credential is valid.
If coverage is incomplete, review findings even when the overall status is `PARTIAL`.
The command returns `1` for `FAIL` and `2` for `UNKNOWN`, `PARTIAL`, or a report failure.

A pinned third-party scanner and full Git format support remain pending.

## Developer malware checks

The same scan runs developer loader checks M01–M09.

It checks selected startup scripts, editor tasks, build configs and font-like assets.

It checks exact npm package versions in local package-lock.json files.

It checks known home loader filenames but does not read their contents.

Remote Git branches, historical objects, running processes and persistence remain NOT_INSPECTED.

If a machine is suspected to be infected, use [incident response](developer-incident-response.md).

Share [the scan prompt](../scan_prompt.md) with developers.

## Intelligence schedule

The GitHub workflow uses two UTC cron events each day.

The planned times are 08:31 and 20:31 in Asia/Manila.

The workflow also accepts a manual trigger.

A push to main starts the feed pipeline when a tracked intelligence source changes.

The workflow proposes a data-only pull request. It does not merge the request.

See [intelligence operations](intelligence-operations.md) for the first-run check.

## Watch for missed runs

Use a separate CI machine to check the GitHub schedule.

    python3 tools/intel_health.py --max-age-hours 16

Configure the CI monitor to alert when the command returns code 2.

A missing scheduled run is a failure. Do not infer feed freshness from an old data file.

## Update Witch Dog

Use a reviewed release or exact commit on production hosts.

Do not run a privileged unattended task that pulls and executes new main code.

Download and test new code in a separate directory.

Move the reviewed version into the production job after approval.

## Protect CI

Do not combine a GitHub write token with untrusted PR execution.

Run source review, CI tests, and comment publication in separate stages.

Keep secrets away from the model worker.

Use read-only Git access for source inspection.

## CISA KEV fallback

The collector reads the official CISA feed first.

If the primary request fails, it can use CISA's public GitHub data mirror.

Both sources have exact allowed URLs.

An invalid feed holds the run. Witch Dog keeps the last known-good data file.

## Checks before rollout

- Test an offline VM and a Windows laptop.
- Test a folder with several Git repositories.
- Test invalid RSS and CISA JSON fixtures.
- Test missing access and stale evidence.
- Test the workflow on a public data-only change.
- Verify that no client data appears in the public repository.
