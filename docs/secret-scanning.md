# Optional offline E01 scan

Approve one standalone Git copy for content inspection.
Keep the copy on local storage without concurrent writers or nested mounts.
Disconnect the scan environment from the network.
Choose a new JSON output file in an existing private directory outside the copy.
On Windows, restrict access to that directory before running the tool.

Linux:

    python3 -I tools/secret_scan.py --repo /private/fixture --output /private/reports/e01.json

Windows:

    py -3 -I tools/secret_scan.py --repo C:\Private\fixture --output C:\Private\reports\e01.json

The built-in scanner starts no external process. It ignores Git config, hooks, filters, alternates and repository rules.
It reads candidate values in process memory. It writes no raw values, excerpts, path names, branch names or Git diagnostics.
Keep the report private. Do not send the copy, the report or scanner memory dumps to a model.

## Coverage and limits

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

## Private report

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
