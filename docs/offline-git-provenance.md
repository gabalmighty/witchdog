# Offline Git provenance

Add `--git-provenance` to the local `witchdog.py scan` command for this check.
Approve cached ref, staged blob and object metadata inspection before adding the flag.
Use a trusted Witch Dog checkout, trusted Git, and a stable local copy of the evidence.
The scanner uses the current local object store. It does not fetch any missing objects.

## Evidence

| Provenance | What the scanner checks |
|---|---|
| `WORKTREE` | Selected files on disk, including untracked editor files. |
| `INDEX` | Tracked names and selected staged editor blobs. Findings include the index stage. |
| `BRANCH_HEAD` | Non-symbolic branch tips under `refs/heads/`, including non-current branches. |
| `DETACHED_HEAD` | The current commit when `HEAD` contains a direct object ID. |
| `REMOTE_TRACKING` | Cached branch tips under `refs/remotes/`. Symbolic aliases such as `origin/HEAD` are skipped. |
| `UNREACHABLE_OBJECT` | Object type and ID, relative to locally stored refs, `HEAD`, and index roots. Reflogs are excluded. |
| `LIVE_REMOTE` | `NOT_INSPECTED`. Verification needs separate approval and a trusted source. |

Git source evidence is `SOURCE_DECLARED`. A cached tracking ref is not `REMOTE_OBSERVED`.
It can be stale or locally modified. It does not establish what the remote currently serves.
A blob found in the object store does not prove that a commit points to it.
Commit messages, authors and time zone offsets are not inspected.
An offset cannot identify the operator's host or location.

The scanner applies M02 to `.vscode/tasks.json` and `.vscode/settings.json` at tips and in the index.
It reports a path, rule, risk hint, object ID and source location. It does not emit task commands or source text.
Other M01–M09 worktree checks do not extend to Git blobs. Historical contents, tags and reflogs are outside this pattern check.
A positive M02 result needs human review. It does not establish that the task ran.

Read `developer_malware_status` before relying on the narrower worktree summary.
A cached ref candidate makes the repository `SUSPECTED` even when the worktree has no indicator.
`PARTIAL` and `UNKNOWN` record missing coverage. `TESTED` means only the listed check ran.

## Limits

- The collector uses fixed Git plumbing commands in a private temporary Git directory outside the target.
- It copies index and ref metadata. It does not install target configuration or follow its config includes.
- Git transport, lazy fetch, replacement objects, hooks, inherited Git environment settings and optional locks are disabled.
- The time budget per repository is 15 seconds, with a 3-second cap per Git command.
- The tip cap is 24 entries per namespace. Each selected blob has a 256 KiB output cap.
- Metadata traversal, index size, subprocess output and reported findings have separate caps.
- The unreachable object report lists up to 100 objects and records a gap if it is truncated.
- Gitfiles, shared metadata, object alternates, reftable and linked Git metadata are held as `UNKNOWN`.
- Missing objects leave the affected tip or index check incomplete. Shallow and partial storage leave reachability `UNKNOWN`.
- The scan is not a forensic snapshot or an operating-system sandbox. Keep the evidence copy stable during collection.

## Reproduce with synthetic data

Run from the trusted Witch Dog checkout on Windows or Linux:

```text
python3 -m unittest discover -s tests -p test_git_provenance.py -v
```

Use `py -3` if that is the installed Python launcher.
The fixture creates a benign local `HEAD` and an inert editor task in a cached tracking tip.
It verifies separate index, branch, detached tip and unreachable object evidence.

## Remaining work in issue #33

Live verification through a read-only GitHub application programming interface is outside the offline collector.
It requires independent approval and a least-privileged credential.

Phase B covers process ancestry, services, scheduled tasks, startup files, Windows Management Instrumentation and event metadata.
Linux and macOS adapters also need to cover their local service managers, cron and shell startup files.
Record endpoint results as `HOST_OBSERVED` only when telemetry supports them.
Phase B includes synthetic relaunch correlation and excludes full sensitive command lines.
Host issue #4 is a separate workstream.
