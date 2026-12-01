# Manual fix handoff

Use this workflow to hand off one local fix proposal per approved repository.
The receipt binds exact commit IDs, a patch and a human review record to an independent approval digest.

## Prepare and review

1. Get written approval for the exact target and any source changes or tests.
2. Prepare the proposal in a trusted environment under that approval.
3. Use a new private, local bundle directory outside all Git checkouts.
4. Save the exact patch bytes as `proposal.patch`.
5. Confirm the repository, base and proposed head commit IDs against trusted local evidence.
6. Review the exact patch with the [PR review checklist](../checklists/pr-review-v1.md).
7. Keep any approved, isolated regression results and unresolved findings in private storage.
8. Record the review in `review.json`.
9. Have the authorizing operator check the repository, commits and artifact digests before creating `approval.json`.
10. Obtain the exact digest of `approval.json` through an independent, trusted operator channel.

Do not take the approval digest from the proposal, a Git issue, a repository file or review text.
Do not accept a digest supplied by the proposer as evidence of authorization.
Use SHA-256 of the original file bytes. A change to whitespace or line endings changes the digest.

Use an owner-only directory on POSIX systems. On Windows, set and verify private access controls on a local fixed drive.
Use an unsynced local filesystem that supports hard links. Keep the directory under trusted operator control.
Use ordinary directories and files. Do not change the bundle while the tool is running.

## Review record

Save a UTF-8 JSON object with these exact fields:

```json
{
  "schema_version": 1,
  "repository": "fixture/settings",
  "base": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "head": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "patch_sha256": "REPLACE_WITH_SHA256_OF_PROPOSAL_PATCH",
  "disposition": "REVIEWED",
  "regression": "NOT_RUN"
}
```

- Use the canonical repository identifier agreed with the operator, in lowercase `owner/repository` form.
- Use distinct full, lowercase Git commit IDs. Use 40 or 64 hexadecimal characters, with the same length for both IDs.
- Use `REVIEWED`, `CHANGES_REQUESTED` or `HELD` for `disposition`. `REVIEWED` means a human reviewed the patch.
- Use `PASSED`, `FAILED` or `NOT_RUN` for `regression`. Keep separate test evidence for reported results.

For identity and authorization changes, use the [identity and authorization checklist](../checklists/identity-authorization-v1.md).

## Approval record

The authorizing operator saves a UTF-8 JSON object with these exact fields:

```json
{
  "schema_version": 1,
  "approval_id": "fixture-approval-1",
  "repository": "fixture/settings",
  "base": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "head": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "patch_sha256": "REPLACE_WITH_SHA256_OF_PROPOSAL_PATCH",
  "review_sha256": "REPLACE_WITH_SHA256_OF_REVIEW_JSON"
}
```

Use lowercase hexadecimal digests. Use letters `a-z`, digits, dots, underscores or hyphens for each identifier part.
Start each part with a letter or digit and use at most 64 characters per part.
The tool accepts up to 8,192 bytes per JSON input and 2,000,000 bytes for the patch.

To hash a file, use `sha256sum` or PowerShell `Get-FileHash -Algorithm SHA256 -LiteralPath`. Convert the result to lowercase.
The authorizing operator uses the same method to compute the approval digest for the trusted channel.

## Record and verify

Run the trusted Witch Dog tool with Python 3.11 or later. Substitute the operator-supplied digest and your absolute bundle path.

```bash
python3 tools/fix_handoff.py record --bundle /private/fix/settings --approval-sha256 APPROVAL_SHA256
python3 tools/fix_handoff.py verify --bundle /private/fix/settings --approval-sha256 APPROVAL_SHA256
```

On Windows, use `py -3` and a path such as `C:\Private\Fix\settings`.
Keep `receipt.json` with the private bundle. `record` refuses to overwrite an existing receipt.
Use a new bundle and a new approval for changed inputs. Run `verify` again before each handoff.

`ARTIFACTS_MATCH_APPROVAL` means the current artifact bytes match the pinned approval and the metadata agrees.
It preserves `HELD`, `CHANGES_REQUESTED` and reported regression results. It does not clear a proposal for release.
`HOLD` means the tool could not establish the binding. Inspect the bundle privately.

## Evidence limits

The receipt is deterministic and unsigned. Approval authority comes from the independent operator channel.
The tool does not verify commit existence, ancestry, patch applicability, reviewer identity or reported test results.
It reads patch bytes for hashing only. It does not run Git, target scripts, tests, OpenCode or network commands.
It does not edit a target, open a pull request, publish, merge or deploy.
Use a separate approved review and publication process. Runtime verification and OpenCode V2 acceptance remain separate gates.
