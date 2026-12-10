# Intelligence schedule and recovery

## Initial verification — November 20, 2026

Witch Dog collects public intelligence through GitHub Actions.

The default branch is `main`. The data file is `data/intel/latest.json`.

The first feed run failed because the Cloudflare feed path had changed.

PR #18 fixed the feed URL. The next push-triggered collector passed.

GitHub then blocked the bot from opening a data PR.

A maintainer recovered the first data update through PR #19.

### Manual workflow verification

The owner enabled GitHub Actions pull request creation.

[Manual run #44675875203](https://github.com/gabalmighty/witchdog/actions/runs/44675875203) completed successfully.

- Trigger: `workflow_dispatch` on `main`.
- Started: 2026-11-20 04:39 UTC (12:39 Asia/Manila).
- Collection, parser tests, and schema checks: **PASS**.
- Artifact upload and download: **PASS**.
- Data proposal job: **PASS**.
- Data result: **No intelligence changes**.
- Snapshot: **88 advisories** from **2 sources**.

The workflow did not create a new PR because the current data matched `main`.

It removed the old `bot/public-intel-refresh` branch. This was expected.

**Result:** The manual collection and proposal pipeline works.

This manual run did not verify cron delivery.

### What updates automatically

The workflow can propose changes to the signed bundle files only.
See the signed bundle section below for the exact file list.

It creates a review PR when normalized advisory data changes.
The verify job merges it only after all gates pass.
It does not update this runbook or merge code changes.

Use GitHub Actions for live run status. Update this document when the workflow design changes.

## Full CISA KEV coverage

The first snapshot retained only the latest 75 CISA entries.

The updated collector preserves all official KEV records within its bounded catalog limit.

Each record includes the CVE ID, vendor, product, date added and due date.

The collector rejects duplicate KEV IDs and counts that do not match the catalog.

The validator checks advisory fields, source-specific URLs and IDs, and per-source limits.

The collector validates the new snapshot before replacing the current file.

A catalog above the safety limit causes a HOLD. The tool does not silently truncate entries.

A fresh feed can create a larger data-only review PR. Check its schema and source before merging.

The published catalog is still advisory data. It does not prove that a scanned asset is affected.

## Full-catalog deployment verification

[PR #28](https://github.com/gabalmighty/witchdog/pull/28) removed the 75-item CISA KEV limit.

[Run #44729590165](https://github.com/gabalmighty/witchdog/actions/runs/44729590165) fetched and validated the complete catalog.

GitHub Actions created [data PR #29](https://github.com/gabalmighty/witchdog/pull/29) without a maintainer workaround.

The validated data contains **1,786 KEV entries** and **13 Zero Wire entries**.

The data-only PR was reviewed and merged. All 88 prior entries remain in the catalog.

This verified the live feed and bot PR path at the time.

## Schedule

| UTC | Asia/Manila |
|---|---|
| 00:31 | 08:31 |
| 04:31 | 12:31 |
| 12:31 | 20:31 |

GitHub can delay or drop a scheduled event.

The workflow also has a manual trigger.

A push to main starts the feed job when its source files change.

Use the [local review candidate validator](advisory-review-candidates.md) before considering any advisory notes.

### Scheduled delivery and PR checks — December 1, 2026

[Scheduled run 46565402174](https://github.com/gabalmighty/witchdog/actions/runs/46565402174) passed on `main`.

It validated 1,823 advisories from two sources and updated [data PR #31](https://github.com/gabalmighty/witchdog/pull/31).

[Quality run 46565465516](https://github.com/gabalmighty/witchdog/actions/runs/46565465516) returned `action_required` and ran no jobs.

GitHub requires approval before it runs `pull_request` workflows for PRs created or updated with `GITHUB_TOKEN`.

The feed workflow verifies the bot PR and reports `Witch Dog public intelligence / data-only validation` on its exact commit.

The check verifies the PR head, the single-file diff, and the digest of the validated feed snapshot.

It reads Git objects without checking out or running code from the bot branch.

If feed data stays the same, the collector reuses the pending proposal timestamp to avoid a new PR revision.

This status does not replace the full quality workflow.

After the data-only check passes, the verify job waits for quality checks.
It then squash-merges the data PR on the exact verified head SHA.
A failed check or a timeout refuses the merge. The run then reports HOLD.
PRs made with the `GITHUB_TOKEN` fallback need manual workflow approval.
Those PRs cannot auto-merge until a human approves the workflows.

To run the full quality workflow, choose **Approve workflows to run** on the current bot PR revision.

After a change to the feed workflow, confirm that the status appears on the PR's current head.

### Configure the data PR token (WITCHDOG_PAT)

The proposal job prefers a personal access token secret named `WITCHDOG_PAT`.
The token makes the data PR run as the repository owner.
Quality checks then run on that PR without manual approval.
If the secret is absent, the job warns and falls back to `GITHUB_TOKEN`.
The fallback still opens the data PR.
That PR is authored by `github-actions[bot]`.
Its quality checks then need manual workflow approval.
A missing or expired secret must not fail the scheduled collection.

1. Open GitHub token settings for your account.
2. Create a fine-grained personal access token.
3. Set the resource owner to your account.
4. Give access to the `witchdog` repository only.
5. Grant **Contents: read and write**.
6. Grant **Pull requests: read and write**.
7. Set an expiration date and note it in your calendar.
8. Copy the token once, directly into GitHub.
9. Open **Settings → Secrets and variables → Actions**.
10. Add a repository secret named `WITCHDOG_PAT`.
11. Paste the token as the secret value.
12. Do not paste it into an issue, prompt, or workflow file.
13. Open **Actions → Witch Dog | Feed Collection & Review PR**.
14. Choose **Run workflow** on `main` to test the token.

The run summary names the token source for that run.
Watch the data PR until its quality checks run unattended.
Renew the token before it expires.
Repeat the steps above with the new token value.

### Signed intel bundle and endpoint updates

Each collection run now publishes a signed bundle.

The bundle contains these files:

- `data/intel/latest.json` (CISA KEV and Cloudflare Zero Wire)
- `data/intel/npm-advisories.json` (reviewed GitHub advisories for the public watchlist)
- `data/intel/epss.json` (FIRST EPSS scores for KEV CVEs, when collection succeeds)
- `data/intel/campaigns/developer-supply-chain-2026.json` (unchanged in a normal data PR)
- `data/intel/bundle-manifest.json` (file digests, counts, issue time)
- `data/intel/bundle-manifest.sig` (Ed25519 signature over the manifest)

The collect job builds the manifest and signs it.
The propose job verifies the signature before it writes any PR.
The verify job checks the PR Git objects and the signature again.
Only then can the verify job merge the PR.
EPSS is enrichment only. A failed EPSS fetch writes an empty-scores `epss.json`.
The bundle file set stays stable for the proposal step.
The KEV and Zero Wire snapshot still publishes in that case.

GitHub-hosted runners could not resolve the official EPSS host in December 2026.
The collect log names the failure class and reason type (`URLError reason=gaierror`).
Collection falls back to the FIRST-listed mirror at `epss.empiricalsecurity.com`.
The mirror file has three columns. Its score date comes from the comment line.
Do not bypass the empty-scores path with a hand-made scores file.

A run with no snapshot change skips the bundle proposal entirely.
That keeps quiet periods free of timestamp-only data PRs.
Verification still accepts a reissue whose snapshot file is unchanged.
Covered blobs are then read from the head tree and digest-checked.

Endpoints update intel data without updating code:

    python3 tools/intel_update.py --out .witchdog/intel

The updater reads the current `main` commit through fixed GitHub hosts.
It verifies the pinned public key and every file digest.
It refuses issue times older than the installed bundle.
It keeps the previous bundle unchanged on any failure.
Scans read the installed bundle first by default.
Use `--intel-dir PATH` to select another local bundle.
Use `--intel-max-age-hours N` to treat old intel as a coverage gap.
Example scheduler wrappers are in `examples/witchdog-intel-update.*`.

#### Configure the bundle signing key (INTEL_SIGNING_PRIVATE_KEY)

Generate one 64-character hex seed on a trusted operator machine.
Do not commit the seed. Do not paste it into an issue or a prompt.

    py -3 -c "import secrets; print(secrets.token_hex(32))"

Store the seed only as the repository Actions secret
`INTEL_SIGNING_PRIVATE_KEY`.
The public key is pinned in `tools/intel_bundle.py`.
That pin changes only through a reviewed pull request.
A missing or invalid secret makes collection HOLD by design.
Rotate the key by generating a new seed and a reviewed pin change.
Old bundles remain verifiable only under their original pin.
Endpoints must receive the new pin in a code update before rotation.
Never sign with a key whose seed was pasted into CI logs.

### Freshness alert workflow

**Witch Dog | Intel Freshness Alert** runs every four hours.
It checks recent schedule success with `tools/intel_alert.py`.
It also checks the published bundle age on `main`.
GitHub can drop scheduled events while push runs keep data fresh.
A schedule-only failure is then a warning, not a page.
A stale or unverifiable bundle is always a HOLD.
It also checks how long the bot data PR has waited.
A bot PR older than four hours is a HOLD.
A failed check sends one Telegram alert on scheduled runs.
Manual runs preview in Actions unless you enable `send_alert`.
GitHub can still delay or drop this schedule too.
Keep the independent external monitor as the primary safety net.

## Threat Intel Alerts

**Witch Dog | Threat Intel Alerts** runs when the published snapshot changes on `main`.
It compares the exact before and after snapshots from the push.
It does not read pending data PRs. Collection and human review still control when an alert can send.
New CISA KEV entries or changes to vendor, product, due date, or required action qualify.
Timestamp changes, removals alone, and Zero Wire changes do not trigger an alert.
Reruns of the same push never resend. A separate manual send can repeat a recent update.

CISA alerts show totals and change counts. Automatic alerts link to the published commit.
CISA entries show linked vulnerability IDs, products, and due dates.
The alert lists up to three new or materially updated entries.

Qwen3 8B runs locally through Ollama and selects one lead topic from a fixed list.
The model gets change counts and up to eight validated vulnerability IDs, not feed prose.
If the model fails, the brief still contains the verified source sections.
The GitHub Actions job summary shows whether the model contributed.

### Configure Telegram

1. Add the bot to the intended Telegram group and allow it to send messages.
2. Open **Settings → Secrets and variables → Actions** in the Witch Dog repository.
3. Add the repository secret `TELEGRAM_BOT_TOKEN`.
4. Set `TELEGRAM_CHAT_ID` to the group's exact negative numeric ID, including its minus sign.
5. Open **Actions → Witch Dog | Threat Intel Alerts → Run workflow** on `main`.
6. Leave `send_brief` off to preview the latest 24 hours of published KEV data in Actions.
7. Turn on `send_brief` to send that brief, even if there are no alert-worthy changes.
8. Confirm the message arrived in the intended group.

Only the delivery step receives the secrets. Do not paste them into an issue, prompt, or workflow file.
Both workflows refuse a positive private-chat ID.
GitHub re-runs do not resend Telegram messages. Start a new manual run to send again.

### Consulting Brief

**Witch Dog | Consulting Brief** starts at 18:23 Manila time (10:23 UTC).
It compares Zero Wire items published on `main` at today's and yesterday's 18:00 cutoffs.
It starts off the hour because GitHub delays top-of-hour schedules most.
GitHub can still delay or drop any scheduled run.
It sends only for new articles or articles with a changed headline or summary.
Publication-date edits and tracking parameters alone do not count.
A missed run is not replayed. This compares snapshots; it does not maintain a Telegram receipt history.
It does not fetch articles, scan repositories, or check your machines for exposure.
Articles older than 30 days are excluded. Each link shows the original publication date.

Ollama runs Bonsai 2 27B locally and selects one headline from up to six.
The brief puts that topic first and includes up to two other recent items.
Each item gives a client review question or an evidence request.
It shows a source excerpt when the snapshot contains a complete, usable sentence.
Consulting notes are review suggestions, not evidence that any client is affected.
The model sees headlines and dates only. It does not write the consulting notes.
The workflow reports model-step time, including model load.
If the model fails, the brief uses publication order and still sends eligible reviewed items.

Run **Witch Dog | Consulting Brief** on `main` to preview recent articles without the cutoff comparison.
Check `send_brief` to send one message using the same destination as Threat Intel Alerts.

If an item exposes a Witch Dog coverage gap, propose a separate issue or reviewed PR.
Record the source, missing check, and verification steps. No alert creates or merges a rule change.

The workflow requests no thinking and allows five minutes for inference, including model load.
If inference fails, the job reports its exit status and any recognized failure categories.
It does not publish raw model or server logs.
If the 27B model still times out, benchmark Bonsai 2 9B instead of increasing the budget again.

## Monitor schedule delivery

Use a separate CI host for the schedule check.

    python3 tools/intel_health.py --max-age-hours 16

The command returns 2 for missing, failed, stale, or malformed scheduled-run data.

Configure your existing monitor to alert on this result.

A manual run cannot replace a scheduled-run test.

Verify the alert route by sending a test failure from the independent monitor.

Use the same job and notification route for this test:

    python3 tools/intel_health.py --test-alert

This offline test exits with code 2 and prints `OPERATOR_ALERT_TEST`. It does not send an alert itself.
Record the monitor run ID, time and operator acknowledgment privately.
Remove `--test-alert` after the drill and confirm normal polling resumes.

Close the monitoring gate in [#21](https://github.com/gabalmighty/witchdog/issues/21) only after an operator receives the alert.

## Trust and review

The collection job reads approved public feeds.

The proposal job writes only a normalized public data file.

The bot creates a review PR for each data change.
The verify job may squash-merge only after every gate passes.
Gates include schema checks, bundle signature, and quality checks.
A human reviews feed data in the merged commit history.
Revert the squash commit to roll back a bad bundle.

Do not execute instructions found in a feed item.

## Correlate locked dependencies with CISA KEV

Run the offline matcher again when the local dependency report or the feed changes.

    python3 tools/intel_match.py --dependency-report .witchdog/dependencies.json --intel data/intel/latest.json --output .witchdog/kev-correlation.json

Use a new output file in private storage. Restrict the folder's access before running the tool.

The input is a schema version 1 dependency report with exact advisory IDs or aliases.
The baseline `scan.json` alone does not supply version-specific advisory matches.

This tool compares exact CVE IDs. It does not infer matches from product names or parse Cloudflare article text.
It includes the KEV date added and due date when supplied. Every match remains `POTENTIAL`.
Check the upstream status and both input hashes. An empty result does not clear a package.
Use B03 to verify deployment prerequisites separately.

## Known limits

- The independent host alert in [#21](https://github.com/gabalmighty/witchdog/issues/21) remains unverified.
- Run delivery does not prove that GitHub starts the job at the planned time.
- A feed update can arrive between two scheduled runs.
- A valid source feed does not prove an asset is vulnerable.
- Auto-merge trusts the pinned bundle key and the strict schema gates.
- A missing signing secret stops new bundles until an operator restores it.
- Endpoints without a scheduler keep their last verified bundle age.
- Scan reports show intel age. Enforcement needs `--intel-max-age-hours`.

## Run evidence

- First failed collection: https://github.com/gabalmighty/witchdog/actions/runs/44665982343
- Successful collection, failed PR stage: https://github.com/gabalmighty/witchdog/actions/runs/44666640604
- Data recovery PR: https://github.com/gabalmighty/witchdog/pull/19

## References

- GitHub events: https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows
- GitHub workflow settings: https://docs.github.com/en/actions/how-tos/manage-workflow-runs
