# Witch Dog operations

## Local scans

Clone Witch Dog beside the target repositories.

Linux:

    python3 tools/witchdog.py scan --root .. --output .witchdog/runs

Windows:

    py -3 tools/witchdog.py scan --root .. --output .witchdog/runs

Run as an unprivileged user. Keep the scan output in private storage.

The baseline scanner does not change source files or scan remote hosts.

Use a new report folder outside scanned repositories. The scanner does not overwrite a previous run.
Restrict access to the report parent before you run. On Windows, check the inherited access control list.
Use `scan.json` as the completion record. If it is missing, do not use the folder as completed evidence.
Exit code `2` also covers discovery gaps and incomplete baseline source evidence. Read the report when present.

The scanner reads a bounded copy of each supported Git index in a temporary directory.
It does not load target Git configuration or follow Gitfiles to another repository.
Unsupported Git index layouts, linked paths, or files above the limits leave gaps. Do not treat those gaps as a pass.
Use a stable local copy. These checks do not isolate the scanner from concurrent changes by a privileged process.

Dockerfile F06 checks each declared base image. A pinned digest is only source evidence.

An E01 filename check is not a content or history secret scan. It must remain UNKNOWN until a trusted scanner verifies those surfaces.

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

Use the [optional offline E01 scanner](secret-scanning.md) for approved local content inspection.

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
