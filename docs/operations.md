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
Do not use a run folder as completed evidence if `scan.json` is missing or cannot be parsed.
Exit code `2` also covers discovery gaps and incomplete baseline source evidence. Read the report when present.
`COLLECTED` means the requested checks produced evidence. It does not mean the target passed a security assessment.

The scanner reads a bounded copy of each supported Git index in a temporary directory.
It does not load target Git configuration or follow Gitfiles to another repository.
Unsupported Git index layouts, linked paths, or files above the limits leave gaps. Do not treat those gaps as a pass.
Use a stable local copy. These checks do not isolate the scanner from concurrent changes by a privileged process.

Dockerfile F06 checks each declared base image. A pinned digest is only source evidence.

See [source configuration checks](source-controls.md) for rule coverage, limits, and optional Python static analysis.

An E01 filename check is not a content or history secret scan. It must remain UNKNOWN until a trusted scanner verifies those surfaces.
The baseline warns on sensitive filenames and excludes their contents from source and configuration checks.

## Opt-in local host inventory

Get approval for the current host before you add `--host-inventory`.

Run from a trusted Witch Dog checkout with an unprivileged account.

Use this option only on a trusted operating system with local system paths.

To inventory only the current machine, use `host --output .witchdog/machine-01 --host-inventory`.
The `host` command does not discover repositories. The examples below include repository discovery.

Linux:

    python3 tools/witchdog.py scan --root .. --output .witchdog/runs --host-inventory

Windows:

    py -3 tools/witchdog.py scan --root .. --output .witchdog/runs --host-inventory

`--root` limits the repository scan. It does not select the host or change the host inventory paths.

Windows checks:

- Count visible Win32 services and running Win32 services through the local Service Control Manager.
- Count IPv4 and IPv6 TCP listeners and UDP endpoints through the local IP Helper API.
- Count visible files in the local Task Scheduler store. This check requires 64-bit Python.
- Read stored firewall enable flags for domain, private and public profiles.
- Read the Windows build, update build revision and servicing reboot marker.
- Check the current token for elevation and check for two Hyper-V registry markers.

The Windows report does not identify task actions, effective firewall rules, missing updates or guest systems.

Linux checks:

- Count visible processes and local IPv4 and IPv6 binds in the current namespaces.
- Read an allowlisted vendor ID and numeric version. Count installed records in the Debian package database.
- Report selected NGINX builds and count module files. Fingerprint the local executable at `/usr/sbin/nginx` without running it.
- Count regular files in selected systemd, cron and sudoers directories. Read the sudoers file owner and mode.
- Hash fixed SSH host public-key files into SHA-256 fingerprints. Keep these fingerprints in private storage.
- Check the Debian reboot marker, container markers and current collector privilege.

The Linux report does not establish systemd runtime state, effective sudo grants or keys served by SSH.
Other package databases, missing updates and vendor backports remain unverified.

Both collectors use local operating-system interfaces. They do not launch commands or query network targets, guests or cluster APIs.
They do not collect command lines, credentials, private keys or user SSH keys.
Reports omit raw addresses, process identifiers, service names, task names and raw key material.

Inventory has a ten-second collection budget checked between operations. A blocked operating-system call can outlast it.
Each table, directory and package scan has a limit of 10,000 rows or entries.
Network tables have a one MiB byte limit. The Debian package database and NGINX binary have an eight MiB limit each.
The Windows service buffer is 256 KiB. Task directory traversal stops beyond eight levels.
Linux file reads do not follow symbolic links. Windows task traversal skips reparse points and rejects redirected task roots.

Each check records `HOST_OBSERVED` for collected metadata or `UNKNOWN` for unavailable or incomplete evidence.
Check `host.inventory` in `scan.json` or the **Local host inventory** section in `report.md`.
The scan exit code continues to describe repository coverage. Read the inventory rows for host coverage.

Non-loopback TCP binds on ports 5173–5179 are a Vite hint. They do not identify Vite or demonstrate reachability.
An NGINX package record or executable path does not identify the active binary or loaded modules.
The deployed runtime remains `UNKNOWN`. No host inventory row carries `LIVE_VERIFIED`.

## Developer malware checks

The same scan runs developer loader checks M01–M09.

It checks selected startup scripts, editor tasks, build configs and font-like assets.

It checks exact npm package versions in local package-lock.json files.

It checks known home loader filenames but does not read their contents.

The [optional offline Git provenance check](offline-git-provenance.md) inspects selected staged blobs and cached Git tips.
It reports unreachable object metadata. It does not scan historical contents or inspect live remote branches.

These malware checks do not inspect running processes or hidden persistence.

If a machine is suspected to be infected, use [incident response](developer-incident-response.md).

Share [the scan prompt](../scan_prompt.md) with developers.

## Intelligence schedule

The feed workflow has three planned runs each day.

The planned times are 08:31, 12:31, and 20:31 in Asia/Manila.

The workflow also accepts a manual trigger.

A push to main starts the feed pipeline when a tracked intelligence source changes.

The workflow proposes a data-only pull request.
The verify job squash-merges it after all gates pass.
Gates include schema checks, the bundle signature, and quality checks.

See [intelligence operations](intelligence-operations.md) for the first-run check.

## Watch for missed runs

Use a separate CI machine to check the GitHub schedule.

    python3 tools/intel_health.py --max-age-hours 16

The combined check also flags a stale bot data PR:

    python3 tools/intel_alert.py

Configure the CI monitor to alert when either command returns code 2.
The in-repo freshness alert workflow is a second signal, not a replacement.

A missing scheduled run is a failure. Do not infer feed freshness from an old data file.

## Update Witch Dog code and intel data

Code and data update through different paths.
Never mix the two paths on an endpoint.

### Code updates stay manual

Use a reviewed release or exact commit on production hosts.

Do not run a privileged unattended task that pulls and executes new main code.

Download and test new code in a separate directory.

Move the reviewed version into the production job after approval.

### Intel data updates are automatic and verified

Endpoints receive signed intel bundles without code changes.

Linux and macOS:

    python3 tools/intel_update.py --out .witchdog/intel

Windows:

    py -3 tools/intel_update.py --out .witchdog\intel

The updater fetches fixed GitHub hosts only.
It verifies the pinned bundle public key.
It verifies every file digest in the manifest.
It refuses an issue time older than the installed bundle.
A failure keeps the previous bundle unchanged.

Schedule the updater about every six hours.
Use an unprivileged account for the scheduled job.
Randomize the start time when your scheduler supports it.
Ready wrappers are in `examples/witchdog-intel-update.*`.
The wrappers update data only. They never update code.

Scans read intel in this order:

1. The `--intel-dir PATH` value, when you supply one.
2. The `WITCHDOG_INTEL_DIR` environment value, when set.
3. The installed bundle in `.witchdog/intel`.
4. The bundled snapshot in `data/intel`.

Every report records intel status, age, and signature state.
Add `--intel-max-age-hours N` to enforce a freshness limit.
An exceeded limit adds a coverage gap and a PARTIAL result.
An invalid bundle signature always adds a coverage gap.

When you supply `--dependency-db`, the scan also correlates findings.
Correlation writes `kev-correlation.json` beside `dependencies.json`.
Matches stay `POTENTIAL` until prerequisites are verified separately.

### Endpoint heartbeat receipts

Emit one receipt after each scheduled scan:

    python3 tools/heartbeat.py emit --host-id ws-01 \
      --scan-json .witchdog/runs/scan.json --output receipts/ws-01.json

Use a pseudonymous host label. Never use a real hostname.
Receipts contain no addresses, secrets, or command lines.
Copy receipts to one private folder an operator controls.
Check the fleet from a trusted machine:

    python3 tools/heartbeat.py check --dir receipts

The check reports silent hosts and stale intel.
Default limits are 48 hours of silence and 24 hours of intel age.
Wrappers are in `examples/witchdog-heartbeat.*`.
A template workflow for a private receipts repository is in
`examples/witchdog-heartbeat-check.yml`.
Never store receipts in this public repository.

### Enrol an endpoint with a coding agent

The scan prompts already carry this sequence for agents:

1. Confirm the trusted checkout and the approved target host or VM.
2. Run `tools/intel_update.py` from the trusted checkout.
3. Run the deterministic scan on the host, VM guest, or repositories.
4. Read the intel line in the private report.
5. Emit a heartbeat receipt when fleet enrollment is configured.

Installing a scheduler is a state change.
The agent must ask the operator before it creates one.
The operator chooses the schedule account and the receipts folder.
Agents never update Witch Dog code through the intel path.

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
