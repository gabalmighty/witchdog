# Witch Dog environment assessment

The generic entry point assesses one approved environment.
The agent classifies before it selects checks.
Machine type and workload role stay separate.
Each classification records evidence codes and confidence.
Evidence codes name presence only.
No environment value enters the report.

## Machine type

Machine type values are these:

- `PHYSICAL` for a physical machine.
- `VM` for a virtual machine.
- `CONTAINER` for a container.
- `WSL` for Windows Subsystem for Linux (WSL).
- `UNKNOWN` when evidence is insufficient.

Hints include dynamic machine information records.
Hints include container marker files.
Hints include editor environment presence.
Hints are evidence.
Hints are not proof.
The tool never infers guest access.
The host result never describes its guests.

## Workload role

Workload role values are these:

- `DEVELOPER` for a development workstation or development VM.
- `CI_CD` for a continuous integration runner.
- `DEPLOYMENT` for a deployed application host or service.
- `PRODUCTION` for an explicit production workload.
- `MIXED` when several strong roles are present.
- `UNKNOWN` when no strong role evidence exists.

Machine type never determines workload role.
A development VM can select pull request review.
A production VM without development signals cannot.
The production case excludes that reviewer.
Mixed and unknown roles preserve uncertainty.
Tool presence alone never sets a role.
A mixed role with a production signal warns explicitly.
Corroborate that development workflow out of band.

## Run the assessment

Name one new private output folder.
Name the exact approved local root.
Confirm authorization before execution.

```bash
python3 tools/environment.py --output .witchdog/env-01 --root ../approved-repo --authorized
```

Without `--authorized`, the tool records `HELD`.
It runs no scan in held status.
Selected capabilities show `HELD_NO_AUTHORIZATION`.
The exit code is 2 in held status.

`--root` approves a repository target only.
Add `--target host` for explicit host approval.
The tool refuses output inside any Git worktree.
The trusted checkout `.witchdog` folder is one exception.
Partial scans record `PARTIAL` status.
Partial scans also exit with code 2.

On Windows, replace `python3` with `py -3`.
Use an unprivileged account for every run.

## Capability registry

The registry uses existing Witch Dog components.
Each capability records applicable workload roles.
Each capability records required evidence and tools.
Each capability records required permissions.
Each capability records availability in this checkout.
Each capability records execution status.
Each capability records coverage limitations.
Each capability records recommended additional actions.

Sentinel is a planned capability only.
No Sentinel implementation exists in this checkout.
The registry does not install any integration.
The registry does not change any CI configuration.

Recommendations need separate approval always.
Installations always need separate approval.
Enrollment always needs separate approval.
Remote tests always need separate approval.

## Feature paths

Feature paths are relative to the approved root.
Repeat `--feature` for multiple paths.
The scanner resolves each feature to its parent repository.
Repository identity and investigation path stay separate.
Missing paths become coverage gaps.
Linked paths become coverage gaps.
Cross-device paths become coverage gaps.
Unsafe paths become coverage gaps.

Feature collection covers approved feature paths.
Shared helpers outside features need investigation evidence.
The agent follows helpers only inside approved scope.
The tool never expands scope silently.

You can also pass a feature directory as `--root`.
The scanner resolves the parent Git repository.
Collection stays limited to that feature prefix.
Linked worktrees keep an index coverage gap.

## Large repositories

Collection limits differ from presentation limits.
Each collector has its own finding budget.
One noisy collector cannot starve later detectors.
The per-repository budget bounds stored findings.
Omitted findings are counted explicitly.
Truncated collection is recorded explicitly.
Unprocessed files are recorded explicitly.

The human report groups repeated findings.
Groups show a small number of examples.
All individual entries stay in `scan.json`.
Keep `scan.json` in private storage always.

Supported tracked names reach 100,000 by default.
Larger indexes become explicit gaps.
A gap never implies complete coverage.

Use `--help` for budget options.
Budgets have hard ceilings always.
Lower budgets make truncation more likely.
Truncation blocks complete assessment status.

## Assessment integration

Derive the scanner manifest from raw artifacts.
Bind the manifest digest to the collection block.
Bind the operator revision to the manifest.
Preserve every coverage gap in the record.
Truncated inventories stay truncated in the record.

```bash
python3 tools/assessment.py --derive-manifest .witchdog/repo-01/scan.json --source-revision REVISION --out .witchdog/evidence/scan.json
```

Print a coverage profile before writing coverage:

```bash
python3 tools/assessment.py --coverage-profile --target-kind repository --workload-role developer
```

Prepare an unsigned receipt draft for the operator:

```bash
python3 tools/assessment.py --assessment .witchdog/assessment.json --evidence-root .witchdog/evidence --prepare-receipt --out .witchdog/receipt-draft.json
```

The draft decision is `DRAFT_NOT_ATTESTED`.
The operator completes the draft outside agent control.
Only the operator sets `ATTESTED` in that channel.
The validator still checks every bound digest.
Record `workload_role` in the collection block.
A recorded role binds the required_control_ids profile.
Mixed and unknown roles block complete status.
The attestor verifies manifest derivation from raw artifacts.
The validator checks manifest internal consistency.
Authenticated receipts are WDG-INV-03 work.
A matching receipt file does not prove operator identity.

Source conclusions need source evidence.
Confirmed findings need test or runtime evidence.
Runtime controls block `COMPLETE` without runtime evidence.
That block does not invalidate source conclusions.

## Limits

A clean subset does not prove a clean host.
A source fix does not prove a deployed fix.
A raw scanner report is not an assessment.
Live-agent qualification stays `UNKNOWN` separately.
Deterministic tests do not fill that gap.
