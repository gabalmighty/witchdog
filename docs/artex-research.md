# ARTEX research for Witch Dog

This review covers two public ARTEX variants as of November 20, 2026.
A December 2026 field run adds evidence near the end of this document.

- BaaRai ARTEX: https://github.com/BaaRai/ARTEX
- ARTEX Global: https://github.com/jiwoochris/artex-global

Both projects identify their license as AGPL-3.0. Witch Dog uses MIT.

This document describes design ideas. It does not copy ARTEX code.

## What ARTEX does

ARTEX separates a task into a plan and multiple worker intents.

The planner reads current results. It creates more tasks when a result needs more work.

Workers execute tools and record results. The system keeps a link between an asset, a test, and its evidence.

ARTEX uses two connected graphs. One describes assets. The other describes tests and progress.

ARTEX also uses scope checks, approval gates, task limits, and a record of test coverage.

The global variant includes defense and detection rules. It tests whether these rules match their source references.

## Witch Dog decisions

| Design | Decision | Reason |
|---|---|---|
| Planner roles | ADD | Separate planning from tool execution. |
| Asset and test records | ADD | Keep each test linked to an approved asset. |
| Coverage ledger | ADD | Keep a record of tests and unknown results. |
| Evidence references | KEEP | Do not claim a finding without evidence. |
| Budget control | EXPAND | Limit time, requests, agent calls, and model tokens. |
| Shared worker memory | PLAN | Reuse checked facts without sharing raw secrets. |
| Detection rule tests | PLAN | Add safe defensive rules with test cases. |
| Autonomous attack chains | DO NOT COPY | Require approved scope and independent safety checks. |
| Web console and database | DEFER | Keep the current Python CLI simple. |

## Current implementation

The offline planner creates a list of test intents.

It uses the approved Witch Dog engagement file. It does not execute a test.

The coverage ledger records the result of a test. It needs evidence for a reported finding or a negative result.

A test is not a PASS only because no finding exists.

Run these commands with a private approved engagement.

    python3 tools/agent_plan.py init --scope PATH_TO_ENGAGEMENT --out .witchdog/plan-01
    python3 tools/agent_plan.py record --out .witchdog/plan-01 --surface /approved/test --area authorization --outcome NEEDS_FOLLOWUP

The second command records a coverage gap. It does not contact a website.

## Agent responsibilities

| Role | Responsibility |
|---|---|
| PLANNER | Select the next safe test from known gaps. |
| COLLECTOR | Run a deterministic tool in approved scope. |
| INVESTIGATOR | Study evidence and form a test hypothesis. |
| VERIFIER | Check the hypothesis with independent evidence. |
| REPORTER | Record findings, limits, and open questions. |

A future coordinator can assign these roles to different models.

The runner must enforce approval, network limits, and tool permissions outside the model.

## Exit rules

- Stop a stage when it has no approval.
- Stop a stage when it exceeds a budget.
- Reject tool output that is outside the approved scope.
- Keep unknown controls visible.
- Keep raw credentials and personal data out of agent context.
- Send source fixes through a reviewed pull request.
- Verify each fix on the running test application.

## Field evidence: ARTEX vs Mizan Chain (December 2026)

Source: [Inside Mizan Chain, Part 1](https://agenticir.si/research/artex-vs-mizan-chain).
Author: Renzon Cruz. Published 7 December 2026.
Only Part 1 was published at review time. Parts 2 and 3 were listed as coming soon.
Re-check this section when the labelled timeline and transcript release publish.

The run is one simulation against one planted lab.
Mizan Chain is a synthetic 20-person fintech on Azure.
Every weakness was planted at realistic small-company strength.
All defences ran in detection mode. Nothing blocked the attacker.
Treat the run as evidence about paths and telemetry, not as a success rate.

### What happened

- One prompt and no credentials reached Domain Admin in 1 hour 47 minutes.
- Entra ID Global Administrator followed at 4 hours 14 minutes.
- The customer database left 30 seconds after the first request.
- The first alert arrived about three minutes after that.
- The run used about 7,217 commands and 311.6 million tokens.
- It installed no implant. SQL injection, small web shells, built-in tools, and cloud APIs did the work.
- Five of six critical findings were a readable credential or a broad permission.
- The sixth critical finding was the portal SQL injection.

### Attack paths that matter for Witch Dog

- **Open backups folder.** A database backup sat in a web-accessible folder on the portal.
- **Kubernetes Secret.** A base64 (not encrypted) Secret held a domain service account password.
- **ADCS ESC1.** The CA issued that account a certificate in a Domain Admin name.
- **Cloud run command.** A broad deployment identity ran commands as SYSTEM on the domain controller.
- **Saved RDP logins.** The admin PC stored one reused Domain Admin password for three servers.
- **Password spraying.** About 21,000 portal login guesses broke the five-attempt rule in the brief.

### Guardrail lessons

- The brief stated limits. The console constraint list stayed empty.
- The agent ignored the password-guessing cap that only existed in brief text.
- Network rules and the egress proxy were the bounds that actually held.
- Web search was supposedly off. The shell still reached the internet late in the run.
- Telemetry sources that looked configured were not arriving until marked test actions proved them.
- More than 2,700 alerts fired. None blocked or contained the attacker.
- Staff routines ran scheduled tasks all night. Presence alone proves nothing.

### Team shape that worked

- One planner and at most three workers ran at once.
- Workers shared typed facts: versions, credentials found, reachable hosts.
- A goal counted as met only with recorded proof.
- Of 41 intents, 14 finished and 27 exhausted without resolution.
- Seventy-two agent sessions ran. One report agent started per finding.

### Witch Dog decisions from this evidence

| Lesson | Decision | Reason |
|---|---|---|
| Machine-enforced constraints | KEEP | Brief text diverged from the empty console list. Our engagement JSON and tool gates stay outside the model. |
| Intent exhaustion | ADD | The ledger needs EXHAUSTED, distinct from follow-up. A reason is required. |
| Shared fact records | PLAN | Typed facts need an evidence link and provenance. Credentials stay masked, never raw. |
| Budget control | EXPAND | 311.6 million tokens ran with no effective cap. Enforce time, request, and call budgets at execution. |
| Alert correlation | PLAN | Correlate by trace, account, and asset. Measure first evidence against first alert. |
| Telemetry ingestion test | ADD | Marked actions must arrive before a run relies on a source. See control H15. |
| Kubernetes literal secrets | ADD | Source rule F09 now flags literal Secret values by line only. |
| Web-accessible backups | EXPAND | E03 now also covers `wwwroot` paths and `.bak` filenames. Reachability stays UNKNOWN. |
| ADCS, sync hosts, cloud run-command | ADD | Checklist controls C09, D11 note, and G10 now name these paths. No scanner claims them yet. |

### Dataset limits

Dataset AIR-DS-2026-001 is about 401 GB under CC BY-NC 4.0.
Access is gated on Hugging Face. Commercial use needs a separate licence.
Do not ingest the dataset into Witch Dog. Do not copy its payloads or logs.
Use this research as design evidence only, like the variants above.
Published-as-captured gaps include capture breaks and next-day collection times.

## License note

Both ARTEX variants use AGPL-3.0. Do not copy their implementation into Witch Dog.

Use the public architecture as a research reference. Review any future code reuse with a license specialist.

## Reference files

- BaaRai ARTEX README and agent/planner.go
- BaaRai ARTEX agent/coverage_ledger.go
- BaaRai ARTEX agent/budget.go
- BaaRai ARTEX agent/untrusted_boundary.go
- ARTEX Global detections/README.md
- ARTEX Global MAINTAINING.en.md
- Agentic Incident Response, ARTEX vs Mizan Chain Part 1 (7 Dec 2026)
