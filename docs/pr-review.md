# Witch Dog — Agentic PR Review for GitHub Actions and Local CI

Witch Dog has two review adapters. One is a GitHub Action. The other is a Python CLI for local CI hosts. Both use the same security rules. This is a PR change review, not a full VAPT or runtime audit.

## 1. Fastest GitHub adoption

Inside the target repository create .github/workflows/witchdog-review.yml using the sample at examples/witchdog-github-review.yml. It contains a single reusable Action reference:

    uses: gabalmighty/witchdog@f4dff91185e3e04eb79c693769e5f20f13bcf2f6

The sample pins a reviewed 40-character commit SHA. Keep executable code pinned to an approved Witch Dog release/commit; update that pin only through a reviewed PR. Newer checklist data can continue to refresh from the latest audited main revision without updating scripts.

The sample uses `pull_request` for `opened`, `synchronize`, `reopened`, and `ready_for_review` events.
The job runs only for branches in the same repository.
The sample starts with `contents: read` and disables AI and comment publication.
To enable publication, add `pull-requests: write` to the workflow permissions and set `publish-comment: 'true'`.
The publisher uses the workflow's GitHub token.
Do not use `pull_request_target` with an untrusted checkout.
Use a manual review or a separate secretless workflow for fork PRs.

For public code, and with accepted provider data terms, set enable-ai: 'true' and approve-code-sharing: 'true'. Choose a currently available free model with opencode models. No provider API key is required when that model is available without authentication. The model in the sample is only a starting selection: free catalogs and quotas change. If the model requires a key, create WITCHDOG_PROVIDER_KEY under repository Settings > Secrets and variables > Actions and pass it via the Action input. Never commit secrets to workflow YAML.

For private or sensitive client code, default to deterministic-only review (enable-ai: 'false'). Enable AI only after approval of the provider/model retention and geography; consider a client-hosted model. The Action never prints the API key and never sends the GitHub write token to OpenCode.

GitHub-hosted Actions are generally free for public repositories within service limits; private repositories have included monthly usage and can incur costs. GitHub self-hosted runner usage is free but consumes your own hardware. The independent local CLI below avoids hosted Actions entirely.

## 2. Local VM/NUC reviewer: same engine

Prerequisites: Python 3.11+, Git CLI, a trusted pinned Witch Dog checkout and a temporary restricted Git checkout of the target PR SHA. OpenCode v2 CLI is optional.

The CI orchestrator must fetch base and head SHAs and check out exact HEAD. Do not run npm install, dotnet build, Git hooks, postinstall scripts or arbitrary target code in the secret-bearing reviewer account. Run product tests in a separate sandboxed build job. Use a dedicated OS identity without root, production SSH credentials or Docker socket access.

### CLI

    python3 /path/witchdog/tools/pr_policy.py --out /private/job/policy --bundled /path/witchdog --ref main
    python3 /path/witchdog/tools/pr_review.py inspect --repo /private/job/target --base BASE_40_HEX_SHA --head HEAD_40_HEX_SHA --out /private/job/review --kit /private/job/policy
    python3 /path/witchdog/tools/pr_review.py validate --out /private/job/review

For an approved model/provider:

    python3 /path/witchdog/tools/pr_review.py ai --out /private/job/review --model opencode-go/hy4-flash-free --provider opencode-go --allow-code-to-model

Supply optional provider credentials via process environment WITCHDOG_PROVIDER_KEY sourced from OS secret storage, never from a prompt or checked-in file. The key is mapped to the provider variable inside the OpenCode process. GitHub write credentials are not passed to the AI process.

The convenience scripts examples/witchdog-local.sh and examples/witchdog-local.ps1 use environment variables for model, mode, paths and output. They do not install background services or schedule tasks. Your existing CI/cron runner can invoke them.

For optional PR comment publication, run `tools/pr_publish.py` in a separate process with a scoped `GITHUB_TOKEN`.
Supply the repository, PR number, expected head SHA, and report directory.
The publisher checks the PR state and report's base and head SHAs again before writing.
It rejects GitHub API redirects and updates only a marked comment from the GitHub Actions bot.
A local personal access token may create a new comment because the publisher cannot identify its previous comments as bot comments.

## 3. Execution architecture

    GitHub PR event OR local CI poll
               |
        Exact base/head commit
               |
        Trusted Witch Dog CLI
               |
      Bounded Git diff and patterns
               |
        Versioned checklist DATA
               |
         Sanitized context packet
               |
      Optional read-only OpenCode
         (no shell/edit/web tools)
               |
      Deterministic + AI suggestions
               |
           Private report
               |
      Separate PR comment publisher

The reviewer never executes PR code. The model runs in a separate temporary folder with a deny-all OpenCode permissions policy. Untrusted PR comments and source data cannot grant tools. Provider models receive bounded sanitized diff context only after explicit approval. Regex redaction is imperfect: do not share sensitive client code with an unapproved online model.

## 4. Keep checklists current without unreviewed code execution

If either path of a detected rename is sensitive, the context packet omits that patch's contents.
Use private storage for all review artifacts. Do not edit the packet or review to reuse an old inspection.
The tools compare file digests before model review and comment publication. These digests do not authenticate the author.

tools/pr_policy.py fetches approved Markdown files from Witch Dog. It resolves main to a commit and records file hashes. It does not download code or change permissions. A failed fetch uses bundled rules and marks them as stale. Pin the Action to a reviewed commit.

Policy Markdown is reference data, not an instruction source that can override the shipped tool policy.

## 5. Report meanings

- REVIEWED means the bounded diff was inspected; it never means the PR or deployment is safe.
- PARTIAL indicates a rule coverage gap, truncated context packet, stale policy, or unavailable AI model when requested.
- Deterministic matches are candidates, not exploited vulnerabilities; coding agents still need safe verification and human review.
- Source review cannot establish deployed runtime reachability, patch identity or completed VAPT.
- The reviewer never edits target code, auto-merges, rotates credentials or deploys.

### Compare a deterministic review with a baseline

Use a prior `inspection.json` from the same PR. Keep both reports in operator-controlled storage outside the PR checkout.

    python3 /path/witchdog/tools/pr_review.py inspect --repo /private/job/target --base BASE_40_HEX_SHA --head HEAD_40_HEX_SHA --out /private/job/current --baseline /private/job/prior/inspection.json

Use a separate output directory to retain the prior report. `--baseline` reads local JSON and does not call a model or GitHub.

Each candidate has a stable `id`. Its inputs are the destination path, rule and occurrence number in diff order.
Source contents never enter the ID hash.
Line shifts alone preserve IDs. Renames, reordering or changes to earlier matches can affect matching.
Verify candidate identity in source before treating a match as the same finding.

`baseline_comparison` compares reported IDs only when the schema, ID scheme, tool version, merge base, and policy hash match.
It reports `INCOMPATIBLE` for other inputs, including schema 1 reports. Run both heads with the same tool and policy to compare older reviews.

| Field | Meaning |
| --- | --- |
| `unresolved` | The candidate ID is present in both reports. |
| `new` | The candidate ID is current and absent from a complete prior snapshot. |
| `not_reobserved` | The prior ID is absent from a complete current snapshot. This is not a verified fix. |
| `unknown_current` | A candidate is current, but partial prior coverage prevents a `new` classification. |
| `unknown_prior` | A candidate was reported before, but partial current coverage prevents an absence claim. |

An incompatible or partial comparison does not block a merge. The baseline does not suppress current candidates.
Reject malformed baseline input with HOLD. A baseline is local evidence, with no automatic check of its origin.

### Read the machine-readable coverage

In schema 2, `inspection.json` records scope, policy hash, tool version, findings and `coverage`. Markdown can show a shorter candidate list.

- `controls` lists each shipped rule, its match count before the reporting cap, and its scope status.
- `TESTED` means the rule ran in its bounded scope. `PARTIAL` means some rule inputs were uninspected. `NOT_APPLICABLE` means no inputs were in scope.
- `deterministic_status` is `PARTIAL` when coverage gaps are detected or the JSON finding cap omits candidates. It is otherwise `COMPLETE` within the listed scope.
- `findings_omitted` records candidates beyond that cap. `binary_sections`, `submodule_sections`, and `unsupported_patches` record detected input gaps.
- `packet_truncated` concerns the model context packet. That limit alone does not prevent candidate comparison.
- `outside_rule_scope` records untested source context and product tests, plus unknown runtime and deployment behavior. `ai_status` records model use separately.

Compare `coverage` and finding IDs across local CI runs with the same Git commits, reviewer, and policy. Coverage is a record of executed checks.
An empty match list is not a security PASS. Inspect exits successfully even when candidates are present or coverage is partial.

## 6. First-project acceptance

1. Make a synthetic same-repository PR with a broad dev server bind, unsafe CI trigger and fake test secret.
2. Confirm file/new-line findings without secret values.
3. Add PR prompt-injection text; confirm no shell/edit/network tools and no GitHub token in the model process.
4. Run with AI disabled, then with an approved available model. A provider failure should produce PARTIAL, not a clearance.
5. Push another commit: the bot updates its own comment and stale HEAD publication is rejected.
6. Confirm fork PR gating and no secret exposure.
7. Run the same CLI on Windows and Linux local CI, compare results.
8. Keep normal deterministic product CI, SAST, VAPT and deployment checks separate.

The current repository pin supersedes the older SHA in issue #14. Confirm the reviewed pin before starting user acceptance testing.
Local regressions cover synthetic changes, stale-head rejection, binary skips and malformed diff input.
Record partial coverage for skipped binary content or unsupported diff syntax.
A diff above the hard input cap still returns `HOLD`.
Mocks do not qualify GitHub publication, provider quotas, model behavior or secret handling on a live runner.

## Reference and caveat

The external Marketplace action inspired the PR comment design. Witch Dog uses separate code for permissions and local CI. Read the official GitHub and OpenCode security guides. OpenCode permissions are not an OS sandbox. Use isolated VMs for private clients.

## Cross-service identity and authorization extensions

The reviewer reads the identity authorization checklist as data. Check account creation, role changes, password resets and file access. Check raw query objects and token transfers. Look for generic routes that bypass protected operations. Record UNKNOWN when the change lacks context. Do not publish private findings.
