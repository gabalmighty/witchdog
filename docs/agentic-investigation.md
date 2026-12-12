# Witch Dog agentic investigation

Witch Dog separates deterministic collection from agent investigation.
A scanner report is evidence.
A scanner report is not a completed agentic assessment.

Schema validation checks structure and evidence references.
Schema validation does not prove an investigation happened.
An operator must still review the evidence and the reasoning.

## Four separate axes

The validator reports each axis separately.
No axis implies the next axis.

| Axis | Output key | Meaning |
|---|---|---|
| Structure | `structural_validity` | The record fits schema v1 or v2 and its binding rules. |
| Evidence integrity | `evidence_integrity` | Files in the root match digests within stated bounds. |
| Investigation receipt | `investigation_receipt` | The record names a provenance and an attestation state. |
| Qualification | `independent_qualification` | An operator receipt matched every bound digest. |

A record without an evidence root gets `REFERENCES_ONLY`.
References-only integrity checks names and digests in the record only.
It does not check file contents.
A v1 record is limited to structural validity in agentic modes.
Only a v2 record can meet agentic completion criteria.

The legacy key `agentic_completion_criteria_met` means operator-attested
qualification.
It is true only when completion criteria pass and a separate operator
receipt matches.
It is never true for a baseline record.
`authority_granted` is always `false`.
The validator grants no authority, whoever runs it.

## Deterministic scanning and AI investigation

| Kind of work | Actor | Output | Completion claim |
|---|---|---|---|
| Deterministic scanning | Witch Dog tools | Raw scan artifacts | Baseline only |
| AI investigation | Coding agent or human reviewer | Assessment record | Agentic only with criteria |
| Verification | Agent or reviewer | Separate evidence | Supports or refutes a claim |
| Final assessment | Agent, then reviewer | Findings and coverage | Complete, partial, or held |

Deterministic tools collect repeatable facts.
They do not understand application workflows.
They do not judge mitigating controls in context.
An agent must do that work separately.

## Modes

| Mode | Use | Agentic completion |
|---|---|---|
| BASELINE | Deterministic checks only, by operator choice | Never |
| INVESTIGATE | Default coding-agent security assessment | With all criteria below |
| DEEP_AUDIT | Larger or higher-risk approved scope | With verifier record also |
| VERIFIED_RETEST | Retest prior findings after a fix | With retest evidence also |

Use BASELINE only when the operator selects it.
A coding agent must not choose BASELINE by default.
If the operator gives no mode, use INVESTIGATE.
If approval is missing, record HELD.
If evidence is missing but work can continue, record UNKNOWN.

## Provenance and receipts

The v2 runner block names one provenance category.
Each category has a distinct receipt status.

| Provenance | Model field | Receipt meaning |
|---|---|---|
| `AGENT_INVESTIGATION` | Named model required | An agent claims the investigation. |
| `HUMAN_ASSISTED` | `UNKNOWN` model is allowed | A human led; a tool may have assisted. |
| `DETERMINISTIC_ONLY` | Baseline use only | No investigation happened. |
| `UNKNOWN` | Any value | The record cannot claim agentic completion. |

Model call counts are budget data only.
Zero model calls do not block a human-assisted review.
A positive model call count proves nothing by itself.
No minimum finding count applies.
A clean review with zero findings can complete.

Receipt status values are these:

- `NONE`: baseline record with no investigation claim.
- `UNKNOWN_PROVENANCE`: no usable provenance is recorded.
- `SELF_DECLARED`: the record claims work with no operator attestation.
- `OPERATOR_RECORDED_IN_RECORD`: the record attests, in its own text.
- `OPERATOR_RECEIPT_MATCHED`: a separate receipt file matched all digests.

An in-record attestation is still self-declared text.
It can satisfy completion criteria.
It cannot satisfy independent qualification alone.
Qualification needs the separate receipt described below.

## Collection binding

A v2 record binds one scanner collection.
The `collection` block records these items:

- Scanner evidence identifier and its SHA-256 digest.
- Scanner status: `COMPLETE`, `PARTIAL`, `FAILED`, `UNKNOWN`, or `NOT_PERFORMED`.
- Every scanner candidate identifier from the scan.
- One explicit disposition and reason per candidate.
- Required control identifiers for the approved coverage profile.
- Truncation state and its reason, when truncated.

Each disposition names the finding that carries the candidate.
An empty `finding_id` preserves the candidate as unresolved.
An unresolved candidate blocks completion.
A truncated collection blocks completion.
A non-complete scanner status blocks completion.

The scanner evidence file is a JSON manifest.
It carries `candidate_ids`, `source_revision`, and `status`.
With an evidence root, the validator checks all three fields.
It checks them against the collection block and the target revision.
An operator derives the manifest from the raw scan.
The collection digest binds the derived manifest choice.
The validator cannot prove manifest fidelity to a different raw format.
The attestor must check that derivation before signing.
Keep raw scan artifacts unchanged after collection.

Every required control identifier must appear in coverage.
An omitted required control fails structural validation.
A required control must be `TESTED` for completion.
Marking a required control not applicable free-texts past the profile.
Non-required controls may close as not applicable with a reason.
Record an omitted control as `UNKNOWN` or `DEFERRED` with a reason.
Open coverage blocks completion and stays visible.

Each finding revision must equal the target revision.
A mismatch fails structural validation.
The operator receipt binds target, revision, and scanner digest.

## Operator receipt channel

Independent qualification needs a separate receipt file.
Keep the receipt outside the evidence root.
The receipt travels through an operator-controlled channel.
The agent that wrote the assessment must not control that channel.
The validator rejects a receipt path inside the evidence root.
A file hash alone is not independent attestation.

The receipt is one JSON object with these fields:

- `receipt_version`: the integer 1.
- `assessment_id`: the exact assessment identifier.
- `target_reference`: the exact target reference.
- `source_revision`: the exact target revision.
- `scanner_sha256`: the collection scanner digest.
- `collection_sha256`: the collection digest defined below.
- `evidence_digest`: the evidence digest defined below.
- `assessment_sha256`: the digest of the whole record, defined below.
- `attestor_ref`: the operator reference, as free text.
- `decision`: the string `ATTESTED`.

Compute `evidence_digest` over sorted evidence entries.
Join one line per entry, each ending in LF.
Each line holds identifier, kind, ref, privacy, and SHA-256.
Hash the UTF-8 text with SHA-256.
Compute `collection_sha256` over canonical collection JSON.
Canonical form uses sorted keys and no spaces.
Hash that UTF-8 text with SHA-256.
Compute `assessment_sha256` over the whole record the same way.
That digest binds status, scope, findings, coverage, and runner.
A post-signature change to any field fails the receipt match.
Hash that UTF-8 text with SHA-256.

The validator reads receipt digests and compares them exactly.
The collection digest also attests the required coverage profile.
The assessment digest binds the exact record the operator reviewed.
A mismatch, a wrong decision, or a missing file fails validation.
A match means the separate file agrees with the canonical record content.
Key order and whitespace do not change that content.
Array order does change the content and fails the match.
The match does not cryptographically authenticate the attestor.
Protect the channel that carries the receipt.
Give the receipt path only to the validator CLI.

## Phases

Run the phases in order.
Keep evidence from each phase separate.

1. Collection.
   Run deterministic tools in the approved scope.
   Keep raw artifacts unchanged.
2. Investigation.
   Study source, routes, actors, and data flows.
   Form hypotheses from the application model.
3. Verification.
   Test each hypothesis with separate evidence.
   Challenge scanner candidates and likely mitigations.
4. Final assessment.
   Record findings, coverage, limits, and open items.
   Validate the record with the deterministic validator.

Collection is not investigation.
Investigation is not verification.
Verification is not final assessment.

## Application understanding

Complete the application model before application-specific conclusions.
Map each item below.
Give evidence for each item.

- Assets.
- Actors and roles.
- Trust boundaries.
- Sensitive operations.
- Expected security invariants.

An invariant states behavior the application must enforce.
Example: an actor reads only own-tenant records.
Example: a requester never approves the own request.
Test each invariant against alternate routes also.
Generic and legacy routes often bypass specialist routes.
Frontend role checks are not authorization evidence.

## Checklists and extra risks

Treat each checklist as minimum coverage.
Record the checklist control ID for each coverage entry.
Record each control as tested or not applicable.
Record deferred and unknown controls with a reason.
Investigate additional in-scope risks the agent finds.
Do not limit hypotheses to scanner output.
Do not invent risks outside the approved scope.

## Challenge scanner findings

Treat each scanner finding as a candidate first.
Search for a mitigating control in the code path.
Check prerequisites such as reachability and actor rights.
Record a refutation only with mitigating-control evidence.
Record a confirmation only with independent evidence also.
A signature gate before an unsafe sink can support a refutation.
A signature gate alone does not refute a candidate in every case.
Key trust and all entrypoints must also be established.
Without that evidence, keep the candidate conditional and open.
A matching scanner label alone cannot confirm a candidate.

## Verification levels

Each v2 finding names one verification level.
The level must match the evidence kinds it cites.

| Level | Required evidence kind | Claim limit |
|---|---|---|
| `SOURCE_VERIFIED` | `SOURCE` | Source inspection supports the claim. |
| `CONDITIONAL` | `SOURCE`, `TEST`, or `RUNTIME` | Open conditions block completion. |
| `TEST_VERIFIED` | `TEST` | An executed test receipt supports the claim. |
| `RUNTIME_VERIFIED` | `RUNTIME` | A runtime observation supports the claim. |

A confirmed finding needs `TEST_VERIFIED` or `RUNTIME_VERIFIED`.
A conditional refutation fails structural validation.
Keep such a candidate open and conditional instead.
A source-verified refutation asserts the reviewer checked the full path.
That assertion covers key trust and every entrypoint.
The validator checks the form of that assertion only.
An operator reviewer must judge its substance.

Test evidence must be an executed test receipt.
A hand-written note is not a test receipt.
The receipt file is JSON with these fields:

- `receipt_kind`: the string `TEST_EXECUTION`.
- `source_revision`: the exact target revision.
- `outcome`: the string `PASS`.
- `assertions`: named assertions, each with result `PASS`.

Runtime evidence must be a runtime observation receipt.
It carries `receipt_kind` `RUNTIME_OBSERVATION`.
It also carries the exact revision, an outcome, and a summary.
With an evidence root, the validator parses each receipt.
A receipt kind mismatch or revision mismatch fails validation.
A note file with kind `TEST` fails the receipt parse.
The validator checks receipt form and revision only.
A reviewer must check that each assertion supports its claim.

## Finding fields

Each v2 finding records all of these fields:

- `severity`: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO`.
- `verification_level`: one level from the table above.
- `expected_behavior`: the behavior the invariant requires.
- `observed_behavior`: the behavior the evidence shows.
- `impact`: the harm if the behavior stands.
- `remediation`: the fix the operator should apply.
- `regression_criteria`: the check that proves the fix.
- `scanner_candidate_id`: the linked candidate, or empty.

Synthetic fixtures run real assertions to make test receipts.
The vulnerable fixture reproduces two defects by execution.
Its pickle candidate stays conditional and open.
Its status is `PARTIAL`, honestly.
The clean fixture passes the same class of assertions.
Its assessment can complete with zero findings.

## Completion criteria

A record may claim `COMPLETE` in an agentic mode only if all apply:

1. All four phases equal `COMPLETE`.
2. The application model equals `COMPLETE`.
3. Coverage has no `UNKNOWN` or `DEFERRED` entry.
4. Coverage has at least three `TESTED` risk areas.
5. Scanner collection is complete and not truncated.
6. No scanner candidate stays unresolved.
7. Provenance is agent investigation or human assisted.
8. Runner attestation equals `OPERATOR_RECORDED`.
9. Each scanner finding appears in a challenged record.
10. Each confirmed finding appears in a supported verifier record.
11. No investigation record outcome equals `INCONCLUSIVE`.
12. No finding disposition equals `UNKNOWN` or `CANDIDATE`.
13. No finding verification level equals `CONDITIONAL`.
14. Budgets do not show exhaustion.
15. A confirmed finding has test-verified or runtime-verified evidence.
16. A complete record has a verified evidence root with digests.

Independent qualification adds one more condition.
The separate operator receipt must match all bound digests.
Without that receipt, the record stays structurally valid only.
It does not qualify as an independently verified investigation.

Each required control must also be `TESTED` for completion.
A verifier record must cite grounded source, test, or runtime evidence.

`DEEP_AUDIT` also needs a verifier-origin record.
`DEEP_AUDIT` also needs four mandatory `TESTED` coverage areas.
`VERIFIED_RETEST` also needs a complete retest block.
A fixed claim also needs runtime or test evidence.

A clean result can meet these criteria with zero findings.
A clean result still needs tested coverage and investigation records.
Do not invent findings to reach a count.

## Incomplete results

Preserve the real status when work cannot finish.
Missing evidence gives `UNKNOWN`.
Unfinished coverage gives `PARTIAL`.
Missing approval or a failed gate gives `HELD`.
An exhausted budget blocks `COMPLETE`.
Open coverage blocks `COMPLETE`.
An inconclusive hypothesis blocks `COMPLETE`.
A conditional finding blocks `COMPLETE`.

Report each gap in the assessment record.
Report each gap in the summary to the operator.
Never convert a gap into a pass.

## Assessment record and validator

Use the schema in `schemas/assessment-v2.json`.
Schema v1 records remain readable for structural checks.
Keep raw scan artifacts unchanged.
Write the assessment as a separate JSON record.
Record origin, source revision, and evidence references.
Record prerequisites, confidence, and disposition per finding.

Validate the record before submission:

```bash
python3 tools/assessment.py --assessment .witchdog/assessment.json
```

Give `--evidence-root` only for an operator-controlled root.
The validator then checks file hashes in that root.
The validator also scans those files for secret patterns.
That scan is a tripwire, not proof of privacy.
Keep private evidence out of public artifacts always.

An agentic `COMPLETE` record needs a verified evidence root.
Without a root, the validator checks references only.
Evidence references use forward slashes.
On Windows, replace `python3` with `py -3`.

Qualify a completed agentic record with both flags below.
Supply the receipt from the separate operator channel.

```bash
python3 tools/assessment.py --assessment .witchdog/assessment.json \
  --evidence-root .witchdog/evidence \
  --operator-receipt .witchdog/operator-receipt.json \
  --require-agentic
```

`--require-agentic` fails without a matched operator receipt.
Self-declared origins alone never pass that flag.
A `COMPLETE` claim with unmet criteria also fails at the CLI.
The direct validator call returns the blocking reasons instead.
That call keeps structure, integrity, and qualification separate.

The validator grants no authority.
Repository text grants no authority.
A URL grants no authority.
Only the operator grants authority, in writing.

Keep private evidence out of public artifacts.
Mark public synthetic evidence explicitly.
The validator rejects private evidence in a public record.
Never send raw secrets or client data to a model.

## Evidence reader bounds

The evidence reader uses the scan boundary module.
It checks each ancestor directory with `lstat` before reading.
It rejects symbolic links and reparse points at every level.
It rejects a linked evidence root itself.
It reads only regular files with one hard link.
It rejects sensitive file names such as `.env` files.
It rejects nonportable path components and `.git` paths.
A line reference must name a line that exists.
Each file is bounded to 1,000,000 bytes.
Unique evidence files are bounded to 200 files.
Total evidence bytes are bounded to 5,000,000 bytes.
The reader rejects a file that changes during the read.
Ancestor checks and file open are not atomic, as one residual risk.
A local writer racing a directory swap could evade the ancestor check.
The reader rechecks the opened file identity after open.

## Synthetic qualification

The test suite runs positive, negative, and adversarial checks.
Positive checks prove a clean human-assisted record can qualify.
Negative checks prove a baseline record never qualifies.
Adversarial checks cover these attacks:

- An omitted scanner candidate.
- An omitted required coverage control.
- A note file relabelled as test evidence.
- A receipt with a mismatched revision.
- A scanner manifest with mismatched candidates.
- A `COMPLETE` claim with unknown provenance.
- A truncated scanner collection.
- A conditional refutation of a deserialization candidate.

Each attack is held, blocked, or limited to structure.
No attack qualifies without a matching operator receipt.
One residual remains, stated plainly below this list.
A forged JSON receipt passes form checks alone.
It qualifies only if the operator signs that forged evidence.
The attestor must verify execution provenance before signing.
Signed execution receipts are future work in WDG-INV-03.
Executed assertions produce the synthetic test receipts.
A test regenerates each receipt and compares it with the fixture.

Live-agent qualification: UNKNOWN.
No approved live model run is recorded for this release.
Mocked or hand-written records do not fill that gap.
Qualify one real agent run in WDG-INV-04.

## WDG-INV-02 environment-aware entry

The first README entry invites a generic request.
The request reads: assess my environment with my coding agent.
Witch Dog detects the workload role before it recommends checks.
Workload role is not the physical machine class.
Detect these roles independently of VM or container status:

- Developer workstation or development VM.
- Continuous integration runner.
- Deployed application host or service.
- Virtual machine guest with a production workload.
- Mixed role, or role unknown.

Physical class still matters for host checks.
A development VM can benefit from pull request review.
A production VM without a development workflow must not get it.
Recommend each integration with evidence and a reason.
State why each check applies to this workload role.
Never infer guest access from a hypervisor tool.
Never expand scope from a detected role alone.

Run approved read-only checks first.
Then recommend missing integrations for separate approval.
Installations always need separate approval.
CI changes always need separate approval.
Enrollment and remote testing need separate approval.

WDG-INV-02 adds these coverage controls:

- Feature-path scope for each recommended check.
- A budget per collector, not one global budget only.
- Aggregation that never suppresses later collector results.
- Coverage profiles matched to each target kind.
- Target-specific required controls per profile.

`tools/environment.py` implements the entry point.
It classifies machine type and workload role separately.
It records evidence codes and confidence for each.
It selects capabilities from a compact registry.
It executes nothing without `--authorized`.
Sentinel stays planned in the registry.
No Sentinel implementation exists in this checkout.

`tools/assessment.py` defines coverage profiles.
Each profile names source controls and runtime controls.
Source review supports source-level conclusions.
Runtime controls need runtime or test evidence.
Runtime gaps block `COMPLETE` status only.
They do not invalidate source conclusions.
Record `workload_role` in the collection block.
A recorded role binds the declared required controls.
An under-declared profile fails structural validation.
Mixed and unknown recorded roles block completion.
Legacy records without a role keep declared profiles.
Their profile stays bound by the operator receipt.

Derive scanner manifests from raw scan artifacts.
The derive mode binds revision and candidate inventory.
Truncated inventories stay partial and truncated.
Prepare receipt drafts with `--prepare-receipt`.
A draft attests nothing by itself.
The operator completes attestation in a separate channel.
Separate operator attestation still qualifies records.

References-only integrity counts missing digests.
Root checks with missing digests are not `VERIFIED`.
Their status is `DIGESTS_INCOMPLETE`.
Completion stays blocked in both cases.

Keep direct baseline commands in the README always.
An operator can run each baseline without an agent.
The generic entry must not hide the direct commands.

## Roadmap

| ID | Work | Exit evidence |
|---|---|---|
| WDG-INV-01R | Gate correction: axes, binding, receipts | Adversarial fixtures held or limited |
| WDG-INV-02 | Environment-aware entry and coverage profiles | Workload-role detection with scoped checks |
| WDG-INV-03 | Stronger operator attestation channel | Authenticated receipt outside agent control |
| WDG-INV-04 | Live-agent qualification harness | One approved model run on fixtures |
| WDG-INV-05 | Retest corpus and regression metrics | False-positive and missed-defect rates |
| WDG-INV-06 | Planner and CI integration | Optional gates, still no auto-merge |

WDG-INV-02 adds the environment-aware entry above.
WDG-INV-03 strengthens receipt authentication beyond digest matching.
WDG-INV-04 runs one real investigator on synthetic fixtures.
WDG-INV-05 measures missed defects and false refutations.
WDG-INV-06 links plans to assessment records in CI.

Each step needs a separate reviewed pull request.
No step adds a database or multi-agent framework.
No step permits production mutation or active probing.
