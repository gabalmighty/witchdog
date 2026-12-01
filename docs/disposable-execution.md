# Disposable VM records and backend requirements

Witch Dog checks supplied virtual machine (VM) records offline. It does not probe the host, run a hypervisor command, or perform cleanup.

## Offline preflight

Run the preflight with a backend label. Use `hyperv` or `libvirt`.

```text
python tools/witchdog.py preflight --backend hyperv
python tools/witchdog.py preflight --backend hyperv --job job.json --creation-record creation.json --cleanup-receipt cleanup.json
```

Each record is optional. Use regular local files with at most 16,384 bytes of UTF-8 JSON per file.
Do not use links, network paths, or files that contain secrets. Use opaque references in place of tokens or signatures.
The tool does not resolve these references. It does not print field values or file paths from the input.

The command always reports `verdict: HOLD` and exits with code `2`. `vm_created: false` describes this invocation only.
The `host` field is the Python platform label. It does not identify the proposed VM host.

- `evidence.source` is `OPERATOR_SUPPLIED`. Each record has a `structure` of `MISSING`, `INVALID`, or `SUPPLIED`.
- `SUPPLIED` means the record meets the schema. It does not establish who created the record or whether its claims are true.
- A consistency check returns `NOT_CHECKED`, `CONSISTENT`, or `CONFLICTING`. It compares only the supplied data.
- `independent_verification` is always `NOT_PERFORMED`. There is no provider adapter or independent verifier.

### Record format (schema version 1)

All listed fields are required in a supplied record. Unknown and duplicate keys are invalid.
Use 1–128 ASCII letters, digits, periods, underscores, or hyphens for identifiers and references.
Start each identifier or reference with a letter or digit. Use actual JSON integers and booleans.
Integers have a maximum of `9223372036854775807`.

Include these fields at the top level of **each** record:

| Field | Value |
|---|---|
| `schema_version` | Integer `1`. |
| `backend` | `hyperv` or `libvirt`. |
| `job_id`, `host_id`, `owner_id` | Identifiers for the job, intended host, and owner. |

Add these fields to the **job** record. Dotted paths identify fields in nested objects.

| Field | Value |
|---|---|
| `approval_ref` | Reference to written job approval. |
| `hypervisor.tool` | Tool name only: `powershell` or `pwsh` for `hyperv`, `virsh` for `libvirt`. |
| `hypervisor.access_ref` | Reference to the hypervisor access claim. |
| `capacity.requested`, `capacity.available` | Each contains `vcpus`, `memory_mib`, and `disk_gib`. Requested values are positive. Available values are nonnegative. |
| `image.digest`, `image.signature_ref` | `sha256:` followed by 64 lowercase hexadecimal digits, and a signature reference. |
| `repository.id`, `repository.commit_sha`, `repository.read_token_ref` | Repository identifier, full lowercase Git commit hash (40 or 64 digits in hexadecimal), and credential reference. |
| `network.egress_policy_ref`, `network.production_network` | Egress policy reference and the boolean `false`. |
| `ttl_minutes` | Positive integer for the time-to-live (TTL), in minutes. |
| `cost.currency`, `cost.expected_minor_units`, `cost.limit_minor_units` | Three uppercase ASCII letters, plus nonnegative amounts in the currency's minor unit. |
| `cleanup.authority_ref`, `cleanup.evidence_hold` | Cleanup authority reference and a boolean that declares whether evidence is under hold. |

The job check compares backend and tool labels, requested and available capacity, and expected and allowed cost.
It does not verify approval, host identity, capacity, signatures, credentials, prices, network controls, or expiration.

Add `vm_id` to both the **creation record** and the **cleanup receipt**. Use the provider VM identifier in each.

| Record | Additional fields |
|---|---|
| Creation record | `created_at_utc` and `creation_ref` for the claimed creation event. |
| Cleanup receipt | `destroyed_at_utc` and `destruction_ref` for the claimed destruction event. |
| Cleanup receipt | `absent_observed_at_utc` and `absence_ref` for the claimed observation that the VM was absent. |

Use UTC timestamps in `YYYY-MM-DDTHH:MM:SSZ` format. The tool checks cleanup consistency only when all three records meet the schema.
The records must agree on the backend, job, host, and owner. The backend must match the command line.
The creation record and cleanup receipt must give the same VM identifier.
Creation must precede or coincide with destruction. Destruction must precede or coincide with the claimed absence observation.
A declared evidence hold conflicts with any destruction claim.

A consistent receipt does not prove that this job created the VM or that the VM is now absent.
The tool cannot authenticate provenance, check freshness, or establish that the observation came from a separate source.
A missing receipt leaves cleanup unchecked. Keep failed or incomplete cleanup records for operator review.

See [`tests/test_vm_preflight.py`](../tests/test_vm_preflight.py) for a complete set of synthetic records.

## Future backend acceptance criteria

1. Record written approval for the repository, branch, host, VM template and tests. Record CPU, memory, disk, network, expiry and cost limits.
2. Check hypervisor access, spare capacity, a trusted VM image and read-only Git access. Check the job ID, report location, quota and cleanup authority. Save dry-run proof.
3. Create a **new** disposable VM from an immutable, scanned image; never reuse a client production VM or mount host secrets. Disable access to production network, Hyper-V management interfaces and unrestricted outbound internet.
4. Clone approved Git ref pinned to a SHA. Use read-only scoped credentials. Treat repo build scripts, hooks and dependencies as hostile; restrict network and VM privileges.
5. Run deterministic tests, then model investigation in separate isolated context. Export sanitized, integrity-checked reports.
6. If authorized for source fixes, write to a **different** short-lived Git branch using PR-only credentials. Never give the test VM a broadly scoped admin token or production deploy credential.
7. Verify report schema/absence of secrets; upload evidence to a tenant-private destination.
8. **Cleanup:** Destroy only the VM that matches the recorded job ID. Preserve necessary evidence. Verify removal and save the result. Never destroy a preexisting VM.

## Fail-closed prerequisites

- **HOLD** if host identity, approval, image signature, ownership, capacity, Git access or cleanup proof is missing. Do not contact a production network.
- Never run arbitrary test commands directly on the host as a fallback.
- Never log secrets in provisioning metadata or a PR.
- On incident indicators, suspend automated cleanup and follow the evidence-preservation policy with operator authorization.

## Backends

Windows Hyper-V, Linux KVM/libvirt and cloud ephemeral VMs are potential future backends. Each requires an independently reviewed provider adapter and integration tests. Docker containers are **not equivalent to isolated VMs**.
